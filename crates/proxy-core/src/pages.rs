//! What the proxy remembers across requests (per *device*, the key `RequestCtx::device` carries):
//!
//! * stylesheet URL -> the document that loaded it (transitively through `@import`), so a font or
//!   image fetched by CSS (`Referer` = the stylesheet) resolves to the page. The first mapping of
//!   a sheet wins, and only mappings learned from a document `Referer` or an already-known sheet
//!   are recorded. URLs are truncated to [`MAX_URL`] bytes, which bounds memory.
//! * per-site switches a frame inherits: origin of a frame document -> the document switches that
//!   were in force for it (one `u8`, only ever OR-ed), plus a per-device register for frames the
//!   browser sent no `Referer` for. Bounded in bytes and expiring when idle.
//! * frame origin -> the top page that framed it (only kept while a `$genericblock` exception or
//!   a `top=` rule exists), so a request made inside a cross-origin frame can be judged by the
//!   page the tab shows, as AdGuard (`$genericblock`) and uBO (`top=`) do. Last writer wins per origin and device; a top-level navigation to
//!   the origin forgets it.
//! * which origins `Clear-Site-Data: "cache"` already went out for ([`Cleared`]): a fixed-size
//!   bit set, saved to the state directory, so it survives a restart and cannot be evicted.

use crate::request_type::RequestType;
use hyper::header::{HeaderMap, REFERER};
use std::hash::Hasher;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const TTL: Duration = Duration::from_secs(30 * 60);
/// Longest URL kept (keys and values are cut to it).
const MAX_URL: usize = 2048;
/// Memory the frame map may hold, across all devices: entries are weighed by the bytes of their
/// strings, so a client that rotates source addresses or opens many long URLs fills this budget
/// and no more.
const FRAMES_BUDGET: u64 = 32 * 1024 * 1024;
/// Bits in the clear-once record (a power of two): 512 KiB in memory and in the file, however
/// many origins there are.
const CLEARED_BITS: usize = 1 << 22;
/// Shortest wait between two saves of the record.
const SAVE_EVERY: Duration = Duration::from_secs(2);

/// The switches recorded for an origin: the union of what was in force for its frame documents,
/// and the pages that contributed (for the log text, at most [`crate::switches::MAX_HOSTS`]).
pub type Recorded = (u8, Vec<(String, u8)>);

#[derive(Clone, Default)]
struct Entry {
    mask: u8,
    hosts: Vec<(String, u8)>,
}

#[allow(clippy::ptr_arg)] // the cache's key type is `String`
fn weigh(k: &String, e: &Entry) -> u32 {
    let n = k.len() + 48 + e.hosts.iter().map(|(h, _)| h.len() + 24).sum::<usize>();
    n.min(u32::MAX as usize) as u32
}

pub struct PageTracker {
    sheets: moka::sync::Cache<String, String>,
    /// `dev\0origin` (and `dev\0*`, the no-referrer register) -> switches recorded. One cache for
    /// every device, bounded in bytes.
    frames: moka::sync::Cache<String, Entry>,
    cleared: Arc<Cleared>,
    /// `dev\0frame origin` -> the top page URL that framed it (transitively).
    tops: moka::sync::Cache<String, String>,
}

/// The origins `Clear-Site-Data: "cache"` already went out for, as a bit set indexed by a keyed
/// hash (SipHash-1-3, a random 128-bit key) of `profile, epoch, device, origin, kind of
/// document`. Nothing is evicted one by one, so framing any number of other origins cannot make
/// Argus clear a victim's cache again, until the set is more than 1/8 full: it is then zeroed and
/// re-keyed (an extra clear costs a few re-downloads, so over-clearing is the safe direction).
/// The set is bounded (fixed size) and saved to a file together with its key, so what is marked
/// stays marked across a restart, and an attacker who does not know the key cannot aim at a bit.
/// A collision means one origin that never gets its one clear: the residual of a copy stored
/// before the profile had switches (see docs/PROFILES.md), at a rate of at most 1/8 per origin
/// only when the set is nearly full, and `marked / 4M` generally.
struct Cleared {
    /// The hash key. Every index computation and bit operation holds a read lock; the
    /// zero-and-re-key step holds the write lock, so no operation sees a torn key or sets or
    /// clears a bit of the old generation after the zeroing.
    keys: std::sync::RwLock<(u64, u64)>,
    nbits: usize,
    /// Bits set now.
    count: AtomicUsize,
    bits: Box<[AtomicU64]>,
    path: Option<PathBuf>,
    dirty: AtomicBool,
    saving: AtomicBool,
    /// Held for the whole of a save, so a save that finds nothing dirty still waits for the one
    /// in flight (a drop must not return before the file is complete).
    io: std::sync::Mutex<()>,
}

const CLEARED_MAGIC: &[u8; 8] = b"ARGUSCL2";
/// The set is zeroed and re-keyed when more than `1 / FULL_DIV` of its bits are set.
const FULL_DIV: usize = 8;

fn random_keys() -> (u64, u64) {
    let mut k = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut k);
    (
        u64::from_le_bytes(k[..8].try_into().expect("8 bytes")),
        u64::from_le_bytes(k[8..].try_into().expect("8 bytes")),
    )
}

impl Cleared {
    fn new(path: Option<PathBuf>) -> Self {
        Self::with_bits(path, CLEARED_BITS)
    }

    fn with_bits(path: Option<PathBuf>, nbits: usize) -> Self {
        let words = nbits / 64;
        let (mut k0, mut k1) = random_keys();
        let mut bits: Vec<AtomicU64> = (0..words).map(|_| AtomicU64::new(0)).collect();
        let stored = path.as_deref().and_then(|p| std::fs::read(p).ok());
        if let Some(b) =
            stored.filter(|b| b.len() == 8 + 16 + words * 8 && &b[..8] == CLEARED_MAGIC)
        {
            k0 = u64::from_le_bytes(b[8..16].try_into().expect("8 bytes"));
            k1 = u64::from_le_bytes(b[16..24].try_into().expect("8 bytes"));
            for (w, c) in bits.iter_mut().zip(b[24..].chunks_exact(8)) {
                *w = AtomicU64::new(u64::from_le_bytes(c.try_into().expect("8 bytes")));
            }
        }
        let count = bits
            .iter()
            .map(|w| w.load(Ordering::Relaxed).count_ones() as usize)
            .sum();
        Self {
            keys: std::sync::RwLock::new((k0, k1)),
            nbits,
            count: AtomicUsize::new(count),
            bits: bits.into_boxed_slice(),
            path,
            dirty: AtomicBool::new(false),
            saving: AtomicBool::new(false),
            io: std::sync::Mutex::new(()),
        }
    }

    #[cfg(test)]
    fn keys(&self) -> (u64, u64) {
        *self.keys.read().unwrap_or_else(|e| e.into_inner())
    }

    fn index(&self, keys: (u64, u64), key: &str) -> usize {
        let mut h = siphasher::sip::SipHasher13::new_with_keys(keys.0, keys.1);
        h.write(key.as_bytes());
        (h.finish() as usize) & (self.nbits - 1)
    }

    fn is_full(&self) -> bool {
        self.count.load(Ordering::Relaxed).saturating_mul(FULL_DIV) > self.nbits
    }

    /// More than 1/8 full: zero the set and draw a new key.
    fn rekey_if_full(&self) {
        if !self.is_full() {
            return;
        }
        let mut keys = self.keys.write().unwrap_or_else(|e| e.into_inner());
        if !self.is_full() {
            return;
        }
        for w in self.bits.iter() {
            w.store(0, Ordering::Relaxed);
        }
        *keys = random_keys();
        self.count.store(0, Ordering::Relaxed);
        self.dirty.store(true, Ordering::Release);
    }

    /// Forget `key`: its origin is cleared again the next time it is asked. (A collision with
    /// another key only costs that one an extra clear.)
    fn unmark(self: &Arc<Self>, key: &str) {
        let was = {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            let i = self.index(*keys, key);
            let bit = 1u64 << (i % 64);
            let was = self.bits[i / 64].fetch_and(!bit, Ordering::Relaxed) & bit != 0;
            if was {
                // never below zero, whatever interleaving the re-key allows
                let _ = self
                    .count
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| c.checked_sub(1));
            }
            was
        };
        if was {
            self.dirty.store(true, Ordering::Release);
            self.save_soon();
        }
    }

    /// Mark `key`; true when it was not marked before.
    fn mark(self: &Arc<Self>, key: &str) -> bool {
        self.rekey_if_full();
        {
            let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
            let i = self.index(*keys, key);
            let bit = 1u64 << (i % 64);
            if self.bits[i / 64].fetch_or(bit, Ordering::Relaxed) & bit != 0 {
                return false;
            }
            self.count.fetch_add(1, Ordering::Relaxed);
        }
        self.dirty.store(true, Ordering::Release);
        self.save_soon();
        true
    }

    fn snapshot(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.bits.len() * 8);
        out.extend_from_slice(CLEARED_MAGIC);
        // the key and the bits of one generation
        let keys = self.keys.read().unwrap_or_else(|e| e.into_inner());
        out.extend_from_slice(&keys.0.to_le_bytes());
        out.extend_from_slice(&keys.1.to_le_bytes());
        for w in self.bits.iter() {
            out.extend_from_slice(&w.load(Ordering::Relaxed).to_le_bytes());
        }
        out
    }

    fn save(&self) {
        let Some(p) = &self.path else {
            return;
        };
        let _io = self.io.lock().unwrap_or_else(|e| e.into_inner());
        if self.dirty.swap(false, Ordering::AcqRel) {
            if let Err(e) = crate::internal::write_private(p, &self.snapshot()) {
                tracing::warn!("clear-once record not saved: {e}");
                self.dirty.store(true, Ordering::Release);
            }
        }
    }

    /// Save on a short-lived thread: one at a time, at most every [`SAVE_EVERY`], and again
    /// until nothing is left unsaved.
    fn save_soon(self: &Arc<Self>) {
        if self.path.is_none() || self.saving.swap(true, Ordering::AcqRel) {
            return;
        }
        let me = self.clone();
        let spawned = std::thread::Builder::new()
            .name("cleared-save".into())
            .spawn(move || {
                loop {
                    me.save();
                    std::thread::sleep(SAVE_EVERY);
                    if !me.dirty.load(Ordering::Acquire) {
                        break;
                    }
                }
                me.saving.store(false, Ordering::Release);
                // a mark between the last check and the flag
                if me.dirty.load(Ordering::Acquire) {
                    me.save_soon();
                }
            });
        if spawned.is_err() {
            self.saving.store(false, Ordering::Release);
        }
    }
}

impl Drop for PageTracker {
    fn drop(&mut self) {
        self.cleared.save();
    }
}

impl Default for PageTracker {
    fn default() -> Self {
        Self::with_limits(FRAMES_BUDGET, TTL)
    }
}

impl PageTracker {
    /// A tracker whose clear-once record lives in `path`.
    pub fn persistent(path: PathBuf) -> Self {
        Self::with_parts(FRAMES_BUDGET, TTL, Cleared::new(Some(path)))
    }
}

fn clear_key(profile: u64, epoch: u64, dev: &str, origin: &str, top: bool) -> String {
    format!("{profile}\0{epoch}\0{dev}\0{origin}\0{}", u8::from(top))
}

fn cut(s: &str) -> &str {
    let mut n = s.len().min(MAX_URL);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

fn key(dev: &str, url: &str) -> String {
    let url = url.split('#').next().unwrap_or(url);
    format!("{dev}\0{}", cut(url))
}

/// `scheme://authority/` of a URL in lower case (the form a cross-origin `Referer` takes), or
/// `None`.
fn origin_key(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    Some(format!("{scheme}://{authority}/").to_ascii_lowercase())
}

impl PageTracker {
    fn with_limits(bytes: u64, ttl: Duration) -> Self {
        Self::with_parts(bytes, ttl, Cleared::new(None))
    }

    fn with_parts(bytes: u64, ttl: Duration, cleared: Cleared) -> Self {
        Self {
            sheets: moka::sync::Cache::builder()
                .max_capacity(16_384)
                .time_to_idle(ttl)
                .build(),
            frames: moka::sync::Cache::builder()
                .weigher(weigh)
                .max_capacity(bytes)
                .time_to_idle(ttl)
                .build(),
            cleared: Arc::new(cleared),
            tops: moka::sync::Cache::builder()
                .max_capacity(16_384)
                .time_to_idle(ttl)
                .build(),
        }
    }

    fn or_into(&self, k: String, mask: u8, hosts: &[(String, u8)]) {
        use moka::ops::compute::Op;
        self.frames.entry(k).and_compute_with(|cur| {
            let mut e = cur.map(|c| c.into_value()).unwrap_or_default();
            e.mask |= mask;
            for (h, on) in hosts {
                if let Some(x) = e.hosts.iter_mut().find(|(n, _)| n == h) {
                    x.1 |= on;
                } else if e.hosts.len() < crate::switches::MAX_HOSTS {
                    e.hosts.push((h.clone(), *on));
                }
            }
            Op::Put(e)
        });
    }

    fn recorded(&self, k: &str) -> Option<Recorded> {
        self.frames.get(k).map(|e| (e.mask, e.hosts))
    }

    /// What was recorded for the origin of `parent_url`: the document switches in force for any
    /// frame document of that origin seen on this device (B2's map term).
    pub fn inherited(&self, dev: &str, parent_url: &str) -> Option<Recorded> {
        self.recorded(&key(dev, &origin_key(parent_url)?))
    }

    /// Remember that a frame document of `frame_url`'s origin was served under `mask` (B3). Only
    /// ever adds: nothing lifts a switch recorded for an origin before the entry expires.
    pub fn note_frame(&self, dev: &str, frame_url: &str, mask: u8, hosts: &[(String, u8)]) {
        if let (true, Some(o)) = (mask != 0, origin_key(frame_url)) {
            self.or_into(key(dev, &o), mask, hosts);
        }
    }

    /// The device's no-referrer register (B4): switches of pages that withhold the `Referer`
    /// from their frames, which then cannot be tied to a parent.
    pub fn register(&self, dev: &str) -> Option<Recorded> {
        self.recorded(&format!("{dev}\0*"))
    }

    pub fn note_register(&self, dev: &str, mask: u8, hosts: &[(String, u8)]) {
        if mask == 0 {
            return;
        }
        // Already there (this read also keeps the entry from going idle): nothing to write.
        if hosts.is_empty() && self.register(dev).is_some_and(|(m, _)| m & mask == mask) {
            return;
        }
        self.or_into(format!("{dev}\0*"), mask, hosts);
    }

    /// Is `Clear-Site-Data: "cache"` due on this document response (A6)? Call it only for a
    /// response served under `no-scripting`. True once per `(profile, epoch, device, origin,
    /// top|frame)` ever: `top` tells a top-level document from a frame (a browser may keep
    /// separate caches for the two); `epoch` is the profile's switch epoch, which moves when its
    /// last switch goes off (pages are then served as without the feature and may be stored
    /// fresh). A restart, an eviction or a flood of other origins never makes it due again.
    pub fn clear_due(&self, profile: u64, epoch: u64, dev: &str, url: &str, top: bool) -> bool {
        let Some(o) = origin_key(url) else {
            return false;
        };
        self.cleared.mark(&clear_key(profile, epoch, dev, &o, top))
    }

    /// The origin of `url` was served (or tunnelled) while shaping was suppressed, so a copy of
    /// it may have been stored under its own max-age: forget that it was cleared, for documents
    /// and frames alike, so its next shaped document response clears the cache again.
    pub fn forget_cleared(&self, profile: u64, epoch: u64, dev: &str, url: &str) {
        if let Some(o) = origin_key(url) {
            for top in [true, false] {
                self.cleared
                    .unmark(&clear_key(profile, epoch, dev, &o, top));
            }
        }
    }

    /// A frame document of `frame_url` was requested by `parent` (its `Referer`): remember the top
    /// page it sits under (the parent's own, when the parent is a frame we know). A frame of the
    /// top page's own origin is not kept: its requests already name that origin.
    pub fn note_frame_top(&self, dev: &str, frame_url: &str, parent: &str) {
        let Some(fo) = origin_key(frame_url) else {
            return;
        };
        let top = self
            .top_of(dev, parent)
            .unwrap_or_else(|| cut(parent).to_string());
        if origin_key(&top).as_deref() == Some(fo.as_str()) {
            return;
        }
        self.tops.insert(format!("{dev}\0{fo}"), top);
    }

    /// The top page a frame of `page_url`'s origin was last seen under (`None`: not a known frame).
    pub fn top_of(&self, dev: &str, page_url: &str) -> Option<String> {
        self.tops.get(&format!("{dev}\0{}", origin_key(page_url)?))
    }

    /// A top-level navigation to `url`: its origin is a top page now, not a frame.
    pub fn forget_top(&self, dev: &str, url: &str) {
        if let Some(o) = origin_key(url) {
            self.tops.invalidate(&format!("{dev}\0{o}"));
        }
    }

    /// Record a stylesheet request and return the page a request resolves to when its
    /// `Referer` names a known stylesheet (`None`: the headers alone decide).
    pub fn hint(
        &self,
        dev: &str,
        headers: &HeaderMap,
        url: &str,
        ty: RequestType,
    ) -> Option<String> {
        if ty == RequestType::Document {
            return None;
        }
        let referer = headers
            .get(REFERER)
            .and_then(|v| v.to_str().ok())
            .filter(|r| !r.is_empty());
        let hint = referer.and_then(|r| self.sheets.get(&key(dev, r)));
        if ty == RequestType::Stylesheet {
            if let Some(doc) = hint.as_deref().or(referer) {
                let k = key(dev, url);
                if self.sheets.get(&k).is_none() {
                    self.sheets.insert(k, cut(doc).to_string());
                }
            }
        }
        hint
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chain of frames (top > a > b > c, each named by the `Referer` of the next): every level
    /// resolves to the top page, a frame of the top page's own origin is no frame, and a
    /// navigation that names no parent drops what was known of that origin.
    #[test]
    fn a_chain_of_frames_resolves_to_the_top_page_at_every_level() {
        let t = PageTracker::default();
        t.note_frame_top("d", "https://a.test/x", "https://top.test/p");
        t.note_frame_top("d", "https://b.test/x", "https://a.test/x");
        t.note_frame_top("d", "https://c.test/x", "https://b.test/x");
        for f in ["https://a.test/", "https://b.test/y", "https://c.test/"] {
            assert_eq!(
                t.top_of("d", f).as_deref(),
                Some("https://top.test/p"),
                "{f}"
            );
        }
        assert_eq!(
            t.top_of("d", "https://top.test/p"),
            None,
            "the top page is no frame"
        );
        // the top page framing a document of its own origin records nothing
        t.note_frame_top("d", "https://top.test/other", "https://top.test/p");
        assert_eq!(t.top_of("d", "https://top.test/"), None);
        // another tab's chain under another top page replaces the claim (last writer wins)
        t.note_frame_top("d", "https://b.test/x", "https://other.test/");
        assert_eq!(
            t.top_of("d", "https://b.test/").as_deref(),
            Some("https://other.test/")
        );
        // a Referer-less navigation of b is forgotten
        t.forget_top("d", "https://b.test/x");
        assert_eq!(t.top_of("d", "https://b.test/"), None);
        assert_eq!(
            t.top_of("d", "https://c.test/").as_deref(),
            Some("https://top.test/p")
        );
    }

    /// A frame's top page: found by the frame's origin and device, through nested frames, never
    /// for a frame of the top page's own origin, and forgotten by a navigation to the origin.
    #[test]
    fn a_frame_origin_resolves_to_its_top_page() {
        let t = PageTracker::default();
        t.note_frame_top("d", "https://f.test/x.html", "https://top.test/p");
        assert_eq!(
            t.top_of("d", "https://F.test/y?q=1").as_deref(),
            Some("https://top.test/p")
        );
        assert_eq!(t.top_of("e", "https://f.test/"), None, "per device");
        t.note_frame_top("d", "https://g.test/", "https://f.test/x.html");
        assert_eq!(
            t.top_of("d", "https://g.test/").as_deref(),
            Some("https://top.test/p")
        );
        // A frame of the top page's own origin is no news.
        t.note_frame_top("d", "https://top.test/frame", "https://top.test/p");
        assert_eq!(t.top_of("d", "https://top.test/"), None);
        t.forget_top("d", "https://f.test/other");
        assert_eq!(t.top_of("d", "https://f.test/"), None);
        assert!(t.top_of("d", "https://g.test/").is_some());
    }
    use hyper::header::HeaderValue;

    fn hm(p: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in p {
            h.insert(
                hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn mask_of(r: Option<Recorded>) -> u8 {
        r.map_or(0, |r| r.0)
    }

    /// B3: values only ever add up, are keyed by origin (path, case and scheme default aside),
    /// and belong to one device.
    #[test]
    fn frame_switches_are_or_only_and_keyed_by_origin() {
        let t = PageTracker::default();
        t.note_frame(
            "d",
            "https://W.test/a/b?x#y",
            0b001,
            &[("t.test".into(), 0b001)],
        );
        t.note_frame(
            "d",
            "https://w.test/other",
            0b100,
            &[("u.test".into(), 0b100)],
        );
        let got = t.inherited("d", "https://w.test/").unwrap();
        assert_eq!(got.0, 0b101);
        assert_eq!(got.1.len(), 2);
        // a frame with nothing on records nothing and lifts nothing
        t.note_frame("d", "https://w.test/", 0, &[]);
        assert_eq!(mask_of(t.inherited("d", "https://w.test/x")), 0b101);
        // another origin, another device, another scheme
        assert!(t.inherited("d", "https://w2.test/").is_none());
        assert!(t.inherited("other", "https://w.test/").is_none());
        assert!(t.inherited("d", "http://w.test/").is_none());
        // hosts are capped for the log text
        for i in 0..10 {
            t.note_frame("d", "https://w.test/", 1, &[(format!("h{i}.test"), 1)]);
        }
        assert_eq!(
            t.inherited("d", "https://w.test/").unwrap().1.len(),
            crate::switches::MAX_HOSTS
        );
    }

    #[test]
    fn the_no_referrer_register_is_per_device_and_or_only() {
        let t = PageTracker::default();
        assert!(t.register("d").is_none());
        t.note_register("d", 1, &[("a.test".into(), 1)]);
        t.note_register("d", 2, &[("b.test".into(), 2)]);
        t.note_register("d", 0, &[]);
        assert_eq!(mask_of(t.register("d")), 3);
        assert!(t.register("other").is_none());
    }

    #[test]
    fn entries_expire_when_idle() {
        let t = PageTracker::with_limits(1 << 20, Duration::from_millis(80));
        t.note_frame("d", "https://w.test/", 1, &[]);
        t.note_register("d", 1, &[]);
        assert!(t.inherited("d", "https://w.test/").is_some());
        std::thread::sleep(Duration::from_millis(250));
        assert!(t.inherited("d", "https://w.test/").is_none());
        assert!(t.register("d").is_none());
    }

    /// B5: the map's memory is bounded in bytes across all devices, whatever the keys and devices.
    #[test]
    fn the_frame_map_is_bounded_in_bytes_across_devices() {
        let budget = 256 * 1024;
        let t = PageTracker::with_limits(budget, TTL);
        for i in 0..8_000 {
            let dev = format!("10.0.{}.{}", i / 250, i % 250);
            let u = format!("https://noisy{i}.test/");
            t.note_frame(&dev, &u, 1, &[(format!("host-{i}.example"), 1)]);
        }
        t.frames.run_pending_tasks();
        assert!(
            t.frames.weighted_size() <= budget,
            "{}",
            t.frames.weighted_size()
        );
        assert!(t.frames.entry_count() < 8_000);
    }

    /// A6: once per profile epoch, device, origin and kind of document.
    #[test]
    fn clear_site_data_is_due_once() {
        let t = PageTracker::default();
        let u = "https://a.test/p";
        assert!(t.clear_due(0, 0, "d", u, true));
        assert!(!t.clear_due(0, 0, "d", "https://a.test/other", true));
        assert!(!t.clear_due(0, 0, "d", u, true), "never again");
        // separate records for a frame, another device, another profile, another origin
        assert!(t.clear_due(0, 0, "d", u, false));
        assert!(t.clear_due(0, 0, "e", u, true));
        assert!(t.clear_due(7, 0, "d", u, true));
        assert!(t.clear_due(0, 0, "d", "https://b.test/", true));
        // the last switch going off moves the epoch: a copy stored since may be fresh
        assert!(t.clear_due(0, 1, "d", u, true));
        assert!(!t.clear_due(0, 1, "d", u, true));
        assert!(!t.clear_due(0, 0, "d", "not a url", true));
    }

    /// A restart (a new tracker over the same file) clears nothing again, and a flood of other
    /// origins cannot make the record forget a victim.
    #[test]
    fn the_clear_once_record_survives_restarts_and_floods() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cleared.bits");
        let t = PageTracker::persistent(path.clone());
        assert!(t.clear_due(0, 0, "d", "https://victim.test/", true));
        for i in 0..50_000 {
            t.clear_due(0, 0, "d", &format!("https://sub{i}.evil.test/"), false);
        }
        assert!(!t.clear_due(0, 0, "d", "https://victim.test/", true));
        drop(t); // saves
        assert_eq!(
            std::fs::metadata(&path).unwrap().len() as usize,
            24 + CLEARED_BITS / 8,
            "fixed size"
        );
        let t = PageTracker::persistent(path.clone());
        assert!(!t.clear_due(0, 0, "d", "https://victim.test/", true));
        assert!(!t.clear_due(0, 0, "d", "https://sub7.evil.test/", false));
        assert!(t.clear_due(0, 0, "d", "https://fresh.test/", true));
        // a damaged file starts empty
        drop(t);
        std::fs::write(&path, b"junk").unwrap();
        let t = PageTracker::persistent(path);
        assert!(t.clear_due(0, 0, "d", "https://victim.test/", true));
    }

    /// N3: a forgotten origin is cleared again, once, for documents and frames, and nobody else is.
    #[test]
    fn a_forgotten_origin_is_cleared_again_once() {
        let t = PageTracker::default();
        let u = "https://a.test/p";
        assert!(t.clear_due(0, 0, "d", u, true));
        assert!(t.clear_due(0, 0, "d", u, false));
        assert!(t.clear_due(0, 0, "d", "https://b.test/", true));
        t.forget_cleared(0, 0, "d", "https://a.test/other");
        t.forget_cleared(0, 0, "d", "not a url");
        assert!(t.clear_due(0, 0, "d", u, true));
        assert!(
            !t.clear_due(0, 0, "d", u, true),
            "once again, not every time"
        );
        assert!(t.clear_due(0, 0, "d", u, false));
        assert!(
            !t.clear_due(0, 0, "d", "https://b.test/", true),
            "untouched"
        );
        // another device or epoch is not forgotten
        assert!(t.clear_due(0, 0, "e", u, true));
        t.forget_cleared(0, 0, "d", u);
        assert!(!t.clear_due(0, 0, "e", u, true));
    }

    /// The record is zeroed and re-keyed once more than 1/8 of it is set (an over-clear is
    /// cheap), and the new key is the one that is saved.
    #[test]
    fn the_clear_once_record_is_rekeyed_when_an_eighth_full() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.bits");
        let c = Arc::new(Cleared::with_bits(Some(path.clone()), 1024));
        let keys = c.keys();
        let mut fresh = 0;
        // 128 bits is 1/8 of 1024: stay at or below it and nothing is zeroed
        for i in 0..100 {
            fresh += usize::from(c.mark(&format!("k{i}")));
        }
        assert!(fresh >= 90, "{fresh}");
        assert_eq!(keys, c.keys());
        assert!(!c.mark("k0"), "still marked");
        // push past 1/8
        for i in 100..400 {
            c.mark(&format!("k{i}"));
        }
        assert_ne!(keys, c.keys(), "re-keyed");
        assert!(
            c.count.load(Ordering::Relaxed) * FULL_DIV <= 1024 + FULL_DIV,
            "{}",
            c.count.load(Ordering::Relaxed)
        );
        // an origin marked before the re-key is due again (the safe direction)
        let mut due = 0;
        for i in 0..100 {
            due += usize::from(c.mark(&format!("k{i}")));
        }
        assert!(due >= 50, "{due}");
        // what is saved is the new key and the new bits
        c.save();
        let again = Cleared::with_bits(Some(path), 1024);
        assert_eq!(again.keys(), c.keys());
        assert_eq!(
            again.count.load(Ordering::Relaxed),
            c.count.load(Ordering::Relaxed)
        );
    }

    /// F1: forgetting a bit never takes the count below zero (the re-key can zero it between the
    /// bit and the count), and concurrent marks, forgets and re-keys leave the count equal to the
    /// bits that are set.
    #[test]
    fn forgetting_never_wraps_the_count_and_it_matches_the_bits_after_a_race() {
        let c = Arc::new(Cleared::with_bits(None, 1024));
        assert!(c.mark("a"));
        // what the re-key does between unmark's bit and its count
        c.count.store(0, Ordering::Relaxed);
        c.unmark("a");
        assert_eq!(c.count.load(Ordering::Relaxed), 0, "no wrap");
        let c = Arc::new(Cleared::with_bits(None, 1024));
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let c = c.clone();
                std::thread::spawn(move || {
                    for i in 0..20_000usize {
                        let k = format!("k{}", (i * 7 + t) % 400);
                        if i % 3 == 0 {
                            c.unmark(&k);
                        } else {
                            c.mark(&k);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let set: usize = c
            .bits
            .iter()
            .map(|w| w.load(Ordering::Relaxed).count_ones() as usize)
            .sum();
        assert_eq!(c.count.load(Ordering::Relaxed), set);
    }

    /// The hash is keyed: two records over the same marks with different keys disagree about
    /// where a key lives (so a page that cannot read the key cannot aim at a bit).
    #[test]
    fn the_clear_once_hash_depends_on_a_secret_key() {
        let (a, b) = (
            Cleared::with_bits(None, 1 << 16),
            Cleared::with_bits(None, 1 << 16),
        );
        let differ = (0..64)
            .filter(|i| a.index(a.keys(), &format!("k{i}")) != b.index(b.keys(), &format!("k{i}")))
            .count();
        assert!(differ > 50, "{differ}");
    }

    #[test]
    fn css_initiated_requests_resolve_to_the_page() {
        let t = PageTracker::default();
        let page = "https://page.test/index.html";
        assert_eq!(t.hint("d", &hm(&[]), page, RequestType::Document), None);
        // The stylesheet is referred by the page: no hint needed, but it is remembered.
        let sheet = "https://cdn.test/a.css";
        let h = hm(&[("referer", page)]);
        assert_eq!(t.hint("d", &h, sheet, RequestType::Stylesheet), None);
        // @import chain: referer is the first sheet.
        let sheet2 = "https://cdn2.test/b.css";
        let h = hm(&[("referer", sheet)]);
        assert_eq!(
            t.hint("d", &h, sheet2, RequestType::Stylesheet).as_deref(),
            Some(page)
        );
        // A font fetched by the nested sheet.
        let h = hm(&[("referer", sheet2)]);
        assert_eq!(
            t.hint("d", &h, "https://f.test/x.woff2", RequestType::Font)
                .as_deref(),
            Some(page)
        );
        // Another device does not see it.
        assert_eq!(
            t.hint("other", &h, "https://f.test/x.woff2", RequestType::Font),
            None
        );
        // A page Referer is not a sheet: no hint.
        let h = hm(&[("referer", page)]);
        assert_eq!(
            t.hint("d", &h, "https://f.test/y.png", RequestType::Image),
            None
        );
    }

    #[test]
    fn no_guessing_without_a_known_sheet() {
        let t = PageTracker::default();
        let u = "https://ads.test/p.gif";
        let cross = hm(&[("sec-fetch-site", "cross-site")]);
        assert_eq!(t.hint("d", &cross, u, RequestType::Image), None);
        assert_eq!(t.hint("d", &hm(&[]), u, RequestType::Document), None);
        assert_eq!(t.hint("d", &cross, u, RequestType::Image), None);
    }

    #[test]
    fn first_sheet_mapping_wins_and_urls_are_bounded() {
        let t = PageTracker::default();
        let sheet = "https://cdn.test/a.css";
        t.hint(
            "d",
            &hm(&[("referer", "https://one.test/")]),
            sheet,
            RequestType::Stylesheet,
        );
        t.hint(
            "d",
            &hm(&[("referer", "https://two.test/")]),
            sheet,
            RequestType::Stylesheet,
        );
        let h = hm(&[("referer", sheet)]);
        assert_eq!(
            t.hint("d", &h, "https://f.test/x.woff2", RequestType::Font)
                .as_deref(),
            Some("https://one.test/")
        );
        let long = format!("https://page.test/{}", "a".repeat(10_000));
        t.hint(
            "d",
            &hm(&[("referer", &long)]),
            "https://c.test/b.css",
            RequestType::Stylesheet,
        );
        let h = hm(&[("referer", "https://c.test/b.css")]);
        let got = t
            .hint("d", &h, "https://f.test/y", RequestType::Font)
            .unwrap();
        assert!(got.len() <= MAX_URL);
    }
}
