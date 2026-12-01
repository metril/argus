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
//!   table of 64-bit keyed fingerprints, saved to the state directory, so it survives a restart
//!   and has no practical false "already cleared" answers.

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
/// Fingerprint slots in the clear-once record (a power of two): 512 KiB in memory and in the
/// file, however many origins there are.
const CLEARED_SLOTS: usize = 1 << 16;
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
    /// `dev\0frame origin` -> the top pages that framed it (transitively), a few at a time.
    tops: moka::sync::Cache<String, TopSet>,
    /// `dev\0origin` -> the full URL of the top-level document last loaded from that origin (a
    /// cross-origin `Referer` carries only the origin).
    docs: moka::sync::Cache<String, Claim>,
}

/// How long two claims about one key must have stopped contradicting each other before a new
/// claim replaces them (see [`Claim`]).
const CLAIM_WINDOW: Duration = Duration::from_secs(120);

/// How many top pages are remembered for one frame origin.
const MAX_TOPS: usize = 4;

/// How long a top page stays the claim of a frame origin without a new claim that names it (a
/// frame of that origin requested under it, as its `Referer` chain shows). Reading does not
/// refresh it, so a closed tab's top lapses on its own schedule instead of living as long as
/// another tab uses the frame origin. Short on purpose: a live page's ad frames load and reload
/// within minutes (each load is a claim), and a frame that does not is a quiet one whose requests
/// then have no known top (positive `top=` rules do not match, exceptions do not lift) rather than
/// a closed tab's.
const TOP_LIVE: Duration = Duration::from_secs(10 * 60);

/// Memory the `tops` map may hold, as before the set (16384 entries of one URL of at most 2 KiB):
/// entries are weighed by the bytes of their key and tops.
const TOPS_BUDGET: u64 = 32 * 1024 * 1024;

#[allow(clippy::ptr_arg)]
fn weigh_tops(k: &String, v: &TopSet) -> u32 {
    let n = k.len() + 48 + v.tops.iter().map(|(t, _)| t.len() + 48).sum::<usize>();
    n.min(u32::MAX as usize) as u32
}

/// The top pages a frame origin was framed by, each with when it was last seen. The proxy cannot
/// tell the tabs of a browser apart, so a shared frame origin (an ad host) can sit in several at
/// once: all the live tops are kept (at most [`MAX_TOPS`], the least recently seen go first) and a
/// request of the frame origin is judged under each of them (see
/// `ExtLayers::request_decision_tops`): a rule applies if any top satisfies it, an exception lifts
/// only if every top is covered by it. Tops idle for [`TOP_LIVE`] are dropped.
#[derive(Clone, Debug, Default)]
struct TopSet {
    tops: Vec<(String, std::time::Instant)>,
}

impl TopSet {
    fn live(&self, now: std::time::Instant) -> impl Iterator<Item = &(String, std::time::Instant)> {
        self.tops
            .iter()
            .filter(move |(_, at)| now.duration_since(*at) < TOP_LIVE)
    }

    /// The set after `top` was seen.
    fn seen(&self, top: &str, now: std::time::Instant) -> TopSet {
        let mut tops: Vec<(String, std::time::Instant)> =
            self.live(now).filter(|(t, _)| t != top).cloned().collect();
        tops.push((top.to_string(), now));
        while tops.len() > MAX_TOPS {
            let oldest = (0..tops.len()).min_by_key(|&i| tops[i].1).unwrap_or(0);
            tops.remove(oldest);
        }
        TopSet { tops }
    }
}

/// What the proxy has learned about a key (`device + origin`) from the traffic: the value and
/// whether two different values were seen for it.
///
/// The proxy cannot tell the tabs of a browser apart: a request carries no tab, window or frame
/// id, only its `Referer` / `Origin` / `Sec-Fetch-*` headers, and connections are shared across
/// tabs. So when a frame origin is framed by two different top pages (or an origin is open at two
/// different pages), the claim is contradicted and the key reads as unknown, never as either
/// value: a page exception must not carry over from one tab to another. It heals when no
/// contradiction has been seen for [`CLAIM_WINDOW`] and a new claim arrives (the tab that made
/// the old one has moved on or closed), when the origin is navigated to, or by idle expiry.
#[derive(Clone, Debug)]
struct Claim {
    value: String,
    /// When the last contradiction was seen (`None`: the key was never contradicted).
    contradicted: Option<std::time::Instant>,
}

impl Claim {
    fn value(&self) -> Option<&str> {
        self.contradicted.is_none().then_some(self.value.as_str())
    }

    /// The claim after `value` was seen for the key.
    fn observe(cur: Option<Claim>, value: &str, now: std::time::Instant) -> Claim {
        match cur {
            None => Claim {
                value: value.to_string(),
                contradicted: None,
            },
            Some(c) => match c.contradicted {
                // Quiet for the whole window: a new claim replaces the old.
                Some(at) if now.duration_since(at) >= CLAIM_WINDOW => Claim {
                    value: value.to_string(),
                    contradicted: None,
                },
                _ if c.value == value => c,
                _ => Claim {
                    contradicted: Some(now),
                    ..c
                },
            },
        }
    }
}

fn observe(cache: &moka::sync::Cache<String, Claim>, key: String, value: &str) {
    use moka::ops::compute::Op;
    let now = std::time::Instant::now();
    cache
        .entry(key)
        .and_compute_with(|cur| Op::Put(Claim::observe(cur.map(|c| c.into_value()), value, now)));
}

/// The origins `Clear-Site-Data: "cache"` already went out for: a fixed-size table of 64-bit
/// keyed fingerprints (SipHash-1-3 under a random 128-bit key, over `profile, epoch, device,
/// origin, kind of document`), 8-way buckets, each fingerprint placed in the emptier of its two
/// buckets, which both derive from the fingerprint itself. "Already cleared" is answered only on
/// an exact 64-bit match, so a never-seen origin is wrongly reported as cleared with probability
/// about `entries / 2^64` (under 4e-15 at capacity) and never because of a shared bit. When both
/// buckets of a new fingerprint are full, one entry of the first is overwritten: that origin is
/// cleared once more, the safe direction (an extra clear costs a few re-downloads). The table is
/// saved to a file with its key, so what is marked stays marked across a restart, and a page
/// that cannot read the key cannot aim at a slot. A flood of other origins can evict a victim
/// only once more than [`CLEARED_SLOTS`] fingerprints exist.
struct Cleared {
    keys: (u64, u64),
    /// Fingerprints; 0 is an empty slot.
    slots: Box<[AtomicU64]>,
    /// Slots in use.
    count: AtomicUsize,
    /// Serialises inserts and removals (lookups never take it): one fingerprint, one slot.
    write: std::sync::Mutex<()>,
    path: Option<PathBuf>,
    dirty: AtomicBool,
    saving: AtomicBool,
    /// Held for the whole of a save, so a save that finds nothing dirty still waits for the one
    /// in flight (a drop must not return before the file is complete).
    io: std::sync::Mutex<()>,
}

const CLEARED_MAGIC: &[u8; 8] = b"ARGUSCL3";
/// Slots per bucket.
const WAYS: usize = 8;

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
        Self::with_slots(path, CLEARED_SLOTS)
    }

    /// `n` slots (a power of two, at least [`WAYS`]). A file of another size or format (the
    /// earlier bit-set record included) is dropped: its origins are cleared once more.
    fn with_slots(path: Option<PathBuf>, n: usize) -> Self {
        let mut keys = random_keys();
        let mut slots: Vec<AtomicU64> = (0..n).map(|_| AtomicU64::new(0)).collect();
        let stored = path.as_deref().and_then(|p| std::fs::read(p).ok());
        if let Some(b) = stored.filter(|b| b.len() == 24 + n * 8 && &b[..8] == CLEARED_MAGIC) {
            keys = (
                u64::from_le_bytes(b[8..16].try_into().expect("8 bytes")),
                u64::from_le_bytes(b[16..24].try_into().expect("8 bytes")),
            );
            for (s, c) in slots.iter_mut().zip(b[24..].chunks_exact(8)) {
                *s = AtomicU64::new(u64::from_le_bytes(c.try_into().expect("8 bytes")));
            }
        }
        let count = slots
            .iter()
            .filter(|s| s.load(Ordering::Relaxed) != 0)
            .count();
        Self {
            keys,
            slots: slots.into_boxed_slice(),
            count: AtomicUsize::new(count),
            write: std::sync::Mutex::new(()),
            path,
            dirty: AtomicBool::new(false),
            saving: AtomicBool::new(false),
            io: std::sync::Mutex::new(()),
        }
    }

    /// The keyed 64-bit fingerprint of `key` (never 0).
    fn fingerprint(&self, key: &str) -> u64 {
        let mut h = siphasher::sip::SipHasher13::new_with_keys(self.keys.0, self.keys.1);
        h.write(key.as_bytes());
        h.finish().max(1)
    }

    /// First slot of the fingerprint's two buckets (taken from different bits of it).
    fn buckets(&self, fp: u64) -> [usize; 2] {
        let nb = self.slots.len() / WAYS;
        [
            (fp as usize & (nb - 1)) * WAYS,
            ((fp >> 32) as usize & (nb - 1)) * WAYS,
        ]
    }

    fn find(&self, fp: u64) -> Option<usize> {
        self.buckets(fp)
            .into_iter()
            .find_map(|b| (b..b + WAYS).find(|&i| self.slots[i].load(Ordering::Relaxed) == fp))
    }

    fn used(&self, bucket: usize) -> usize {
        (bucket..bucket + WAYS)
            .filter(|&i| self.slots[i].load(Ordering::Relaxed) != 0)
            .count()
    }

    /// Forget `key`: its origin is cleared again the next time it is asked.
    fn unmark(self: &Arc<Self>, key: &str) {
        let fp = self.fingerprint(key);
        let was = {
            let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
            match self.find(fp) {
                Some(i) => {
                    self.slots[i].store(0, Ordering::Relaxed);
                    self.count.fetch_sub(1, Ordering::Relaxed);
                    true
                }
                None => false,
            }
        };
        if was {
            self.dirty.store(true, Ordering::Release);
            self.save_soon();
        }
    }

    /// Mark `key`; true when it was not marked before.
    fn mark(self: &Arc<Self>, key: &str) -> bool {
        let fp = self.fingerprint(key);
        if self.find(fp).is_some() {
            return false;
        }
        {
            let _w = self.write.lock().unwrap_or_else(|e| e.into_inner());
            if self.find(fp).is_some() {
                return false;
            }
            let [a, b] = self.buckets(fp);
            let target = if self.used(b) < self.used(a) { b } else { a };
            match (target..target + WAYS).find(|&i| self.slots[i].load(Ordering::Relaxed) == 0) {
                Some(i) => {
                    self.slots[i].store(fp, Ordering::Relaxed);
                    self.count.fetch_add(1, Ordering::Relaxed);
                }
                // both buckets full: overwrite one entry (its origin is cleared once more)
                None => self.slots[a + (fp >> 58) as usize % WAYS].store(fp, Ordering::Relaxed),
            }
        }
        self.dirty.store(true, Ordering::Release);
        self.save_soon();
        true
    }

    fn snapshot(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.slots.len() * 8);
        out.extend_from_slice(CLEARED_MAGIC);
        out.extend_from_slice(&self.keys.0.to_le_bytes());
        out.extend_from_slice(&self.keys.1.to_le_bytes());
        for s in self.slots.iter() {
            out.extend_from_slice(&s.load(Ordering::Relaxed).to_le_bytes());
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

/// Is `url` just an origin (`scheme://authority`, with no path but `/`, no query)? That is all a
/// cross-origin `Referer` carries, so such a URL may stand for any page of the origin.
pub fn is_origin_form(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let path = rest.find(['/', '?', '#']).map_or("", |i| &rest[i..]);
    path.is_empty() || path == "/"
}

/// The origin of `url` as a URL (`scheme://authority/`), or `None`.
pub fn origin_url(url: &str) -> Option<String> {
    origin_key(url)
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
                .weigher(weigh_tops)
                .max_capacity(TOPS_BUDGET)
                .time_to_idle(ttl)
                .build(),
            docs: moka::sync::Cache::builder()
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
    /// fresh). A restart never makes it due again, nor does a flood of other origins unless it
    /// exceeds the record's capacity (some entries are then cleared once more).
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
    /// page it sits under (the parent's own tops, when the parent is a frame we know). A frame of
    /// the top page's own origin is not kept: its requests already name that origin. Several top
    /// pages may frame one origin (see [`TopSet`]).
    pub fn note_frame_top(&self, dev: &str, frame_url: &str, parent: &str) {
        let Some(fo) = origin_key(frame_url) else {
            return;
        };
        let key = format!("{dev}\0{fo}");
        let now = std::time::Instant::now();
        let parents = match self.tops_of(dev, parent) {
            Some(t) => t,
            None => vec![cut(parent).to_string()],
        };
        if parents.is_empty() {
            // The parent is a frame whose tops lapsed: no top is known for this one either (it
            // is a frame, not a page of its own), and the parent's URL is no stand-in.
            self.tops.entry(key).and_compute_with(|cur| {
                use moka::ops::compute::Op;
                Op::Put(cur.map(|c| c.into_value()).unwrap_or_default())
            });
            return;
        }
        for top in parents {
            if origin_key(&top).as_deref() == Some(fo.as_str()) {
                continue;
            }
            self.tops.entry(key.clone()).and_compute_with(|cur| {
                use moka::ops::compute::Op;
                let set = cur.map(|c| c.into_value()).unwrap_or_default();
                Op::Put(set.seen(&top, now))
            });
        }
    }

    /// The top pages a frame of `page_url`'s origin is live under, the most recently claimed
    /// first: `None` when the origin is no known frame (the page is its own top), `Some(empty)`
    /// when it was a frame but no top is live any more (no top is known: the page's own URL is no
    /// stand-in). Reading does not refresh a top.
    pub fn tops_of(&self, dev: &str, page_url: &str) -> Option<Vec<String>> {
        let set = self
            .tops
            .get(&format!("{dev}\0{}", origin_key(page_url)?))?;
        let mut live: Vec<(String, std::time::Instant)> =
            set.live(std::time::Instant::now()).cloned().collect();
        live.sort_by_key(|(_, at)| std::cmp::Reverse(*at));
        Some(live.into_iter().map(|(t, _)| t).collect())
    }

    /// A top-level navigation to `url`: its origin is a top page now, not a frame.
    pub fn forget_top(&self, dev: &str, url: &str) {
        if let Some(o) = origin_key(url) {
            self.tops.invalidate(&format!("{dev}\0{o}"));
        }
    }

    /// A top-level document of `url` was requested: the origin shows this page now (see
    /// [`Self::page_of`]).
    pub fn note_page(&self, dev: &str, url: &str) {
        if let Some(o) = origin_key(url) {
            observe(
                &self.docs,
                format!("{dev}\0{o}"),
                cut(url.split('#').next().unwrap_or(url)),
            );
        }
    }

    /// The full URL of the page of `origin_url`'s origin (a cross-origin `Referer` names only the
    /// origin): the top-level document last loaded from it, when no other page of that origin was
    /// loaded meanwhile. `None`: unknown, or two pages of the origin are open (the proxy cannot
    /// tell which one asks).
    pub fn page_of(&self, dev: &str, origin_url: &str) -> Option<String> {
        self.docs
            .get(&format!("{dev}\0{}", origin_key(origin_url)?))?
            .value()
            .map(str::to_string)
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

    /// The only live top of `url`'s origin (`None`: no known frame, none live, or several).
    fn only(t: &PageTracker, dev: &str, url: &str) -> Option<String> {
        match t.tops_of(dev, url) {
            Some(v) if v.len() == 1 => v.into_iter().next(),
            _ => None,
        }
    }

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
                only(&t, "d", f).as_deref(),
                Some("https://top.test/p"),
                "{f}"
            );
        }
        assert_eq!(
            t.tops_of("d", "https://top.test/p"),
            None,
            "the top page is no frame"
        );
        // the top page framing a document of its own origin records nothing
        t.note_frame_top("d", "https://top.test/other", "https://top.test/p");
        assert_eq!(t.tops_of("d", "https://top.test/"), None);
        // another page framing the same origin adds a second live top (a tab the proxy cannot
        // tell from the first), and what hangs below b gets it too once it is framed again
        t.note_frame_top("d", "https://b.test/x", "https://other.test/");
        let mut b = t.tops_of("d", "https://b.test/").unwrap();
        b.sort();
        assert_eq!(b, ["https://other.test/", "https://top.test/p"]);
        t.note_frame_top("d", "https://c.test/x", "https://b.test/x");
        let mut c = t.tops_of("d", "https://c.test/").unwrap();
        c.sort();
        assert_eq!(c, ["https://other.test/", "https://top.test/p"]);
        // a navigation to b of its own forgets what was known of it, and it starts afresh
        t.forget_top("d", "https://b.test/x");
        assert_eq!(t.tops_of("d", "https://b.test/"), None);
        t.note_frame_top("d", "https://b.test/x", "https://other.test/");
        assert_eq!(
            only(&t, "d", "https://b.test/").as_deref(),
            Some("https://other.test/")
        );
    }

    /// The tops of a frame origin are a bounded set of live pages: the least recently seen go
    /// when it is full, and one idle for the live time lapses; nothing live reads as `Some(empty)`
    /// (a frame whose tops lapsed), never as the frame's own page.
    #[test]
    fn the_tops_of_a_frame_origin_are_bounded_and_lapse_when_idle() {
        let t0 = std::time::Instant::now();
        let mut set = TopSet::default();
        for i in 0..MAX_TOPS + 2 {
            set = set.seen(
                &format!("https://t{i}.test/"),
                t0 + Duration::from_secs(i as u64),
            );
        }
        let now = t0 + Duration::from_secs(10);
        let live: Vec<&str> = set.live(now).map(|(t, _)| t.as_str()).collect();
        assert_eq!(live.len(), MAX_TOPS, "capped");
        assert!(
            !live.contains(&"https://t0.test/") && !live.contains(&"https://t1.test/"),
            "the oldest went first: {live:?}"
        );
        // Seeing a top again refreshes it instead of adding a second one.
        let again = set.seen("https://t3.test/", now);
        assert_eq!(again.live(now).count(), MAX_TOPS);
        // Idle tops lapse; the one seen last stays.
        let later = now + TOP_LIVE - Duration::from_secs(1);
        let live: Vec<&str> = again.live(later).map(|(t, _)| t.as_str()).collect();
        assert_eq!(live, ["https://t3.test/"]);
        assert_eq!(set.seen("https://t9.test/", later).live(later).count(), 1);
        assert_eq!(set.live(now + TOP_LIVE * 2).count(), 0);
        assert_eq!(
            again.live(now + TOP_LIVE).count(),
            0,
            "idle for the whole live time"
        );
    }

    /// A frame's top page: found by the frame's origin and device, through nested frames, never
    /// for a frame of the top page's own origin, and forgotten by a navigation to the origin.
    #[test]
    fn a_frame_origin_resolves_to_its_top_page() {
        let t = PageTracker::default();
        t.note_frame_top("d", "https://f.test/x.html", "https://top.test/p");
        assert_eq!(
            only(&t, "d", "https://F.test/y?q=1").as_deref(),
            Some("https://top.test/p")
        );
        assert_eq!(t.tops_of("e", "https://f.test/"), None, "per device");
        t.note_frame_top("d", "https://g.test/", "https://f.test/x.html");
        assert_eq!(
            only(&t, "d", "https://g.test/").as_deref(),
            Some("https://top.test/p")
        );
        // A frame of the top page's own origin is no news.
        t.note_frame_top("d", "https://top.test/frame", "https://top.test/p");
        assert_eq!(t.tops_of("d", "https://top.test/"), None);
        t.forget_top("d", "https://f.test/other");
        assert_eq!(t.tops_of("d", "https://f.test/"), None);
        assert!(t.tops_of("d", "https://g.test/").is_some());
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
        for i in 0..20_000 {
            t.clear_due(0, 0, "d", &format!("https://sub{i}.evil.test/"), false);
        }
        assert!(!t.clear_due(0, 0, "d", "https://victim.test/", true));
        drop(t); // saves
        assert_eq!(
            std::fs::metadata(&path).unwrap().len() as usize,
            24 + CLEARED_SLOTS * 8,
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

    fn rnd(seed: &mut u64) -> u64 {
        // splitmix64: deterministic pseudo-random origins
        *seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A full-capacity record never reports a never-seen origin as cleared (the old bit set did,
    /// with probability set bits / total bits), and an origin it still holds stays cleared.
    #[test]
    fn a_full_record_never_reports_a_new_origin_as_cleared() {
        let c = Arc::new(Cleared::new(None));
        let mut seed = 1;
        for i in 0..CLEARED_SLOTS * 9 / 10 {
            assert!(c.mark(&format!("in{i}\0{}", rnd(&mut seed))));
        }
        assert!(c.count.load(Ordering::Relaxed) > CLEARED_SLOTS * 8 / 10);
        for _ in 0..250_000 {
            assert!(c.mark(&format!("new\0{}", rnd(&mut seed))), "false cleared");
        }
        // (far past capacity now) the record never holds more than its slots
        assert!(c.count.load(Ordering::Relaxed) <= CLEARED_SLOTS);
        // pure lookups of never-seen keys on a full record
        for _ in 0..250_000 {
            assert!(c
                .find(c.fingerprint(&format!("probe\0{}", rnd(&mut seed))))
                .is_none());
        }
    }

    /// When both buckets are full the new origin is recorded and an old one is dropped: the
    /// record errs toward clearing again, never toward "already cleared".
    #[test]
    fn eviction_errs_toward_clearing() {
        let c = Arc::new(Cleared::with_slots(None, 64));
        let mut seed = 7;
        let keys: Vec<String> = (0..2000).map(|_| format!("k{}", rnd(&mut seed))).collect();
        for k in &keys {
            assert!(c.mark(k), "a new origin is always due");
            assert!(!c.mark(k), "and recorded right away");
        }
        assert!(c.count.load(Ordering::Relaxed) <= 64);
        let held = keys.iter().filter(|k| !c.mark(k)).count();
        assert!(held <= 64, "{held}");
        let again = keys.iter().filter(|k| c.mark(k)).count();
        assert!(
            again >= 2000 - 64 - 64,
            "{again}: evicted origins are due again"
        );
    }

    /// A save and a reload keep what is marked, with the key; a removed origin stays removed.
    #[test]
    fn the_clear_once_record_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.bits");
        let c = Arc::new(Cleared::with_slots(Some(path.clone()), 1024));
        for i in 0..300 {
            assert!(c.mark(&format!("k{i}")));
        }
        c.unmark("k5");
        c.save();
        let again = Arc::new(Cleared::with_slots(Some(path), 1024));
        assert_eq!(again.keys, c.keys);
        assert_eq!(again.count.load(Ordering::Relaxed), 299);
        assert!(again.mark("k5"), "forgotten stays forgotten");
        assert!((0..300)
            .filter(|&i| i != 5)
            .all(|i| !again.mark(&format!("k{i}"))));
    }

    /// The earlier bit-set file (other magic, other size) is dropped: the record starts empty
    /// and the first save replaces it.
    #[test]
    fn an_old_bit_set_file_is_discarded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cleared.bits");
        let mut old = b"ARGUSCL2".to_vec();
        old.extend_from_slice(&[0xff; 16 + (1 << 22) / 8]);
        std::fs::write(&path, &old).unwrap();
        let t = PageTracker::persistent(path.clone());
        assert!(t.clear_due(0, 0, "d", "https://a.test/", true));
        assert!(!t.clear_due(0, 0, "d", "https://a.test/", true));
        drop(t);
        assert_eq!(
            std::fs::metadata(&path).unwrap().len() as usize,
            24 + CLEARED_SLOTS * 8
        );
        let t = PageTracker::persistent(path);
        assert!(!t.clear_due(0, 0, "d", "https://a.test/", true));
    }

    /// Concurrent marks and forgets keep the count equal to the slots in use, and one fingerprint
    /// never takes two slots.
    #[test]
    fn concurrent_marks_and_forgets_keep_the_record_consistent() {
        let c = Arc::new(Cleared::with_slots(None, 1024));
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
        let mut used: Vec<u64> = c
            .slots
            .iter()
            .map(|s| s.load(Ordering::Relaxed))
            .filter(|&f| f != 0)
            .collect();
        assert_eq!(c.count.load(Ordering::Relaxed), used.len());
        used.sort_unstable();
        used.dedup();
        assert_eq!(
            used.len(),
            c.count.load(Ordering::Relaxed),
            "duplicate slot"
        );
    }

    /// The hash is keyed: two records with different keys disagree about a key's fingerprint
    /// (so a page that cannot read the key cannot aim at a slot).
    #[test]
    fn the_clear_once_hash_depends_on_a_secret_key() {
        let (a, b) = (
            Cleared::with_slots(None, 1 << 10),
            Cleared::with_slots(None, 1 << 10),
        );
        let differ = (0..64)
            .filter(|i| a.fingerprint(&format!("k{i}")) != b.fingerprint(&format!("k{i}")))
            .count();
        assert_eq!(differ, 64);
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

    /// A contradicted claim heals only after the window has passed without contradiction.
    #[test]
    fn a_contradicted_claim_heals_after_a_quiet_window() {
        let t0 = std::time::Instant::now();
        let a = Claim::observe(None, "https://top1/", t0);
        assert_eq!(a.value(), Some("https://top1/"));
        let same = Claim::observe(Some(a.clone()), "https://top1/", t0);
        assert_eq!(same.value(), Some("https://top1/"));
        let c = Claim::observe(Some(a), "https://top2/", t0);
        assert_eq!(c.value(), None);
        // a contradiction keeps it contradicted, whichever value comes
        let soon = t0 + CLAIM_WINDOW / 2;
        assert_eq!(
            Claim::observe(Some(c.clone()), "https://top1/", soon).value(),
            None
        );
        assert_eq!(
            Claim::observe(Some(c.clone()), "https://top2/", soon).value(),
            None
        );
        // after a quiet window the next claim replaces it
        let later = t0 + CLAIM_WINDOW;
        assert_eq!(
            Claim::observe(Some(c), "https://top2/", later).value(),
            Some("https://top2/")
        );
    }

    /// The full URL of the page an origin shows is known from the last top-level document, and
    /// not when two pages of the origin were loaded.
    #[test]
    fn the_page_of_an_origin_is_known_unless_two_pages_of_it_were_loaded() {
        let t = PageTracker::default();
        assert_eq!(t.page_of("d", "https://x.test/"), None);
        t.note_page("d", "https://x.test/a?b=1#frag");
        assert_eq!(
            t.page_of("d", "https://x.test/").as_deref(),
            Some("https://x.test/a?b=1")
        );
        assert_eq!(t.page_of("e", "https://x.test/"), None, "another device");
        t.note_page("d", "https://x.test/a?b=1");
        assert_eq!(
            t.page_of("d", "https://x.test/").as_deref(),
            Some("https://x.test/a?b=1")
        );
        t.note_page("d", "https://x.test/other");
        assert_eq!(
            t.page_of("d", "https://x.test/"),
            None,
            "two pages: unknown"
        );
    }

    #[test]
    fn an_origin_form_url_is_one_with_no_path_but_a_slash() {
        for u in ["https://x.test", "https://x.test/", "http://x.test:8080/"] {
            assert!(is_origin_form(u), "{u}");
        }
        for u in [
            "https://x.test/a",
            "https://x.test/?q=1",
            "https://x.test/#f",
            "x.test",
        ] {
            assert!(!is_origin_form(u), "{u}");
        }
    }

    fn key(dev: &str, origin: &str) -> String {
        format!("{dev}\0{origin}")
    }

    fn ago(secs: u64) -> std::time::Instant {
        std::time::Instant::now() - Duration::from_secs(secs)
    }

    /// Reading a frame origin's tops does not refresh them: a top lapses TOP_LIVE after the last
    /// claim that named it, whoever else uses the frame origin; the most recent comes first.
    #[test]
    fn reading_does_not_refresh_a_top_and_the_newest_comes_first() {
        let t = PageTracker::default();
        let k = key("d", "https://f.test/");
        t.tops.insert(
            k.clone(),
            TopSet {
                tops: vec![
                    ("https://old.test/".into(), ago(TOP_LIVE.as_secs() - 30)),
                    ("https://new.test/".into(), ago(1)),
                    ("https://mid.test/".into(), ago(60)),
                ],
            },
        );
        for _ in 0..3 {
            assert_eq!(
                t.tops_of("d", "https://f.test/x").unwrap(),
                [
                    "https://new.test/",
                    "https://mid.test/",
                    "https://old.test/"
                ]
            );
        }
        let stamps: Vec<_> = t
            .tops
            .get(&k)
            .unwrap()
            .tops
            .iter()
            .map(|(_, at)| *at)
            .collect();
        assert!(
            stamps[0].elapsed() >= Duration::from_secs(TOP_LIVE.as_secs() - 30),
            "the oldest stamp is untouched by the reads"
        );
        // Past the live time the top is gone without anything having refreshed it.
        t.tops.insert(
            k,
            TopSet {
                tops: vec![("https://gone.test/".into(), ago(TOP_LIVE.as_secs() + 1))],
            },
        );
        assert_eq!(t.tops_of("d", "https://f.test/"), Some(vec![]));
    }

    /// A frame under a parent whose tops lapsed has no known top: not the parent's URL, and not
    /// "a page of its own" either.
    #[test]
    fn a_frame_under_a_parent_with_no_live_top_has_no_top() {
        let t = PageTracker::default();
        t.tops.insert(
            key("d", "https://parent.test/"),
            TopSet {
                tops: vec![("https://top.test/".into(), ago(TOP_LIVE.as_secs() + 5))],
            },
        );
        assert_eq!(t.tops_of("d", "https://parent.test/"), Some(vec![]));
        t.note_frame_top("d", "https://child.test/f", "https://parent.test/p");
        assert_eq!(
            t.tops_of("d", "https://child.test/"),
            Some(vec![]),
            "a frame with no known top"
        );
        // A parent that is no frame is the top page itself.
        t.note_frame_top("d", "https://child2.test/f", "https://page.test/p");
        assert_eq!(
            t.tops_of("d", "https://child2.test/"),
            Some(vec!["https://page.test/p".to_string()])
        );
    }

    /// The map of tops is bounded in bytes, as it was before it held a set per origin.
    #[test]
    fn the_tops_map_is_bounded_in_bytes() {
        let long = format!("https://t.test/{}", "x".repeat(2000));
        let set = (0..MAX_TOPS).fold(TopSet::default(), |s, i| {
            s.seen(&format!("{long}{i}"), std::time::Instant::now())
        });
        let w = weigh_tops(&"d\0https://f.test/".to_string(), &set) as u64;
        assert!(w > 8000 && w < 9000, "{w}");
        let t = PageTracker::default();
        let n = (TOPS_BUDGET / w) as usize + 2000;
        for i in 0..n {
            t.tops
                .insert(key("d", &format!("https://f{i}.test/")), set.clone());
        }
        t.tops.run_pending_tasks();
        assert!(
            t.tops.weighted_size() <= TOPS_BUDGET,
            "{}",
            t.tops.weighted_size()
        );
        assert!(t.tops.entry_count() < n as u64, "entries were evicted");
    }
}
