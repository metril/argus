//! What the proxy remembers across requests (per *device*, the key `RequestCtx::device` carries):
//!
//! * stylesheet URL -> the document that loaded it (transitively through `@import`), so a font or
//!   image fetched by CSS (`Referer` = the stylesheet) resolves to the page. The first mapping of
//!   a sheet wins, and only mappings learned from a document `Referer` or an already-known sheet
//!   are recorded. URLs are truncated to [`MAX_URL`] bytes, which bounds memory.
//! * per-site switches a frame inherits: origin of a frame document -> the document switches that
//!   were in force for it (one `u8`, only ever OR-ed), plus a per-device register for frames the
//!   browser sent no `Referer` for. Bounded in bytes and expiring when idle.
//! * the last document switches served per origin, so `Clear-Site-Data: "cache"` goes out once
//!   when a switch turns on.

use crate::request_type::RequestType;
use hyper::header::{HeaderMap, REFERER};
use std::time::Duration;

const TTL: Duration = Duration::from_secs(30 * 60);
/// Longest URL kept (keys and values are cut to it).
const MAX_URL: usize = 2048;
/// Memory the frame map may hold, across all devices: entries are weighed by the bytes of their
/// strings, so a client that rotates source addresses or opens many long URLs fills this budget
/// and no more.
const FRAMES_BUDGET: u64 = 32 * 1024 * 1024;
/// Origins the clear-once record keeps (least recently used out first).
const CLEARED_MAX: u64 = 16_384;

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
    /// `profile\0dev\0origin\0kind` -> the document switches last served there.
    cleared: moka::sync::Cache<String, u8>,
}

impl Default for PageTracker {
    fn default() -> Self {
        Self::with_limits(FRAMES_BUDGET, TTL)
    }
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
            cleared: moka::sync::Cache::builder()
                .max_capacity(CLEARED_MAX)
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
        if mask != 0 {
            self.or_into(format!("{dev}\0*"), mask, hosts);
        }
    }

    /// Is `Clear-Site-Data: "cache"` due on this frame response (A6)? `h` is the document
    /// switches of the response's own host; `top` tells a top-level document from a frame (a
    /// browser may keep separate caches for the two). True once per change of `h` to a non-zero
    /// value; a change to zero is remembered and needs no clear (switched documents are never
    /// stored). A forgotten entry only costs one more clear.
    pub fn clear_due(&self, profile: u64, dev: &str, url: &str, top: bool, h: u8) -> bool {
        let Some(o) = origin_key(url) else {
            return false;
        };
        let k = format!("{profile}\0{dev}\0{o}\0{}", u8::from(top));
        match self.cleared.get(&k) {
            Some(prev) if prev == h => false,
            None if h == 0 => false,
            _ => {
                self.cleared.insert(k, h);
                h != 0
            }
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

    /// A6: once per switch turning on, per origin, per profile, device and kind of document.
    #[test]
    fn clear_site_data_is_due_once_per_transition() {
        let t = PageTracker::default();
        let u = "https://a.test/p";
        assert!(
            !t.clear_due(0, "d", u, true, 0),
            "nothing on: no record, no clear"
        );
        assert!(t.clear_due(0, "d", u, true, 1));
        assert!(!t.clear_due(0, "d", "https://a.test/other", true, 1));
        assert!(
            t.clear_due(0, "d", u, true, 3),
            "another mask is another transition"
        );
        assert!(
            !t.clear_due(0, "d", u, true, 0),
            "turning off needs no clear"
        );
        assert!(t.clear_due(0, "d", u, true, 1), "turning on again does");
        // separate records for a frame, another device, another profile
        assert!(t.clear_due(0, "d", u, false, 1));
        assert!(t.clear_due(0, "e", u, true, 1));
        assert!(t.clear_due(7, "d", u, true, 1));
        assert!(!t.clear_due(0, "d", "not a url", true, 1));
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
