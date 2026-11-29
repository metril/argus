//! Which page a request belongs to when its own headers do not say.
//!
//! Browsers spread one page over many connections, so the state is per *device* (the key
//! `RequestCtx::device` already carries). One bounded, expiring map: stylesheet URL -> the
//! document that loaded it (transitively through `@import`), so a font or image fetched by CSS
//! (`Referer` = the stylesheet) resolves to the page. The first mapping of a sheet wins, and
//! only mappings learned from a document `Referer` or an already-known sheet are recorded.
//! URLs are truncated to [`MAX_URL`] bytes, which bounds memory.

use crate::request_type::RequestType;
use hyper::header::{HeaderMap, REFERER};
use std::time::Duration;

const TTL: Duration = Duration::from_secs(30 * 60);
/// Longest URL kept (keys and values are cut to it).
const MAX_URL: usize = 2048;

/// Most inherited top-level pages one frame key remembers (the same embed open in several tabs).
/// A page's own entry is not counted and never evicted.
const MAX_TOPS: usize = 16;
/// Memory the frame map may hold, across all devices: entries are weighed by the bytes of their
/// strings, so a client that rotates source addresses or opens many long URLs fills this budget
/// and no more.
const DOCS_BUDGET: u64 = 32 * 1024 * 1024;

/// What a frame key (a frame document's URL or origin) is known to belong to.
#[derive(Clone, Default)]
struct Entry {
    /// Set by a top-level navigation to this key: the page itself. Only ever replaced by
    /// another navigation, never evicted by frames.
    own: Option<String>,
    /// The top-level pages of the tabs this frame was seen in (newest last). Only ever grows by
    /// union: no navigation or frame lifts a page a frame inherited (the proxy cannot tie a frame
    /// to one tab, so a switch on any page it may belong to applies).
    tops: Vec<String>,
}

#[allow(clippy::ptr_arg)] // the cache's key type is `String`
fn weigh(k: &String, e: &Entry) -> u32 {
    let n = k.len()
        + 64
        + e.own.as_ref().map_or(0, String::len)
        + e.tops.iter().map(|t| t.len() + 24).sum::<usize>();
    n.min(u32::MAX as usize) as u32
}

pub struct PageTracker {
    sheets: moka::sync::Cache<String, String>,
    /// Per device (`dev\0key`): frame document (its URL and its origin) -> the top-level pages
    /// it belongs to. One cache for every device, bounded in bytes.
    docs: moka::sync::Cache<String, Entry>,
}

impl Default for PageTracker {
    fn default() -> Self {
        Self::with_budget(DOCS_BUDGET)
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

/// `scheme://authority/` of a URL (the form a cross-origin `Referer` takes), or `None`.
fn origin_key(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    Some(format!("{scheme}://{authority}/"))
}

impl PageTracker {
    fn with_budget(bytes: u64) -> Self {
        Self {
            sheets: moka::sync::Cache::builder()
                .max_capacity(16_384)
                .time_to_idle(TTL)
                .build(),
            docs: moka::sync::Cache::builder()
                .weigher(weigh)
                .max_capacity(bytes)
                .time_to_idle(TTL)
                .build(),
        }
    }

    /// Remember a frame document with its top-level pages: a top-level navigation is its own
    /// page; a sub-frame inherits the pages its parent (named by `source`: `Referer`) belongs
    /// to. Unknown parent: nothing is recorded. Keyed by URL and by origin, because a
    /// cross-origin `Referer` carries only the origin.
    ///
    /// Nothing is ever overwritten: a navigation sets the key's own page and keeps what frames
    /// inherited, a sub-frame adds to the key (up to [`MAX_TOPS`], oldest first out) and leaves
    /// its own page alone.
    pub fn note_frame(&self, dev: &str, ty: RequestType, url: &str, source: &str) {
        let keys: Vec<String> = origin_key(url)
            .into_iter()
            .chain(std::iter::once(cut(url).to_string()))
            .map(|u| key(dev, &u))
            .collect();
        match ty {
            RequestType::Document => {
                for k in keys {
                    self.docs.entry(k).and_compute_with(|cur| {
                        use moka::ops::compute::Op;
                        let mut e = cur.map(|c| c.into_value()).unwrap_or_default();
                        e.own = Some(cut(url).to_string());
                        Op::Put(e)
                    });
                }
            }
            RequestType::Subdocument => {
                let tops = self.tops_of(dev, source);
                if tops.is_empty() {
                    return;
                }
                for k in keys {
                    self.docs.entry(k).and_compute_with(|cur| {
                        use moka::ops::compute::Op;
                        let mut e = cur.map(|c| c.into_value()).unwrap_or_default();
                        for t in &tops {
                            e.tops.retain(|x| x != t);
                            e.tops.push(t.clone());
                        }
                        let extra = e.tops.len().saturating_sub(MAX_TOPS);
                        e.tops.drain(..extra);
                        Op::Put(e)
                    });
                }
            }
            _ => {}
        }
    }

    /// The top-level pages of the tabs a request with this `source` page may belong to (empty:
    /// unknown): the page itself when it was navigated to, then every page that framed it. The
    /// proxy sees no tab, so a caller must treat every one as possible.
    pub fn tops_of(&self, dev: &str, source: &str) -> Vec<String> {
        if source.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<String> = Vec::new();
        let by_origin = origin_key(source).filter(|o| o != source);
        for k in std::iter::once(source.to_string()).chain(by_origin) {
            if let Some(e) = self.docs.get(&key(dev, &k)) {
                for t in e.own.into_iter().chain(e.tops) {
                    if !out.contains(&t) {
                        out.push(t);
                    }
                }
            }
        }
        out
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

    #[test]
    fn frames_resolve_to_the_top_level_page() {
        let t = PageTracker::default();
        let top = "https://top.test/page";
        t.note_frame("d", RequestType::Document, top, top);
        // A child frame: cross-origin Referer carries only the origin.
        let child = "https://child.test/f1";
        t.note_frame("d", RequestType::Subdocument, child, "https://top.test/");
        assert_eq!(t.tops_of("d", child), vec![top.to_string()]);
        // A grandchild frame inside the child (same-origin Referer: the full URL).
        let grand = "https://grand.test/f2";
        t.note_frame("d", RequestType::Subdocument, grand, child);
        assert_eq!(t.tops_of("d", grand), vec![top.to_string()]);
        // A script the grandchild loads names the grandchild as its Referer (origin only).
        assert_eq!(t.tops_of("d", "https://grand.test/"), vec![top.to_string()]);
        // Unknown parent: nothing is guessed; no Referer; another device.
        t.note_frame(
            "d",
            RequestType::Subdocument,
            "https://x.test/",
            "https://unknown.test/",
        );
        assert!(t.tops_of("d", "https://x.test/").is_empty());
        assert!(t.tops_of("d", "").is_empty());
        assert!(t.tops_of("other", child).is_empty());
    }

    #[test]
    fn a_frame_never_repoints_a_top_level_page() {
        let t = PageTracker::default();
        let bank = "https://bank.test/";
        let evil = "https://evil.test/";
        t.note_frame("d", RequestType::Document, bank, bank);
        t.note_frame("d", RequestType::Document, evil, evil);
        // evil frames the bank (Referer: evil): the bank stays its own page, first
        t.note_frame("d", RequestType::Subdocument, bank, evil);
        assert_eq!(t.tops_of("d", bank)[0], bank);
        // the bank's own child frame resolves to the bank
        t.note_frame("d", RequestType::Subdocument, "https://w.test/f", bank);
        assert_eq!(t.tops_of("d", "https://w.test/")[0], bank.to_string());
    }

    /// N4: a top-level navigation to a framed page, or more tops than the bound, never lifts a
    /// page the frame inherited.
    #[test]
    fn a_navigation_or_a_flood_of_tops_never_lifts_an_inherited_page() {
        let t = PageTracker::default();
        let bank = "https://bank.test/";
        let w = "https://widget.test/";
        t.note_frame("d", RequestType::Document, bank, bank);
        t.note_frame("d", RequestType::Subdocument, w, bank);
        // evil opens the widget as a top-level page
        t.note_frame("d", RequestType::Document, w, w);
        let got = t.tops_of("d", w);
        assert!(got.contains(&bank.to_string()) && got.contains(&w.to_string()));
        // the widget's own page is never pushed out either, nor by sub-frame floods of other tops
        for i in 0..(MAX_TOPS * 3) {
            let top = format!("https://t{i}.test/");
            t.note_frame("d", RequestType::Document, &top, &top);
            t.note_frame("d", RequestType::Subdocument, w, &top);
        }
        let got = t.tops_of("d", w);
        assert!(got.contains(&w.to_string()));
        assert!(got.len() <= MAX_TOPS + 1);
    }

    #[test]
    fn one_embed_in_two_tabs_keeps_both_tops() {
        let t = PageTracker::default();
        let (a, b) = ("https://a.test/", "https://b.test/");
        t.note_frame("d", RequestType::Document, a, a);
        t.note_frame("d", RequestType::Document, b, b);
        let yt = "https://yt.test/embed/1";
        t.note_frame("d", RequestType::Subdocument, yt, a);
        t.note_frame("d", RequestType::Subdocument, yt, b);
        let mut got = t.tops_of("d", "https://yt.test/");
        got.sort();
        assert_eq!(got, vec![a.to_string(), b.to_string()]);
        // bounded
        for i in 0..40 {
            let top = format!("https://t{i}.test/");
            t.note_frame("d", RequestType::Document, &top, &top);
            t.note_frame("d", RequestType::Subdocument, yt, &top);
        }
        assert_eq!(t.tops_of("d", yt).len(), MAX_TOPS);
    }

    /// N3: the frame map's memory is bounded across all devices, whatever the keys and devices.
    #[test]
    fn the_frame_map_is_bounded_in_bytes_across_devices() {
        let budget = 256 * 1024;
        let t = PageTracker::with_budget(budget);
        let pad = "p".repeat(2000);
        for i in 0..4_000 {
            // a new "device" (source address) each time, long URLs
            let dev = format!("10.0.{}.{}", i / 250, i % 250);
            let u = format!("https://noisy{i}.test/{pad}");
            t.note_frame(&dev, RequestType::Document, &u, &u);
            t.note_frame(&dev, RequestType::Subdocument, &format!("{u}f"), &u);
        }
        t.docs.run_pending_tasks();
        assert!(
            t.docs.weighted_size() <= budget,
            "weighted {}",
            t.docs.weighted_size()
        );
        assert!(t.docs.entry_count() < 4_000);
    }

    #[test]
    fn a_moderate_flood_from_one_device_leaves_another_alone() {
        let t = PageTracker::default();
        let top = "https://a.test/";
        t.note_frame("quiet", RequestType::Document, top, top);
        for i in 0..8_192 {
            let u = format!("https://noisy.test/{i}");
            t.note_frame("noisy", RequestType::Document, &u, &u);
        }
        t.docs.run_pending_tasks();
        assert_eq!(t.tops_of("quiet", top), vec![top.to_string()]);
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
