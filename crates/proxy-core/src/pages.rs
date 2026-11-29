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
use std::sync::Arc;
use std::time::Duration;

const TTL: Duration = Duration::from_secs(30 * 60);
/// Longest URL kept (keys and values are cut to it).
const MAX_URL: usize = 2048;

/// Most top-level pages one frame key remembers (the same embed open in several tabs).
const MAX_TOPS: usize = 4;
/// Frame keys one device may hold, and devices tracked: one device's frames cannot evict another
/// device's.
const DOCS_PER_DEVICE: u64 = 4_096;
const DEVICES: u64 = 4_096;

/// What a frame key (a frame document's URL or origin) is known to belong to.
#[derive(Clone)]
struct Entry {
    /// Written by a top-level navigation: the key is itself a top-level page, so no frame may
    /// repoint it while the entry lives.
    top_doc: bool,
    /// The top-level pages of the tabs this frame was seen in (newest last).
    tops: Vec<String>,
}

type Docs = moka::sync::Cache<String, Entry>;

pub struct PageTracker {
    sheets: moka::sync::Cache<String, String>,
    /// Per device: frame document (its URL and its origin) -> the top-level pages it belongs to.
    docs: moka::sync::Cache<String, Arc<Docs>>,
}

impl Default for PageTracker {
    fn default() -> Self {
        Self {
            sheets: moka::sync::Cache::builder()
                .max_capacity(16_384)
                .time_to_idle(TTL)
                .build(),
            docs: moka::sync::Cache::builder()
                .max_capacity(DEVICES)
                .time_to_idle(TTL)
                .build(),
        }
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

/// The key of a frame URL inside one device's frame map.
fn key_of(url: &str) -> String {
    cut(url.split('#').next().unwrap_or(url)).to_string()
}

/// `scheme://authority/` of a URL (the form a cross-origin `Referer` takes), or `None`.
fn origin_key(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    Some(format!("{scheme}://{authority}/"))
}

impl PageTracker {
    fn dev_docs(&self, dev: &str) -> Arc<Docs> {
        self.docs.get_with(dev.to_string(), || {
            Arc::new(
                moka::sync::Cache::builder()
                    .max_capacity(DOCS_PER_DEVICE)
                    .time_to_idle(TTL)
                    .build(),
            )
        })
    }

    /// Remember a frame document with its top-level pages: a top-level navigation is its own
    /// page; a sub-frame inherits the pages its parent (named by `source`: `Referer`) belongs
    /// to. Unknown parent: nothing is recorded. Keyed by URL and by origin, because a
    /// cross-origin `Referer` carries only the origin.
    ///
    /// A top-level navigation always writes its keys. A sub-frame never overwrites a key a
    /// top-level navigation wrote while that entry lives, and only adds to what another
    /// sub-frame wrote (the same embed in two tabs keeps both tops, up to [`MAX_TOPS`]).
    pub fn note_frame(&self, dev: &str, ty: RequestType, url: &str, source: &str) {
        let docs = self.dev_docs(dev);
        let keys = || {
            origin_key(url)
                .into_iter()
                .chain(std::iter::once(cut(url).to_string()))
                .map(|u| key_of(&u))
                .collect::<Vec<_>>()
        };
        match ty {
            RequestType::Document => {
                let e = Entry {
                    top_doc: true,
                    tops: vec![cut(url).to_string()],
                };
                for k in keys() {
                    docs.insert(k, e.clone());
                }
            }
            RequestType::Subdocument => {
                let tops = self.tops_of(dev, source);
                if tops.is_empty() {
                    return;
                }
                for k in keys() {
                    docs.entry(k).and_compute_with(|cur| {
                        use moka::ops::compute::Op;
                        let mut e = match cur {
                            Some(c) if c.value().top_doc => return Op::Nop,
                            Some(c) => c.into_value(),
                            None => Entry {
                                top_doc: false,
                                tops: Vec::new(),
                            },
                        };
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
    /// unknown). One page unless the same frame is open under several tops (an embed shown in
    /// two tabs): the proxy sees no tab, so a caller must treat every one as possible.
    pub fn tops_of(&self, dev: &str, source: &str) -> Vec<String> {
        if source.is_empty() {
            return Vec::new();
        }
        let Some(docs) = self.docs.get(dev) else {
            return Vec::new();
        };
        let mut out: Vec<String> = Vec::new();
        let by_origin = origin_key(source).filter(|o| o != source);
        for k in std::iter::once(key_of(source)).chain(by_origin.map(|o| key_of(&o))) {
            if let Some(e) = docs.get(&k) {
                for t in e.tops {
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
        // evil frames the bank (Referer: evil): the bank stays its own page
        t.note_frame("d", RequestType::Subdocument, bank, evil);
        assert_eq!(t.tops_of("d", bank), vec![bank.to_string()]);
        // the bank's own child frame resolves to the bank
        t.note_frame("d", RequestType::Subdocument, "https://w.test/f", bank);
        assert_eq!(t.tops_of("d", "https://w.test/"), vec![bank.to_string()]);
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
        for i in 0..10 {
            let top = format!("https://t{i}.test/");
            t.note_frame("d", RequestType::Document, &top, &top);
            t.note_frame("d", RequestType::Subdocument, yt, &top);
        }
        assert_eq!(t.tops_of("d", yt).len(), MAX_TOPS);
    }

    #[test]
    fn one_device_cannot_evict_another() {
        let t = PageTracker::default();
        let top = "https://a.test/";
        t.note_frame("quiet", RequestType::Document, top, top);
        for i in 0..(DOCS_PER_DEVICE * 2) {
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
