//! Per-site switches on the request path (see `common::switches`).
//!
//! A profile with no switch turned on has `None` in its live cell: the whole cost is one atomic
//! load. With switches the table is walked at most once per request, on the page's host, and only
//! for a request type some turned-on switch can affect ([`relevant`]). A page Argus is off for
//! (the "Argus on this site" switch or an `@@...$document` exception) is left alone: it outranks
//! every switch, as uBO's trusted sites do.

use crate::request_ctx::Profile;
use crate::request_type::RequestType;
use common::switches::{bits, Switch, SwitchTable};
use hyper::header::HeaderMap;
use std::sync::Arc;

/// The switches a request of this type can be affected by: scripts and workers, web fonts, CSP
/// reports, and the documents whose response carries the page-level effects.
pub(crate) fn relevant(rtype: RequestType, csp_report: bool) -> u8 {
    match rtype {
        RequestType::Script => bits::SCRIPTING,
        RequestType::Font => bits::REMOTE_FONTS,
        RequestType::Document | RequestType::Subdocument => {
            bits::SCRIPTING | bits::REMOTE_FONTS | bits::COSMETIC
        }
        RequestType::Ping if csp_report => bits::CSP_REPORTS,
        _ => 0,
    }
}

/// Is this POST a CSP violation report (`report-uri` / `report-to`)? uBO's `csp_report` type.
pub(crate) fn is_csp_report(method: &hyper::Method, headers: &HeaderMap) -> bool {
    *method == hyper::Method::POST
        && headers
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| {
                let ct = ct.split(';').next().unwrap_or("").trim();
                ct.eq_ignore_ascii_case("application/csp-report")
                    || ct.eq_ignore_ascii_case("application/reports+json")
            })
}

/// Switches that are on for a page, with the table they came from (for the log line).
pub(crate) struct Hit {
    pub on: u8,
    /// The pages that contributed, each with the switches on for it.
    hosts: Vec<(String, u8)>,
    table: Arc<SwitchTable>,
}

impl Hit {
    /// The rule text a block by `sw` is logged with: uBO's `no-scripting: example.com true`.
    pub fn rule(&self, sw: Switch) -> String {
        let host = self
            .hosts
            .iter()
            .find(|(_, on)| on & sw.bit() != 0)
            .map_or("", |(h, _)| h.as_str());
        format!("{}: {} true", sw.name(), self.table.scope_of(host, sw))
    }
}

/// Which switches in `want` are on for the host of `eval_url`, unless Argus is off for
/// `trust_url`'s page. `None` costs one atomic load when the profile has no switch on, and
/// nothing more for a request no turned-on switch can affect.
pub(crate) fn lookup(profile: &Profile, want: u8, eval_url: &str, trust_url: &str) -> Option<Hit> {
    let cell = profile.switches.as_ref()?;
    let guard = cell.load();
    let table = guard.as_ref()?;
    if table.any_on() & want == 0 {
        return None;
    }
    cell.note_walk();
    let raw = filter_engine::RequestMatcher::host_of(eval_url);
    if raw.is_empty() {
        return None;
    }
    // `example.com.` is the same site as `example.com`: the walk never reaches it otherwise.
    let host = raw.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let on = table.eval(&host, want);
    if on == 0 || crate::filtering::urlskip_suppressed(profile, trust_url) {
        return None;
    }
    Some(Hit {
        on,
        hosts: vec![(host, on)],
        table: table.clone(),
    })
}

/// Fail-closed evaluation over every page a request may belong to: its direct source page
/// followed by the recorded top-level pages (see `PageTracker::tops_of`). A switch is on when it
/// is on for any of them, and never off because of a recorded top: the proxy cannot tie a frame
/// to one tab, so a lifted switch could be another site's doing. A page Argus is off for
/// contributes nothing.
pub(crate) fn lookup_pages(profile: &Profile, want: u8, pages: &[&str]) -> Option<Hit> {
    let cell = profile.switches.as_ref()?;
    let guard = cell.load();
    let table = guard.as_ref()?;
    if table.any_on() & want == 0 {
        return None;
    }
    let mut seen: Vec<String> = Vec::new();
    let mut hosts: Vec<(String, u8)> = Vec::new();
    let mut on = 0u8;
    for page in pages {
        let raw = filter_engine::RequestMatcher::host_of(page);
        let host = raw.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || seen.contains(&host) {
            continue;
        }
        seen.push(host.clone());
        cell.note_walk();
        let here = table.eval(&host, want);
        if here != 0 && !crate::filtering::urlskip_suppressed(profile, page) {
            on |= here;
            hosts.push((host, here));
        }
    }
    (on != 0).then(|| Hit {
        on,
        hosts,
        table: table.clone(),
    })
}

/// The part of `on` that changes a document's response (its policy header, `<noscript>`,
/// cosmetics). Pop-ups, CSP reports and large media do not.
pub(crate) fn document_mask(on: u8) -> u8 {
    on & (bits::SCRIPTING | bits::REMOTE_FONTS | bits::COSMETIC)
}

const MARK: &str = "~argus";

/// The `ETag` a document under switch mask `mask` is sent with: weak, and carrying the mask, so
/// a copy made under one set of switches is never revalidated into another (a 304 would keep
/// the stored `Content-Security-Policy`, or lack it). Mask 0 adds nothing.
pub(crate) fn mark_etag(etag: &str, mask: u8, weaken: bool) -> String {
    let weak = etag.starts_with("W/");
    let mut out = if weaken && !weak {
        format!("W/{etag}")
    } else {
        etag.to_string()
    };
    if mask != 0 {
        if let Some(q) = out.strip_suffix('"') {
            out = format!("{q}{MARK}{mask}\"");
        }
    }
    out
}

/// Split the mark off one entity tag: the original tag and the mask it was made under.
fn unmark(tag: &str) -> (String, u8) {
    if let Some(body) = tag.strip_suffix('"') {
        if let Some(i) = body.rfind(MARK) {
            let digits = &body[i + MARK.len()..];
            if let Ok(m) = digits.parse::<u8>() {
                if m != 0 {
                    return (format!("{}\"", &body[..i]), m);
                }
            }
        }
    }
    (tag.to_string(), 0)
}

/// Make a conditional document request honest about the switches: the browser's copy answers
/// only if it was made under the current mask. Entity tags in `If-None-Match` made under another
/// mask are dropped, the others lose their mark so the origin can still answer `304`; when no
/// tag is left, `If-None-Match` and `If-Modified-Since` go, and the origin sends the page. A
/// copy with only a date (no tag) cannot tell its mask, so under any mask its date is dropped.
pub(crate) fn strip_conditionals(headers: &mut HeaderMap, mask: u8) {
    use hyper::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH};
    let inm = headers
        .get(IF_NONE_MATCH)
        .map(|v| v.to_str().ok().map(str::to_string));
    match inm {
        Some(Some(list)) => {
            if list.trim() == "*" {
                return;
            }
            let kept: Vec<String> = list
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .filter_map(|t| {
                    let (orig, m) = unmark(t);
                    (m == mask).then_some(orig)
                })
                .collect();
            if kept.is_empty() {
                headers.remove(IF_NONE_MATCH);
                headers.remove(IF_MODIFIED_SINCE);
            } else if let Ok(v) = hyper::header::HeaderValue::from_str(&kept.join(", ")) {
                headers.insert(IF_NONE_MATCH, v);
            }
        }
        // Not valid text: cannot be judged.
        Some(None) => {
            headers.remove(IF_NONE_MATCH);
            headers.remove(IF_MODIFIED_SINCE);
        }
        None => {
            if mask != 0 {
                headers.remove(IF_MODIFIED_SINCE);
            }
        }
    }
}

/// Keep the mark off the wire for every request, whatever its type: a `fetch`, XHR, prefetch or
/// service-worker request for a document URL reuses the stored (marked) entry, and the mark
/// would tell the origin that the user runs Argus and which switches are on. Marked tags in
/// `If-Match` are restored to the origin's own tag. A marked tag in `If-None-Match` or `If-Range`
/// cannot be answered by the origin (the stored body is Argus's, not the origin's), so the
/// validators go with it (`If-None-Match` and `If-Modified-Since`; `If-Range` and `Range`) and
/// the origin sends a whole, fresh response. Documents go through [`strip_conditionals`] first,
/// which compares the mask.
pub(crate) fn strip_marks(headers: &mut HeaderMap) {
    use hyper::header::{HeaderValue, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, RANGE};
    let marked = |v: &HeaderValue| {
        v.to_str()
            .map(|s| s.split(',').any(|t| unmark(t.trim()).1 != 0))
            .unwrap_or(false)
    };
    if headers.get(IF_NONE_MATCH).is_some_and(marked) {
        headers.remove(IF_NONE_MATCH);
        headers.remove(IF_MODIFIED_SINCE);
    }
    if headers.get(IF_RANGE).is_some_and(marked) {
        headers.remove(IF_RANGE);
        headers.remove(RANGE);
    }
    let if_match = headers
        .get(IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .filter(|l| l.contains(MARK))
        .map(|l| l.split(',').map(|t| unmark(t.trim()).0).collect::<Vec<_>>());
    if let Some(plain) = if_match {
        if let Ok(v) = HeaderValue::from_str(&plain.join(", ")) {
            headers.insert(IF_MATCH, v);
        }
    }
}

/// The `Content-Security-Policy` a document gets for the switches on. A separate header: the
/// browser enforces the intersection with whatever policy the site sends.
///
/// `no-scripting` is `script-src 'nonce-<n>'` when Argus put script tags with that nonce in the
/// document (cosmetic runtime, scriptlets, panel, userscripts keep working, as uBO's content
/// scripts do under its switch) and `script-src 'none'` otherwise. Never `'strict-dynamic'`: a
/// script the page inserts must not inherit trust. It stops what the request-side block cannot
/// see: inline code and handlers, `eval`, scripts of a third-party frame or fetched without a
/// `Referer`, and scripts from the browser cache. uBO's `script-src http: https:` leaves those
/// open (it relies on webRequest knowing the tab).
///
/// `no-remote-fonts` is `font-src 'none'`: uBO's `font-src *` stops `data:` fonts and its request
/// block the remote ones; one directive does both, cached fonts included.
pub(crate) fn document_csp(on: u8, nonce: Option<&str>) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if on & bits::SCRIPTING != 0 {
        parts.push(match nonce {
            Some(n) => format!("script-src 'nonce-{n}'"),
            None => "script-src 'none'".to_string(),
        });
    }
    if on & bits::REMOTE_FONTS != 0 {
        parts.push("font-src 'none'".to_string());
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A profile whose live cell holds `text` (the store is dropped with the test's temp dir
    /// only after the cell was filled; the cell needs nothing else).
    fn profile(text: &str) -> Profile {
        let dir = tempfile::tempdir().unwrap();
        let db = common::db::Db::open(dir.path()).unwrap();
        let store = common::switches::SwitchStore::open(&db);
        store
            .import(0, text, common::switches::ImportMode::Replace)
            .unwrap();
        Profile::new(0, 0, Arc::new(filter_engine::SharedEngine::new()))
            .with_switches(Some(store.cell(0)))
    }

    #[test]
    fn request_types_map_to_the_switches_that_can_affect_them() {
        assert_eq!(relevant(RequestType::Script, false), bits::SCRIPTING);
        assert_eq!(relevant(RequestType::Font, false), bits::REMOTE_FONTS);
        assert_eq!(relevant(RequestType::Ping, true), bits::CSP_REPORTS);
        assert_eq!(relevant(RequestType::Ping, false), 0);
        assert_eq!(relevant(RequestType::Image, false), 0);
        assert_eq!(relevant(RequestType::Xhr, false), 0);
        assert_eq!(
            relevant(RequestType::Document, false),
            bits::SCRIPTING | bits::REMOTE_FONTS | bits::COSMETIC
        );
    }

    #[test]
    fn csp_report_detection() {
        let mut h = HeaderMap::new();
        h.insert("content-type", "application/csp-report".parse().unwrap());
        assert!(is_csp_report(&hyper::Method::POST, &h));
        assert!(!is_csp_report(&hyper::Method::GET, &h));
        h.insert(
            "content-type",
            "application/reports+json; charset=utf-8".parse().unwrap(),
        );
        assert!(is_csp_report(&hyper::Method::POST, &h));
        h.insert("content-type", "text/ping".parse().unwrap());
        assert!(!is_csp_report(&hyper::Method::POST, &h));
        assert!(!is_csp_report(&hyper::Method::POST, &HeaderMap::new()));
    }

    #[test]
    fn etags_carry_the_switch_mask() {
        assert_eq!(mark_etag("\"abc\"", 0, false), "\"abc\"");
        assert_eq!(mark_etag("\"abc\"", 0, true), "W/\"abc\"");
        assert_eq!(mark_etag("\"abc\"", 3, true), "W/\"abc~argus3\"");
        assert_eq!(mark_etag("W/\"abc\"", 3, false), "W/\"abc~argus3\"");
        assert_eq!(unmark("W/\"abc~argus3\""), ("W/\"abc\"".to_string(), 3));
        assert_eq!(unmark("\"abc\""), ("\"abc\"".to_string(), 0));
        assert_eq!(unmark("\"a~argusx\""), ("\"a~argusx\"".to_string(), 0));
    }

    #[test]
    fn conditionals_survive_only_under_the_same_mask() {
        let h = |inm: Option<&str>, ims: bool| {
            let mut m = HeaderMap::new();
            if let Some(v) = inm {
                m.insert("if-none-match", v.parse().unwrap());
            }
            if ims {
                m.insert(
                    "if-modified-since",
                    "Wed, 21 Oct 2015 07:28:00 GMT".parse().unwrap(),
                );
            }
            m
        };
        // same mask: marks removed, origin can answer 304
        let mut m = h(Some("W/\"abc~argus3\""), true);
        strip_conditionals(&mut m, 3);
        assert_eq!(m["if-none-match"], "W/\"abc\"");
        assert!(m.contains_key("if-modified-since"));
        // switch turned off: the marked copy is not revalidated
        let mut m = h(Some("W/\"abc~argus3\""), true);
        strip_conditionals(&mut m, 0);
        assert!(m.is_empty());
        // switch turned on: an unmarked copy is not revalidated
        let mut m = h(Some("\"abc\""), true);
        strip_conditionals(&mut m, 3);
        assert!(m.is_empty());
        // another mask
        let mut m = h(Some("W/\"abc~argus1\""), false);
        strip_conditionals(&mut m, 3);
        assert!(m.is_empty());
        // no switch at all: untouched
        let mut m = h(Some("\"abc\""), true);
        strip_conditionals(&mut m, 0);
        assert_eq!(m.len(), 2);
        // a list keeps the tags of the current mask
        let mut m = h(Some("\"x\", W/\"y~argus3\""), false);
        strip_conditionals(&mut m, 3);
        assert_eq!(m["if-none-match"], "W/\"y\"");
        // a date alone cannot tell its mask
        let mut m = h(None, true);
        strip_conditionals(&mut m, 3);
        assert!(m.is_empty());
        let mut m = h(None, true);
        strip_conditionals(&mut m, 0);
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn document_csp_text() {
        assert_eq!(document_csp(0, None), None);
        assert_eq!(document_csp(bits::POPUPS | bits::COSMETIC, Some("n")), None);
        assert_eq!(
            document_csp(bits::SCRIPTING, None).as_deref(),
            Some("script-src 'none'")
        );
        assert_eq!(
            document_csp(bits::SCRIPTING, Some("AbC+/=")).as_deref(),
            Some("script-src 'nonce-AbC+/='")
        );
        assert_eq!(
            document_csp(bits::REMOTE_FONTS, Some("n")).as_deref(),
            Some("font-src 'none'")
        );
        assert_eq!(
            document_csp(bits::SCRIPTING | bits::REMOTE_FONTS, None).as_deref(),
            Some("script-src 'none', font-src 'none'")
        );
    }

    #[test]
    fn lookup_walks_only_when_a_set_switch_can_apply() {
        let none = Profile::new(0, 0, Arc::new(filter_engine::SharedEngine::new()));
        assert!(lookup(&none, bits::SCRIPTING, "https://a.test/", "https://a.test/").is_none());
        let p = profile("no-scripting: a.test true\n");
        let cell = p.switches.clone().unwrap();
        // fonts cannot be affected by the one switch that is on: no walk
        assert!(lookup(&p, bits::REMOTE_FONTS, "https://a.test/", "https://a.test/").is_none());
        assert_eq!(cell.walks(), 0);
        // a page that is not the site: one walk, no hit
        assert!(lookup(&p, bits::SCRIPTING, "https://b.test/x", "https://b.test/x").is_none());
        assert_eq!(cell.walks(), 1);
        let hit = lookup(
            &p,
            bits::SCRIPTING,
            "https://WWW.A.test:8443/x",
            "https://a.test/",
        )
        .unwrap();
        assert_eq!(hit.on, bits::SCRIPTING);
        assert_eq!(hit.rule(Switch::Scripting), "no-scripting: a.test true");
        assert_eq!(cell.walks(), 2);
        // no page host (a cross-site request without Referer): nothing to look up
        assert!(lookup(&p, bits::SCRIPTING, "", "").is_none());
        // a fully qualified name is the same site
        let hit = lookup(
            &p,
            bits::SCRIPTING,
            "https://www.a.test./x",
            "https://a.test./",
        )
        .unwrap();
        assert_eq!(hit.on, bits::SCRIPTING);
    }

    /// Cost of the gate per request; run with `--release --ignored --nocapture`.
    #[test]
    #[ignore]
    fn gate_cost() {
        use std::hint::black_box;
        use std::time::Instant;
        let none = Profile::new(0, 0, Arc::new(filter_engine::SharedEngine::new()));
        let empty = profile("");
        let off = profile("no-popups: a.test true\n");
        let on = profile("no-scripting: * true\nno-scripting: ok.test false\n");
        let n = 5_000_000u32;
        let time = |name: &str, p: &Profile| {
            let t = Instant::now();
            let mut hits = 0u32;
            for _ in 0..n {
                hits += lookup(
                    black_box(p),
                    black_box(bits::SCRIPTING),
                    black_box("https://www.example.com/page"),
                    black_box("https://www.example.com/page"),
                )
                .is_some() as u32;
            }
            println!(
                "GATE {name}: {:.1} ns/request ({hits} hits)",
                t.elapsed().as_nanos() as f64 / n as f64
            );
        };
        time("no cell", &none);
        time("cell, no switch on (the usual profile)", &empty);
        time("switches on, none for this request type", &off);
        time("switches on, walk and hit", &on);
    }

    #[test]
    fn marks_never_stay_on_conditional_headers() {
        use hyper::header::HeaderValue as V;
        let mut h = HeaderMap::new();
        h.insert("if-none-match", V::from_static("W/\"a~argus3\", \"b\""));
        h.insert(
            "if-modified-since",
            V::from_static("Sat, 01 Jan 2000 00:00:00 GMT"),
        );
        h.insert("if-match", V::from_static("W/\"a~argus3\", *"));
        h.insert("if-range", V::from_static("W/\"a~argus3\""));
        h.insert("range", V::from_static("bytes=0-1"));
        strip_marks(&mut h);
        assert!(h.get("if-none-match").is_none() && h.get("if-modified-since").is_none());
        assert!(h.get("if-range").is_none() && h.get("range").is_none());
        assert_eq!(h["if-match"], "W/\"a\", *");
        // unmarked validators stay
        let mut h = HeaderMap::new();
        h.insert("if-none-match", V::from_static("\"b\""));
        h.insert("range", V::from_static("bytes=0-1"));
        strip_marks(&mut h);
        assert_eq!(h["if-none-match"], "\"b\"");
        assert!(h.get("range").is_some());
    }
}
