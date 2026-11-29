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

/// Proof that a tag was issued by this install, for this site, under this mask: a keyed MAC over
/// (host, mask, tag), so an origin can neither write a mark nor replay one for another mask or
/// another site (the key never leaves the install). The MAC is per site and per tag, so it is no
/// identifier a page can carry from one site to another.
pub(crate) struct Marker<'a> {
    host: &'a str,
    mac: &'a (dyn Fn(&str) -> String + Sync),
}

impl<'a> Marker<'a> {
    pub(crate) fn new(host: &'a str, mac: &'a (dyn Fn(&str) -> String + Sync)) -> Self {
        Self { host, mac }
    }

    fn tag(&self, mask: u8, inner: &str) -> String {
        (self.mac)(&format!(
            "etag\n{}\n{mask}\n{inner}",
            self.host.to_ascii_lowercase()
        ))
    }
}

/// The `ETag` a document under switch mask `mask` is sent with: weak when `weaken`, and carrying
/// the mask with its proof, so a copy made under one set of switches is never revalidated into
/// another (a 304 would keep the stored `Content-Security-Policy`, or lack it). Mask 0 adds
/// nothing: a copy made under no switch needs no protection, and every tag the origin sent that
/// already contains the mark text is escaped, so no origin tag can pose as one of ours.
pub(crate) fn mark_etag(etag: &str, mask: u8, weaken: bool, m: &Marker) -> String {
    let mut out = if etag.contains(MARK) {
        etag.replace(MARK, "~argu_")
    } else {
        etag.to_string()
    };
    if weaken && !out.starts_with("W/") {
        out = format!("W/{out}");
    }
    if mask != 0 && out.ends_with('"') {
        let mac = m.tag(mask, &out);
        out.pop();
        out = format!("{out}{MARK}{mask}.{mac}\"");
    }
    out
}

/// Escape the mark text in an entity tag (the origin's own, on a response Argus does not mark).
pub(crate) fn escape_etag(etag: &str) -> Option<String> {
    etag.contains(MARK).then(|| etag.replace(MARK, "~argu_"))
}

/// Split our mark off one entity tag: the tag as the origin knows it and the mask it was made
/// under. Anything without a valid proof (unmarked, forged, made for another site) is mask 0.
fn unmark(tag: &str, m: &Marker) -> (String, u8) {
    if let Some(body) = tag.strip_suffix('"') {
        if let Some(i) = body.rfind(MARK) {
            if let Some((digits, mac)) = body[i + MARK.len()..].split_once('.') {
                if let Ok(mask) = digits.parse::<u8>() {
                    let inner = format!("{}\"", &body[..i]);
                    let want = m.tag(mask, &inner);
                    let same = want.len() == mac.len()
                        && want
                            .bytes()
                            .zip(mac.bytes())
                            .fold(0u8, |a, (x, y)| a | (x ^ y))
                            == 0;
                    if mask != 0 && same {
                        return (inner, mask);
                    }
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
///
/// Returns `true` when the browser sent a validator and none that Argus can prove was made under
/// this mask went upstream. An origin's `304` to such a request says nothing about the browser's
/// copy (it was not asked about it), so the caller must not pass it on.
#[must_use]
pub(crate) fn strip_conditionals(headers: &mut HeaderMap, mask: u8, m: &Marker) -> bool {
    use hyper::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH};
    let inm = headers
        .get(IF_NONE_MATCH)
        .map(|v| v.to_str().ok().map(str::to_string));
    let drop_all = |headers: &mut HeaderMap| {
        headers.remove(IF_NONE_MATCH);
        headers.remove(IF_MODIFIED_SINCE);
        true
    };
    match inm {
        Some(Some(list)) => {
            if list.trim() == "*" {
                return mask != 0 && drop_all(headers);
            }
            let kept: Vec<String> = list
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .filter_map(|t| {
                    let (orig, tm) = unmark(t, m);
                    (tm == mask).then_some(orig)
                })
                .collect();
            if kept.is_empty() {
                drop_all(headers)
            } else {
                if let Ok(v) = hyper::header::HeaderValue::from_str(&kept.join(", ")) {
                    headers.insert(IF_NONE_MATCH, v);
                }
                false
            }
        }
        // Not valid text: cannot be judged.
        Some(None) => drop_all(headers),
        None => mask != 0 && headers.remove(IF_MODIFIED_SINCE).is_some(),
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
pub(crate) fn strip_marks(headers: &mut HeaderMap, m: &Marker) {
    use hyper::header::{HeaderValue, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, RANGE};
    let marked = |v: &HeaderValue| {
        v.to_str()
            .map(|s| s.contains(MARK) && s.split(',').any(|t| unmark(t.trim(), m).1 != 0))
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
        .map(|l| {
            l.split(',')
                .map(|t| unmark(t.trim(), m).0)
                .collect::<Vec<_>>()
        });
    if let Some(plain) = if_match {
        if let Ok(v) = HeaderValue::from_str(&plain.join(", ")) {
            headers.insert(IF_MATCH, v);
        }
    }
}

/// Is a response with this `Content-Type` one a browser may show as a document (or runs as one:
/// SVG and XML documents run script)? No type counts: the browser sniffs.
pub(crate) fn document_like(content_type: Option<&str>) -> bool {
    content_type.is_none_or(|ct| {
        let ct = ct.to_ascii_lowercase();
        ct.contains("html") || ct.contains("xml") || ct.contains("svg")
    })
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

    fn key_a(m: &str) -> String {
        blake3::hash(format!("A{m}").as_bytes()).to_hex()[..16].to_string()
    }
    fn key_b(m: &str) -> String {
        blake3::hash(format!("B{m}").as_bytes()).to_hex()[..16].to_string()
    }

    #[test]
    fn etags_carry_the_switch_mask() {
        let m = Marker::new("a.test", &key_a);
        assert_eq!(mark_etag("\"abc\"", 0, false, &m), "\"abc\"");
        assert_eq!(mark_etag("\"abc\"", 0, true, &m), "W/\"abc\"");
        let t = mark_etag("\"abc\"", 3, true, &m);
        assert!(t.starts_with("W/\"abc~argus3.") && t.ends_with('"'));
        assert_eq!(unmark(&t, &m), ("W/\"abc\"".to_string(), 3));
        assert_eq!(unmark("\"abc\"", &m), ("\"abc\"".to_string(), 0));
        assert_eq!(unmark("\"a~argusx\"", &m), ("\"a~argusx\"".to_string(), 0));
    }

    /// N2: an origin cannot write a mark, replay one for another mask, or lift one from another
    /// site; a tag of its own that looks marked is escaped on the way out.
    #[test]
    fn an_origin_cannot_forge_a_mark() {
        let m = Marker::new("a.test", &key_a);
        // a bare mark, and one with a made-up proof
        assert_eq!(unmark("\"x~argus1\"", &m).1, 0);
        assert_eq!(unmark("\"x~argus1.0000000000000000\"", &m).1, 0);
        // a genuine mark for mask 1 does not pass as mask 3, nor on another site or install
        let real = mark_etag("\"x\"", 1, false, &m);
        assert_eq!(unmark(&real, &m).1, 1);
        let other_mask = real.replace("argus1.", "argus3.");
        assert_eq!(unmark(&other_mask, &m).1, 0);
        assert_eq!(unmark(&real, &Marker::new("b.test", &key_a)).1, 0);
        assert_eq!(unmark(&real, &Marker::new("a.test", &key_b)).1, 0);
        // the origin replays a tag it saw (at mask 0 it is escaped, so it never verifies later)
        let stored = mark_etag(&real, 0, false, &m);
        assert!(!stored.contains(MARK));
        assert_eq!(unmark(&stored, &m).1, 0);
        // and at mask 3 the replay is wrapped, so only the outer mark counts
        let wrapped = mark_etag(&real, 3, false, &m);
        assert_eq!(unmark(&wrapped, &m).1, 3);
        assert_eq!(escape_etag("\"x~argus1\"").as_deref(), Some("\"x~argu_1\""));
        assert_eq!(escape_etag("\"x\""), None);
    }

    #[test]
    fn conditionals_survive_only_under_the_same_mask() {
        let m = Marker::new("a.test", &key_a);
        let t3 = mark_etag("\"abc\"", 3, true, &m);
        let t1 = mark_etag("\"abc\"", 1, true, &m);
        let h = |inm: Option<&str>, ims: bool| {
            let mut hm = HeaderMap::new();
            if let Some(v) = inm {
                hm.insert("if-none-match", v.parse().unwrap());
            }
            if ims {
                hm.insert(
                    "if-modified-since",
                    "Wed, 21 Oct 2015 07:28:00 GMT".parse().unwrap(),
                );
            }
            hm
        };
        // same mask: marks removed, origin can answer 304, nothing altered
        let mut hd = h(Some(&t3), true);
        assert!(!strip_conditionals(&mut hd, 3, &m));
        assert_eq!(hd["if-none-match"], "W/\"abc\"");
        assert!(hd.contains_key("if-modified-since"));
        // switch turned off: the marked copy is not revalidated (and a 304 must not pass)
        let mut hd = h(Some(&t3), true);
        assert!(strip_conditionals(&mut hd, 0, &m));
        assert!(hd.is_empty());
        // switch turned on: an unmarked copy is of unknown mask
        let mut hd = h(Some("\"abc\""), true);
        assert!(strip_conditionals(&mut hd, 3, &m));
        assert!(hd.is_empty());
        // another mask
        let mut hd = h(Some(&t1), false);
        assert!(strip_conditionals(&mut hd, 3, &m));
        assert!(hd.is_empty());
        // no switch at all: untouched
        let mut hd = h(Some("\"abc\""), true);
        assert!(!strip_conditionals(&mut hd, 0, &m));
        assert_eq!(hd.len(), 2);
        // a list keeps the tags of the current mask
        let mut hd = h(Some(&format!("\"x\", {t3}")), false);
        assert!(!strip_conditionals(&mut hd, 3, &m));
        assert_eq!(hd["if-none-match"], "W/\"abc\"");
        // a date alone cannot tell its mask
        let mut hd = h(None, true);
        assert!(strip_conditionals(&mut hd, 3, &m));
        assert!(hd.is_empty());
        let mut hd = h(None, true);
        assert!(!strip_conditionals(&mut hd, 0, &m));
        assert_eq!(hd.len(), 1);
        // `*` is no proof under a switch
        let mut hd = h(Some("*"), true);
        assert!(strip_conditionals(&mut hd, 1, &m));
        assert!(hd.is_empty());
        // nothing sent, nothing altered
        assert!(!strip_conditionals(&mut h(None, false), 3, &m));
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
        let m = Marker::new("a.test", &key_a);
        let t = mark_etag("\"a\"", 3, true, &m);
        let mut h = HeaderMap::new();
        h.insert(
            "if-none-match",
            V::from_str(&format!("{t}, \"b\"")).unwrap(),
        );
        h.insert(
            "if-modified-since",
            V::from_static("Sat, 01 Jan 2000 00:00:00 GMT"),
        );
        h.insert("if-match", V::from_str(&format!("{t}, *")).unwrap());
        h.insert("if-range", V::from_str(&t).unwrap());
        h.insert("range", V::from_static("bytes=0-1"));
        strip_marks(&mut h, &m);
        assert!(h.get("if-none-match").is_none() && h.get("if-modified-since").is_none());
        assert!(h.get("if-range").is_none() && h.get("range").is_none());
        assert_eq!(h["if-match"], "W/\"a\", *");
        // unmarked validators stay, and so does a tag that only looks marked
        let mut h = HeaderMap::new();
        h.insert("if-none-match", V::from_static("\"b~argus3.00\""));
        h.insert("range", V::from_static("bytes=0-1"));
        strip_marks(&mut h, &m);
        assert_eq!(h["if-none-match"], "\"b~argus3.00\"");
        assert!(h.get("range").is_some());
    }

    #[test]
    fn document_like_types() {
        assert!(document_like(None));
        assert!(document_like(Some("text/html; charset=utf-8")));
        assert!(document_like(Some("application/xhtml+xml")));
        assert!(document_like(Some("image/svg+xml")));
        assert!(!document_like(Some("application/json")));
        assert!(!document_like(Some("image/png")));
    }
}
