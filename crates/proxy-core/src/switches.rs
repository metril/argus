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

/// Most hosts a recorded entry keeps for the log text.
pub(crate) const MAX_HOSTS: usize = 4;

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

    /// The pages that contributed (at most [`MAX_HOSTS`]), with the switches each one has on.
    pub fn hosts(&self) -> &[(String, u8)] {
        &self.hosts
    }

    /// What "large media" means in this table (KiB).
    pub fn large_media_kib(&self) -> u32 {
        self.table.large_media_kib
    }
}

/// `no-large-media` is on for the page of an image or media request: what the response stage needs
/// to judge the answer.
pub(crate) struct LargeMedia {
    /// The switch's log text: `no-large-media: example.com true`.
    pub rule: String,
    /// The threshold (KiB).
    pub kib: u32,
    /// The page host the switch was evaluated for (the key of the click-to-load allowances).
    pub page: String,
}

/// Is `no-large-media` on for the page `source` (the request's page: its `Referer`, or the page
/// the tracker knows for a stylesheet-initiated or referrer-less request) of an image or media
/// request? Costs one atomic load on a profile with no switch table, and one AND on a table
/// without the switch.
pub(crate) fn large_media(
    profile: &Profile,
    rtype: RequestType,
    source: &str,
) -> Option<LargeMedia> {
    if !matches!(rtype, RequestType::Image | RequestType::Media) {
        return None;
    }
    let hit = lookup(profile, bits::LARGE_MEDIA, source, source)?;
    (hit.on & bits::LARGE_MEDIA != 0).then(|| LargeMedia {
        rule: hit.rule(Switch::LargeMedia),
        kib: hit.large_media_kib(),
        page: hit
            .hosts()
            .first()
            .map(|(h, _)| h.clone())
            .unwrap_or_default(),
    })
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
    let (host, on) = eval_host(profile, cell, table, want, eval_url, trust_url)?;
    Some(Hit {
        on,
        hosts: vec![(host, on)],
        table: table.clone(),
    })
}

/// One walk of the table for the host of `eval_url`.
fn eval_host(
    profile: &Profile,
    cell: &common::switches::SwitchCell,
    table: &SwitchTable,
    want: u8,
    eval_url: &str,
    trust_url: &str,
) -> Option<(String, u8)> {
    cell.note_walk();
    let host = table_host(eval_url)?;
    let on = table.eval(&host, want);
    // Only Argus being off for the page outranks a switch (uBO: the power button). A static
    // `@@||x^$document` exception does not: uBO's `injectCSP` asks `filterScripting`, which
    // checks the trusted-sites list and its own switches, never a `$document` filter
    // (`traffic.js` `injectCSP`, `pagestore.js` `filterScripting`).
    if on == 0 || crate::filtering::site_off(profile, trust_url) {
        return None;
    }
    Some((host, on))
}

/// The host a switch table is asked about: lower case, no trailing dot (`example.com.` is the
/// same site as `example.com`: the walk never reaches it otherwise).
fn table_host(url: &str) -> Option<String> {
    let raw = filter_engine::RequestMatcher::host_of(url);
    let host = raw.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// A response of `url`'s origin leaves while shaping is suppressed (the engine or the listener is
/// off, the host is bypassed or tunnelled, Argus is off for the site) or the request is only
/// tunnelled: when `no-scripting` is on for the host itself, a copy of one of its documents may
/// now be stored under the origin's own max-age, so the origin is no longer "cleared" and its
/// next shaped document response sends `Clear-Site-Data: "cache"` again (N3). A profile with no
/// switch table pays one atomic load; one with no `no-scripting` on, a second check.
pub(crate) fn forget_cleared(
    pages: &crate::pages::PageTracker,
    profile: &Profile,
    dev: &str,
    url: &str,
) {
    let Some(cell) = profile.switches.as_ref() else {
        return;
    };
    let guard = cell.load();
    let Some(table) = guard.as_ref() else {
        return;
    };
    if table.any_on() & BOUNDARY == 0 {
        return;
    }
    if table_host(url).is_some_and(|h| table.eval(&h, BOUNDARY) != 0) {
        pages.forget_cleared(profile.id, epoch(profile), dev, url);
    }
}

/// The document switches in force for a frame document (B2): its own host's, its parent's own
/// (the `Referer` page), and what was recorded for the parent's origin (`inherited`, plus the
/// device's no-referrer register). Switches only ever add up: nothing recorded elsewhere can
/// lift one of the first two. Returns the union and the frame host's own part (`H`).
pub(crate) fn frame_hit(
    profile: &Profile,
    want: u8,
    frame_url: &str,
    parent: Option<&str>,
    inherited: &[(u8, Vec<(String, u8)>)],
) -> Option<(Hit, u8)> {
    let cell = profile.switches.as_ref()?;
    let guard = cell.load();
    let table = guard.as_ref()?;
    if table.any_on() & want == 0 {
        return None;
    }
    let mut hit = Hit {
        on: 0,
        hosts: Vec::new(),
        table: table.clone(),
    };
    let mut own = 0u8;
    if let Some((h, on)) = eval_host(profile, cell, table, want, frame_url, frame_url) {
        own = on;
        hit.add(h, on);
    }
    if let Some(p) = parent {
        if let Some((h, on)) = eval_host(profile, cell, table, want, p, p) {
            hit.add(h, on);
        }
    }
    for (mask, hosts) in inherited {
        for (h, on) in hosts {
            hit.add(h.clone(), on & want);
        }
        hit.on |= mask & want;
    }
    Some((hit, own))
}

impl Hit {
    fn add(&mut self, host: String, on: u8) {
        if on == 0 {
            return;
        }
        self.on |= on;
        if let Some(e) = self.hosts.iter_mut().find(|(h, _)| *h == host) {
            e.1 |= on;
        } else if self.hosts.len() < MAX_HOSTS {
            self.hosts.push((host, on));
        }
    }
}

/// The part of `on` that changes a document's response (its policy header, `<noscript>`,
/// cosmetics). Pop-ups, CSP reports and large media do not.
pub(crate) fn document_mask(on: u8) -> u8 {
    on & (bits::SCRIPTING | bits::REMOTE_FONTS | bits::COSMETIC)
}

/// The part of the document switches that is a security boundary: only `no-scripting` stops
/// code, so only it gets the rules that need a page to be fetched whole, never stored, and its
/// workers replaced (A1, A3, A6, A7, A8, B4). `no-remote-fonts` and `no-cosmetic-filtering` shape
/// a page too, but a stale copy of one only shows a font or an ad: they get A2 (nothing fresh)
/// and take effect when the browser next receives a full copy of the page.
pub(crate) const BOUNDARY: u8 = bits::SCRIPTING;

/// Does the profile have a switch table (some switch is on)? One atomic load; a profile without
/// one is served exactly as without the feature.
pub(crate) fn has_table(profile: &Profile) -> bool {
    profile
        .switches
        .as_ref()
        .is_some_and(|c| c.load().is_some())
}

/// Is `no-scripting` on for some site of this profile (so a worker script, a prefetch or an
/// unshaped document may matter to it)? One atomic load.
pub(crate) fn scripting_in_use(profile: &Profile) -> bool {
    profile.switches.as_ref().is_some_and(|c| {
        c.load()
            .as_ref()
            .is_some_and(|t| t.any_on() & BOUNDARY != 0)
    })
}

/// The switch epoch of a profile (see `common::switches::SwitchCell::epoch`).
pub(crate) fn epoch(profile: &Profile) -> u64 {
    profile.switches.as_ref().map_or(0, |c| c.epoch())
}

/// Does a response of this status render a body as a document? A redirect without a usable
/// `Location` (missing, empty or repeated) does: the browser shows its body.
pub(crate) fn renders_body(status: hyper::StatusCode, headers: &HeaderMap) -> bool {
    if status.is_informational() || matches!(status.as_u16(), 204 | 205 | 304) {
        return false;
    }
    if !status.is_redirection() {
        return true;
    }
    let mut it = headers.get_all(hyper::header::LOCATION).iter();
    !matches!((it.next(), it.next()), (Some(v), None) if !v.as_bytes().trim_ascii().is_empty())
}

/// Take every validator and range off a request for a document that is about to be shaped by
/// switches (A1): the origin must send the page itself, never a `304` or a part of it, so no
/// stored or partial copy can ever stand in for a shaped one.
pub(crate) fn strip_conditionals(headers: &mut HeaderMap) {
    use hyper::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE, RANGE};
    for h in [
        IF_NONE_MATCH,
        IF_MODIFIED_SINCE,
        IF_UNMODIFIED_SINCE,
        IF_RANGE,
        RANGE,
    ] {
        headers.remove(h);
    }
}

/// Does this request ask the origin to validate a stored copy?
pub(crate) fn has_validators(headers: &HeaderMap) -> bool {
    headers.contains_key(hyper::header::IF_NONE_MATCH)
        || headers.contains_key(hyper::header::IF_MODIFIED_SINCE)
}

/// The headers a `304` must not carry on a profile with switches (A5): browsers merge a `304`'s
/// headers into the stored entry, so none that speak for freshness, type or policy may reach it.
pub(crate) fn strips_on_304(name: &hyper::header::HeaderName) -> bool {
    matches!(
        name.as_str(),
        "cache-control"
            | "expires"
            | "pragma"
            | "content-type"
            | "content-disposition"
            | "x-content-type-options"
            | "content-security-policy"
            | "content-security-policy-report-only"
            | "permissions-policy"
    )
}

/// What a document-like response's caching becomes on a profile with switches.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CacheRule {
    /// A1: never stored, never revalidated (`Cache-Control: no-store`, no validators, no
    /// `Expires`).
    NoStore,
    /// A2: never fresh (this `Cache-Control`, no `Expires`); validators stay.
    Stale(String),
    /// The origin said `no-store` itself: left alone.
    Untouched,
}

/// The rule for a document-like response: `shaped` when `no-scripting` shaped it for this
/// request (a frame request whose switches include it), `h` when `no-scripting` is on for the
/// request URL's own host, `prefetch` when the browser asked ahead of need for something that is
/// not a navigation (while `no-scripting` is in use), and `origin` the response's
/// `Cache-Control` values. Fonts and cosmetics alone only ever get A2.
pub(crate) fn cache_rule(shaped: bool, h: bool, prefetch: bool, origin: &[&str]) -> CacheRule {
    if shaped || h || prefetch {
        CacheRule::NoStore
    } else {
        stale_cache_control(origin).map_or(CacheRule::Untouched, CacheRule::Stale)
    }
}

/// The directives of a `Cache-Control` value: split at commas outside quoted strings.
fn split_directives(v: &str) -> Vec<&str> {
    let (mut out, mut start, mut quoted, mut esc) = (Vec::new(), 0, false, false);
    for (i, c) in v.char_indices() {
        match c {
            _ if esc => esc = false,
            '\\' if quoted => esc = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                out.push(&v[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&v[start..]);
    out
}

/// Cache-Control for a document-like response that no switch shaped (A2): nothing fresh, ever,
/// so every navigation reaches Argus. `private`/`public` and the validators stay (an unswitched
/// site still gets its `304`s); an origin `no-store` stays too. `None` when the origin already
/// said `no-store`.
pub(crate) fn stale_cache_control(origin: &[&str]) -> Option<String> {
    let mut keep: Vec<String> = Vec::new();
    for d in origin.iter().flat_map(|v| split_directives(v)) {
        let d = d.trim();
        let name = d
            .split('=')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match name.as_str() {
            "" => {}
            "no-store" => return None,
            "max-age"
            | "s-maxage"
            | "immutable"
            | "stale-while-revalidate"
            | "stale-if-error"
            | "no-cache" => {}
            _ => keep.push(d.to_string()),
        }
    }
    keep.push("no-cache".to_string());
    Some(keep.join(", "))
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
/// `no-scripting` is `script-src 'nonce-<n>'` (plus the hash of the frame script, so frames keep working) when Argus put script tags with that nonce in the
/// document (cosmetic runtime, scriptlets, panel, userscripts keep working, as uBO's content
/// scripts do under its switch) and `script-src 'none'` otherwise. Never `'strict-dynamic'`: a
/// script the page inserts must not inherit trust. It stops what the request-side block cannot
/// see: inline code and handlers, `eval`, scripts of a third-party frame or fetched without a
/// `Referer`, and scripts from the browser cache. uBO's `script-src http: https:` leaves those
/// open (it relies on webRequest knowing the tab).
///
/// `object-src 'none'` goes with it: an `<object>` or `<embed>` document (SVG, HTML) is loaded by
/// a request that is neither a frame nor a script, and the browser does not hand it the parent's
/// policy (measured in Chromium and Firefox), so its inline script would run. Cost: plug-in style
/// `<object>`/`<embed>` content does not load on such a page. `data:` and `srcdoc` frames inherit
/// the policy (measured), so no `frame-src` limit is needed.
///
/// `no-remote-fonts` is `font-src 'none'`: uBO's `font-src *` stops `data:` fonts and its request
/// block the remote ones; one directive does both, cached fonts included.
pub(crate) fn document_csp(on: u8, nonce: Option<&str>, frame: Option<&str>) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if on & bits::SCRIPTING != 0 {
        parts.push(match nonce {
            Some(n) => format!(
                "script-src 'nonce-{n}'{}; object-src 'none'",
                frame.map(|h| format!(" {h}")).unwrap_or_default()
            ),
            None => "script-src 'none'; object-src 'none'".to_string(),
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
    fn document_csp_text() {
        assert_eq!(document_csp(0, None, None), None);
        assert_eq!(
            document_csp(bits::POPUPS | bits::COSMETIC, Some("n"), None),
            None
        );
        assert_eq!(
            document_csp(bits::SCRIPTING, None, None).as_deref(),
            Some("script-src 'none'; object-src 'none'")
        );
        assert_eq!(
            document_csp(bits::SCRIPTING, Some("AbC+/="), None).as_deref(),
            Some("script-src 'nonce-AbC+/='; object-src 'none'")
        );
        assert_eq!(
            document_csp(bits::REMOTE_FONTS, Some("n"), None).as_deref(),
            Some("font-src 'none'")
        );
        assert_eq!(
            document_csp(bits::SCRIPTING | bits::REMOTE_FONTS, None, None).as_deref(),
            Some("script-src 'none'; object-src 'none', font-src 'none'")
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

    #[test]
    fn large_media_is_asked_for_images_and_media_of_a_page_that_has_it_on() {
        let on = profile("no-large-media: example.com true\nno-popups: * true\n");
        let src = "https://www.example.com/page";
        let lm = large_media(&on, RequestType::Image, src).expect("on for the page's site");
        assert_eq!(lm.rule, "no-large-media: example.com true");
        assert_eq!(lm.page, "www.example.com");
        assert_eq!(lm.kib, 50, "uBO's default");
        assert!(large_media(&on, RequestType::Media, src).is_some());
        // only images and media are covered
        for t in [
            RequestType::Xhr,
            RequestType::Font,
            RequestType::Script,
            RequestType::Document,
            RequestType::Stylesheet,
        ] {
            assert!(large_media(&on, t, src).is_none(), "{t:?}");
        }
        // the page decides: another site, or a request with no known page, is not held back
        assert!(large_media(&on, RequestType::Image, "https://other.test/").is_none());
        assert!(large_media(&on, RequestType::Image, "").is_none());
        // an explicit off beats an inherited on
        let off = profile("no-large-media: * true\nno-large-media: kept.test false\n");
        assert!(large_media(&off, RequestType::Image, "https://kept.test/").is_none());
        assert!(large_media(&off, RequestType::Image, "https://x.test/").is_some());
    }

    #[test]
    fn large_media_costs_a_profile_without_the_switch_nothing() {
        let none = Profile::new(0, 0, Arc::new(filter_engine::SharedEngine::new()));
        let other = profile("no-scripting: * true\nno-popups: a.test true\n");
        let walks = |p: &Profile| p.switches.as_ref().map_or(0, |c| c.walks());
        for p in [&none, &other] {
            for _ in 0..3 {
                assert!(large_media(p, RequestType::Image, "https://a.test/").is_none());
                assert!(large_media(p, RequestType::Media, "https://a.test/").is_none());
            }
            assert_eq!(
                walks(p),
                0,
                "no table walk for an image on a table without the switch"
            );
        }
        let on = profile("no-large-media: a.test true\n");
        assert!(large_media(&on, RequestType::Image, "https://a.test/").is_some());
        assert_eq!(walks(&on), 1);
        // a request type it does not cover never walks
        assert!(large_media(&on, RequestType::Xhr, "https://a.test/").is_none());
        assert_eq!(walks(&on), 1);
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
        // what a request on a profile with no table pays beyond `lookup`: the worker gate and
        // the validator check are behind it
        for (name, p) in [
            ("no cell", &none),
            ("cell, nothing on", &empty),
            ("scripting on", &on),
        ] {
            let t = Instant::now();
            let mut hits = 0u32;
            for _ in 0..n {
                hits += scripting_in_use(black_box(p)) as u32;
            }
            println!(
                "GATE worker gate, {name}: {:.1} ns/request ({hits} hits)",
                t.elapsed().as_nanos() as f64 / n as f64
            );
        }
        // the F2 gate in front of the response path and `note_tunnel`
        for (name, p) in [
            ("no cell", &none),
            ("cell, nothing on", &empty),
            ("scripting on", &on),
        ] {
            let t = Instant::now();
            let mut hits = 0u32;
            for _ in 0..n {
                hits += has_table(black_box(p)) as u32;
            }
            println!(
                "GATE has_table, {name}: {:.1} ns/response ({hits} hits)",
                t.elapsed().as_nanos() as f64 / n as f64
            );
        }
        time("switches on, walk and hit", &on);
        // an unswitched site on a profile with a table: what a frame or document-like response
        // pays (the N3 forget: table walk, no hit), and a tableless one (one load)
        let elsewhere = profile("no-scripting: a.test true\n");
        let pages = crate::pages::PageTracker::default();
        for (name, p) in [("no cell", &none), ("table, unswitched site", &elsewhere)] {
            let t = Instant::now();
            for _ in 0..n {
                forget_cleared(
                    black_box(&pages),
                    black_box(p),
                    "d",
                    black_box("https://www.example.com/page"),
                );
            }
            println!(
                "GATE forget_cleared, {name}: {:.1} ns/response",
                t.elapsed().as_nanos() as f64 / n as f64
            );
        }
        // the unswitched subresource on a table profile: the lookup alone (sw_shape is not asked)
        time("table, unswitched site (lookup)", &elsewhere);
    }

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    /// A1: a shaped document is asked for whole: no validator and no range goes upstream.
    #[test]
    fn a_shaped_document_is_requested_whole() {
        let mut h = hm(&[
            ("if-none-match", "\"a\""),
            ("if-modified-since", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("if-unmodified-since", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("if-range", "\"a\""),
            ("range", "bytes=0-1"),
            ("accept", "text/html"),
        ]);
        assert!(has_validators(&h));
        strip_conditionals(&mut h);
        assert!(!has_validators(&h));
        assert_eq!(h.len(), 1, "{h:?}");
        assert!(h.contains_key("accept"));
    }

    /// I4/A5: what a `304` may not carry to the browser's stored entry.
    #[test]
    fn a_304_loses_every_header_that_speaks_for_freshness_type_or_policy() {
        for n in [
            "cache-control",
            "expires",
            "pragma",
            "content-type",
            "content-disposition",
            "x-content-type-options",
            "content-security-policy",
            "content-security-policy-report-only",
            "permissions-policy",
        ] {
            assert!(strips_on_304(&n.parse().unwrap()), "{n}");
        }
        for n in [
            "etag",
            "date",
            "vary",
            "last-modified",
            "x-argus",
            "set-cookie",
        ] {
            assert!(!strips_on_304(&n.parse().unwrap()), "{n}");
        }
    }

    /// I2: nothing a document-like response says can make it fresh.
    #[test]
    fn stale_cache_control_keeps_quoted_commas() {
        assert_eq!(
            stale_cache_control(&["x=\"a, max-age=5, b\", public"]).as_deref(),
            Some("x=\"a, max-age=5, b\", public, no-cache")
        );
        assert_eq!(
            stale_cache_control(&["private=\"a, b\", max-age=5"]).as_deref(),
            Some("private=\"a, b\", no-cache")
        );
        assert_eq!(
            stale_cache_control(&["x=\"a\\\", no-store\", max-age=1"]).as_deref(),
            Some("x=\"a\\\", no-store\", no-cache")
        );
    }

    #[test]
    fn stale_cache_control_removes_every_freshness_directive() {
        let s = |o: &[&str]| stale_cache_control(o);
        assert_eq!(s(&[]).as_deref(), Some("no-cache"));
        assert_eq!(
            s(&["max-age=31536000, immutable"]).as_deref(),
            Some("no-cache")
        );
        assert_eq!(
            s(&[
                "public, s-maxage=60, max-age=5",
                "stale-while-revalidate=9, stale-if-error=9"
            ])
            .as_deref(),
            Some("public, no-cache")
        );
        assert_eq!(
            s(&["private, must-revalidate, max-age=1"]).as_deref(),
            Some("private, must-revalidate, no-cache")
        );
        assert_eq!(s(&["MAX-AGE=5, No-Cache"]).as_deref(), Some("no-cache"));
        // the origin's own `no-store` stays
        assert_eq!(s(&["max-age=5, no-store"]), None);
        assert_eq!(s(&["private", "No-Store"]), None);
    }

    /// I2/I3: every combination of what shapes a response, and of what the origin said.
    #[test]
    fn cache_rule_for_every_shaping_and_origin_header() {
        for shaped in [false, true] {
            for h in [false, true] {
                for prefetch in [false, true] {
                    for origin in [
                        &[][..],
                        &["max-age=999"],
                        &["public, immutable"],
                        &["no-store"],
                        &["no-cache, max-age=3"],
                    ] {
                        let r = cache_rule(shaped, h, prefetch, origin);
                        if shaped || h || prefetch {
                            assert_eq!(r, CacheRule::NoStore, "{shaped} {h} {prefetch} {origin:?}");
                        } else if origin.iter().any(|v| v.contains("no-store")) {
                            assert_eq!(r, CacheRule::Untouched);
                        } else {
                            let CacheRule::Stale(v) = r else {
                                panic!("{shaped} {h} {prefetch} {origin:?}: {r:?}")
                            };
                            assert!(v.ends_with("no-cache") && !v.contains("max-age"), "{v}");
                        }
                    }
                }
            }
        }
    }

    /// The gate every worker script, prefetch and shaping decision starts from: one atomic load,
    /// false unless `no-scripting` is on for some site.
    #[test]
    fn scripting_in_use_only_when_no_scripting_is_on_somewhere() {
        assert!(!scripting_in_use(&Profile::new(
            0,
            0,
            Arc::new(filter_engine::SharedEngine::new())
        )));
        assert!(!scripting_in_use(&profile("")));
        assert!(!scripting_in_use(&profile(
            "no-popups: a.test true\nno-remote-fonts: * true\nno-scripting: a.test false\n"
        )));
        assert!(scripting_in_use(&profile("no-scripting: a.test true\n")));
        assert_eq!(epoch(&profile("no-scripting: a.test true\n")), 0);
    }

    #[test]
    fn a_redirect_without_a_usable_location_renders_its_body() {
        use hyper::StatusCode as S;
        let none = HeaderMap::new();
        assert!(renders_body(S::OK, &none));
        assert!(renders_body(S::NOT_FOUND, &none));
        for s in [
            S::NO_CONTENT,
            S::RESET_CONTENT,
            S::NOT_MODIFIED,
            S::CONTINUE,
        ] {
            assert!(!renders_body(s, &none), "{s}");
        }
        assert!(renders_body(S::FOUND, &none));
        assert!(renders_body(S::MULTIPLE_CHOICES, &none));
        assert!(renders_body(S::FOUND, &hm(&[("location", "  ")])));
        assert!(!renders_body(S::FOUND, &hm(&[("location", "/next")])));
        let mut two = hm(&[("location", "/a")]);
        two.append("location", "/b".parse().unwrap());
        assert!(
            renders_body(S::FOUND, &two),
            "two locations: the browser refuses it"
        );
    }

    /// Rules as the user's own (custom rules) text.
    fn engine_with(rules: &str) -> Arc<filter_engine::SharedEngine> {
        engine_from("\0custom", rules)
    }

    fn engine_from(id: &str, rules: &str) -> Arc<filter_engine::SharedEngine> {
        let built = filter_engine::pipeline::build_set(&[filter_engine::pipeline::ListInput {
            id: id.into(),
            content: rules.into(),
            trusted: true,
            ..Default::default()
        }]);
        let engine = filter_engine::SharedEngine::new();
        engine.set_enabled(true);
        let live = filter_engine::build_engine(&built.blob, &engine.resources());
        engine.install_set_with(
            Arc::new(built.blob),
            live,
            None,
            Arc::new(Vec::new()),
            Arc::new(built.ip),
            Arc::new(built.domains),
            Arc::new(built.origins),
        );
        Arc::new(engine)
    }

    /// Item 4 (uBO: `traffic.js` `injectCSP` -> `pagestore.js` `filterScripting`, which looks only
    /// at the trusted-sites list and the switches): a static `@@||x^$document` exception does not
    /// lift a switch; Argus off for the site does.
    #[test]
    fn a_document_exception_does_not_lift_a_switch_but_argus_off_does() {
        let url = "https://a.test/p";
        let with = |rules: &str| {
            profile("no-scripting: a.test true\n").with(|p| p.engine = engine_with(rules))
        };
        let excepted = with("@@||a.test^$document\n");
        assert!(lookup(&excepted, BOUNDARY, url, url).is_some());
        assert!(!crate::filtering::site_off(&excepted, url));
        let off = with("||adblock.invalid^\n@@||adblock.invalid^$domain=a.test\n");
        assert!(crate::filtering::site_off(&off, url));
        assert!(lookup(&off, BOUNDARY, url, url).is_none());
        assert!(lookup(&off, BOUNDARY, url, "https://b.test/").is_some());
    }

    /// F4: Argus off for a site is decided by the rule's source: the user's own per-site line,
    /// never anything a subscribed list carries.
    #[test]
    fn a_list_exception_is_never_argus_off() {
        let url = "https://a.test/p";
        let with = |id: &str, rules: &str| {
            profile("no-scripting: a.test true\n").with(|p| p.engine = engine_from(id, rules))
        };
        let listed = with("L", "||adblock.invalid^\n@@*$domain=a.test\n");
        assert!(
            listed
                .engine
                .site_off_with(&filter_engine::SharedEngine::site_probe(url)),
            "control: the engine's own probe sees the exception"
        );
        assert!(!crate::filtering::site_off(&listed, url));
        assert!(lookup(&listed, BOUNDARY, url, url).is_some());
        // the user's own lines count; a subscribed list spelling the same lines does not
        for rule in ["@@$domain=a.test", "@@||adblock.invalid^$domain=a.test"] {
            let text = format!("||adblock.invalid^\n{rule}\n");
            let p = with("\0custom", &text);
            assert!(crate::filtering::site_off(&p, url), "{rule}");
            assert!(lookup(&p, BOUNDARY, url, url).is_none(), "{rule}");
            let l = with("L", &text);
            assert!(!crate::filtering::site_off(&l, url), "list {rule}");
            assert!(lookup(&l, BOUNDARY, url, url).is_some(), "list {rule}");
        }
        // wide or odd lines from a list lift no-scripting on no page
        for rule in [
            "@@||adblock.invalid^",
            "@@*$domain=~x.invalid",
            "@@$domain=~zzz.test",
            "@@$domain=a.com|b.com",
            "@@$domain=a.test|b.test",
        ] {
            let p = with("L", &format!("||adblock.invalid^\n{rule}\n"));
            for u in [url, "https://b.test/", "https://a.com/"] {
                assert!(!crate::filtering::site_off(&p, u), "{rule} {u}");
            }
            assert!(lookup(&p, BOUNDARY, url, url).is_some(), "{rule}");
        }
    }

    /// FU1: a list exception that wins the engine's answer does not hide the user's own off rule.
    #[test]
    fn a_winning_list_exception_does_not_hide_the_users_off_rule() {
        let url = "https://a.test/p";
        let built = filter_engine::pipeline::build_set(&[
            filter_engine::pipeline::ListInput {
                id: "L".into(),
                content: "||adblock.invalid^\n@@*$domain=a.test\n".into(),
                trusted: true,
                ..Default::default()
            },
            filter_engine::pipeline::ListInput {
                id: "\0custom".into(),
                content: "@@$domain=a.test\n".into(),
                trusted: true,
                ..Default::default()
            },
        ]);
        let engine = filter_engine::SharedEngine::new();
        engine.set_enabled(true);
        let live = filter_engine::build_engine(&built.blob, &engine.resources());
        engine.install_set_with(
            Arc::new(built.blob),
            live,
            None,
            Arc::new(Vec::new()),
            Arc::new(built.ip),
            Arc::new(built.domains),
            Arc::new(built.origins),
        );
        let p = profile("no-scripting: a.test true\n").with(|p| p.engine = Arc::new(engine));
        assert!(crate::filtering::site_off(&p, url));
        assert!(lookup(&p, BOUNDARY, url, url).is_none());
    }

    /// A subscribed list under the old overlay id (or the new one's text) never turns a site off.
    #[test]
    fn a_subscribed_list_with_a_reserved_looking_id_cannot_turn_a_site_off() {
        for id in ["profile-overlay", "custom"] {
            let built = filter_engine::pipeline::build_set(&[filter_engine::pipeline::ListInput {
                id: id.into(),
                content: "@@$domain=a.test\n".into(),
                trusted: true,
                ..Default::default()
            }]);
            let engine = filter_engine::SharedEngine::new();
            engine.set_enabled(true);
            let live = filter_engine::build_engine(&built.blob, &engine.resources());
            engine.install_set_with(
                Arc::new(built.blob),
                live,
                None,
                Arc::new(Vec::new()),
                Arc::new(built.ip),
                Arc::new(built.domains),
                Arc::new(built.origins),
            );
            let p = profile("no-scripting: a.test true\n").with(|p| p.engine = Arc::new(engine));
            assert!(!crate::filtering::site_off(&p, "https://a.test/p"), "{id}");
        }
    }

    /// N3: only a host with `no-scripting` of its own is forgotten; the record moves with the
    /// epoch; a profile with no table, or none with `no-scripting` on, does nothing.
    #[test]
    fn forget_cleared_only_for_a_host_with_no_scripting_of_its_own() {
        let pages = crate::pages::PageTracker::default();
        let p = profile("no-scripting: a.test true\nno-remote-fonts: b.test true\n");
        let id = p.id;
        let ep = epoch(&p);
        for h in ["a.test", "b.test", "c.test"] {
            assert!(
                pages.clear_due(id, ep, "d", &format!("https://{h}/"), true),
                "{h}"
            );
        }
        for h in ["A.test", "b.test", "c.test", "sub.a.test"] {
            forget_cleared(&pages, &p, "d", &format!("https://{h}/x"));
        }
        // `a.test` (also spelt `A.test`) is due again, once; a font-only
        // host and an unswitched one are not
        assert!(pages.clear_due(id, ep, "d", "https://a.test/", true));
        assert!(!pages.clear_due(id, ep, "d", "https://a.test/", true));
        assert!(!pages.clear_due(id, ep, "d", "https://b.test/", true));
        assert!(!pages.clear_due(id, ep, "d", "https://c.test/", true));
        // another device is left alone
        assert!(pages.clear_due(id, ep, "e", "https://a.test/", true));
        forget_cleared(&pages, &p, "d", "https://a.test/");
        assert!(!pages.clear_due(id, ep, "e", "https://a.test/", true));
        // no table
        let none = Profile::new(0, 0, Arc::new(filter_engine::SharedEngine::new()));
        assert!(pages.clear_due(id, ep, "z", "https://a.test/", true));
        forget_cleared(&pages, &none, "z", "https://a.test/");
        assert!(!pages.clear_due(id, ep, "z", "https://a.test/", true));
        // a table with no `no-scripting` on
        let fonts = profile("no-remote-fonts: a.test true\n");
        forget_cleared(&pages, &fonts, "z", "https://a.test/");
        assert!(!pages.clear_due(id, ep, "z", "https://a.test/", true));
    }

    /// B2: a frame document answers to its own host, its parent's own switches and what was
    /// recorded for the parent's origin; nothing recorded lifts the first two.
    #[test]
    fn a_frame_gets_its_own_its_parents_and_what_was_recorded() {
        let p = profile("no-scripting: t.test true\nno-remote-fonts: w.test true\nno-cosmetic-filtering: g.test true\n");
        let all = document_mask(u8::MAX);
        let (hit, own) =
            frame_hit(&p, all, "https://w.test/f", Some("https://t.test/"), &[]).unwrap();
        assert_eq!(hit.on, bits::SCRIPTING | bits::REMOTE_FONTS);
        assert_eq!(own, bits::REMOTE_FONTS);
        // a grandchild: neither its own host nor its parent (w.test, fonts) has scripting, but
        // the record for w.test's origin does
        let rec = vec![(
            bits::SCRIPTING,
            vec![("t.test".to_string(), bits::SCRIPTING)],
        )];
        let (hit, own) =
            frame_hit(&p, all, "https://x.test/g", Some("https://w.test/"), &rec).unwrap();
        assert_eq!(hit.on, bits::SCRIPTING | bits::REMOTE_FONTS);
        assert_eq!(own, 0);
        assert_eq!(hit.rule(Switch::Scripting), "no-scripting: t.test true");
        // nothing recorded can take a direct parent's own switch away
        let none: Vec<(u8, Vec<(String, u8)>)> = vec![(0, vec![])];
        let (hit, _) =
            frame_hit(&p, all, "https://x.test/", Some("https://t.test/"), &none).unwrap();
        assert_eq!(hit.on, bits::SCRIPTING);
        // masked by what is asked for
        let (hit, _) = frame_hit(
            &p,
            bits::SCRIPTING,
            "https://w.test/",
            None,
            &[(all, vec![])],
        )
        .unwrap();
        assert_eq!(hit.on, bits::SCRIPTING);
        // no switch table, or no switch that applies: nothing
        assert!(frame_hit(
            &Profile::new(0, 0, Arc::new(filter_engine::SharedEngine::new())),
            all,
            "https://w.test/",
            None,
            &[]
        )
        .is_none());
        assert!(frame_hit(&p, bits::POPUPS, "https://w.test/", None, &[]).is_none());
    }

    /// I9: a flood that evicts every recorded entry costs inheritance two or more hops up, never
    /// the direct parent's own switch (a table lookup, no memory).
    #[test]
    fn evicting_the_frame_map_never_costs_a_direct_parents_own_switch() {
        let p = profile("no-scripting: t.test true\n");
        let pages = crate::pages::PageTracker::default();
        let all = document_mask(u8::MAX);
        // t frames w (records scripting for w's origin); w frames g
        let (hit, _) = frame_hit(&p, all, "https://w.test/", Some("https://t.test/"), &[]).unwrap();
        pages.note_frame("d", "https://w.test/", hit.on, hit.hosts());
        let rec: Vec<_> = pages
            .inherited("d", "https://w.test/")
            .into_iter()
            .collect();
        assert_eq!(
            frame_hit(&p, all, "https://g.test/", Some("https://w.test/"), &rec)
                .unwrap()
                .0
                .on,
            bits::SCRIPTING
        );
        // forget everything the map holds (a flood, an idle timeout)
        drop(pages);
        let pages = crate::pages::PageTracker::default();
        let rec: Vec<_> = pages
            .inherited("d", "https://w.test/")
            .into_iter()
            .collect();
        assert_eq!(
            frame_hit(&p, all, "https://g.test/", Some("https://w.test/"), &rec)
                .unwrap()
                .0
                .on,
            0,
            "two hops up is lost"
        );
        assert_eq!(
            frame_hit(&p, all, "https://w.test/", Some("https://t.test/"), &rec)
                .unwrap()
                .0
                .on,
            bits::SCRIPTING,
            "one hop is not"
        );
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
