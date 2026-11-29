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
    host: String,
    table: Arc<SwitchTable>,
}

impl Hit {
    /// The rule text a block by `sw` is logged with: uBO's `no-scripting: example.com true`.
    pub fn rule(&self, sw: Switch) -> String {
        format!(
            "{}: {} true",
            sw.name(),
            self.table.scope_of(&self.host, sw)
        )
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
    let host = raw.to_ascii_lowercase();
    let on = table.eval(&host, want);
    if on == 0 || crate::filtering::urlskip_suppressed(profile, trust_url) {
        return None;
    }
    Some(Hit {
        on,
        host,
        table: table.clone(),
    })
}

/// The `Content-Security-Policy` a document gets for the switches on: uBO's `noScriptingCSP`
/// (`script-src http: https:`: no inline script, no eval, no `data:` or `blob:` script) and
/// `cspNoInlineFont` (`font-src *`: no `data:` fonts). A separate header: the browser enforces
/// the intersection with whatever policy the site sends.
pub(crate) fn document_csp(on: u8) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    if on & bits::SCRIPTING != 0 {
        parts.push("script-src http: https:");
    }
    if on & bits::REMOTE_FONTS != 0 {
        parts.push("font-src *");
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
        assert_eq!(document_csp(0), None);
        assert_eq!(document_csp(bits::POPUPS | bits::COSMETIC), None);
        assert_eq!(
            document_csp(bits::SCRIPTING).as_deref(),
            Some("script-src http: https:")
        );
        assert_eq!(
            document_csp(bits::REMOTE_FONTS).as_deref(),
            Some("font-src *")
        );
        assert_eq!(
            document_csp(bits::SCRIPTING | bits::REMOTE_FONTS).as_deref(),
            Some("script-src http: https:, font-src *")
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
}
