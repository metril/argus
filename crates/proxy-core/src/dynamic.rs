//! uBlock Origin's dynamic filtering on the request path (`common::dynamic`).
//!
//! It outranks static filtering, as in uBO's `filterRequest`: the profile's URL rules, then its
//! host matrix, judge a request before the lists do.
//!
//! - `block` blocks the request whatever static filtering says (an exception does not help);
//!   a `$redirect` the static verdict carries still answers it, as uBO's redirect-rule does.
//! - `allow` lifts a static block, `$important` ones included.
//! - `noop` leaves the decision to static filtering, and stops the walk for less specific rules.
//! - `inline-script` `block` adds a `script-src` policy to the page's documents that forbids
//!   inline code (and handlers) while external scripts keep running.
//!
//! The source of a request is the page's host; a request with no page is judged under
//! `behind-the-scene`. Top-level documents are never judged (as in uBO, where the dynamic rules
//! cover what a page loads). A profile with no rules pays one atomic load.

use crate::request_type::RequestType;
use common::dynamic::{host_of, Action, BEHIND_THE_SCENE};
use filter_engine::MatchResult;
use hyper::{HeaderMap, StatusCode};

use crate::request_ctx::Profile;

/// The request type name uBO's rules use.
fn ubo_type(t: RequestType) -> &'static str {
    match t {
        RequestType::Xhr => "xmlhttprequest",
        other => other.as_str(),
    }
}

/// The host a rule's source or destination names: lower case, no trailing dot.
fn host(url: &str) -> String {
    host_of(url).to_ascii_lowercase()
}

/// The source scope of a request made by the page at `source` (empty: no page).
fn scope(source: &str) -> String {
    if !source.contains("://") {
        return BEHIND_THE_SCENE.to_string();
    }
    let h = host(source);
    if h.is_empty() {
        BEHIND_THE_SCENE.to_string()
    } else {
        h
    }
}

/// Let the profile's dynamic rules have their say on `verdict`, the static one for the request
/// to `url` made by the page at `source`. Returns the action and rule text when a block or allow
/// applied. An `allow` skips every static block, the extended rules' too: callers consult the
/// returned action. No dynamic rule applies where filtering is switched off for the page.
pub(crate) fn apply(
    profile: &Profile,
    url: &str,
    source: &str,
    rtype: RequestType,
    verdict: &mut MatchResult,
) -> Option<(Action, String)> {
    if rtype == RequestType::Document {
        return None;
    }
    if source.contains("://") && crate::filtering::site_off(profile, source) {
        return None;
    }
    let cell = profile.switches.as_ref()?;
    let guard = cell.dynamic();
    let table = guard.as_ref()?;
    let (src, des) = (scope(source), host(url));
    let hit = table.decide(&src, url, &des, ubo_type(rtype))?;
    match hit.action {
        // Static filtering decides.
        Action::Noop => None,
        Action::Block => {
            let rule = hit.rule();
            if verdict.blocked {
                // Keep the `$redirect` resource the static rule serves; the log names this rule.
                verdict.matched_rule = Some(rule.clone());
                verdict.list_id = None;
            } else {
                *verdict = MatchResult::blocked(rule.clone());
            }
            Some((Action::Block, rule))
        }
        Action::Allow => {
            let rule = hit.rule();
            if verdict.blocked {
                *verdict = MatchResult::allowed_by_exception(rule.clone());
            }
            Some((Action::Allow, rule))
        }
    }
}

/// The policy that forbids inline script on a document the profile's `inline-script` rules say
/// to block: `script-src` admits every external script, `eval`, `blob:` and `data:` (uBO's
/// policy), and the page's own nonce (the scripts Argus injects) and frame hash. `None` when no
/// rule blocks inline scripts there, or the response is not a document.
#[allow(clippy::too_many_arguments)]
pub(crate) fn inline_script_csp(
    profile: &Profile,
    url: &str,
    source: &str,
    rtype: RequestType,
    status: StatusCode,
    headers: &HeaderMap,
    content_type: Option<&str>,
    nonce: Option<&str>,
    frame: Option<&str>,
) -> Option<String> {
    if !rtype.is_frame()
        || !crate::switches::renders_body(status, headers)
        || !crate::switches::document_like(content_type)
    {
        return None;
    }
    let cell = profile.switches.as_ref()?;
    let guard = cell.dynamic();
    let table = guard.as_ref()?;
    let des = host(url);
    // A frame answers to the page that embeds it; a top document to itself.
    let src = if rtype == RequestType::Subdocument && source.contains("://") {
        host(source)
    } else {
        des.clone()
    };
    let hit = table.evaluate(&src, &des, "inline-script")?;
    if hit.action != Action::Block || crate::filtering::site_off(profile, url) {
        return None;
    }
    let mut p = String::from("script-src");
    if let Some(n) = nonce {
        p.push_str(&format!(" 'nonce-{n}'"));
    }
    if let Some(f) = frame {
        p.push(' ');
        p.push_str(f);
    }
    p.push_str(" 'unsafe-eval' * blob: data:");
    Some(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn engine_with(rules: &str) -> Arc<filter_engine::SharedEngine> {
        let built = filter_engine::pipeline::build_set(&[filter_engine::pipeline::ListInput {
            id: "\0custom".into(),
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

    /// A profile whose engine holds `list` and whose My rules hold `rules`.
    fn profile(rules: &str, list: &str) -> Profile {
        let dir = tempfile::tempdir().unwrap();
        let db = common::db::Db::open(dir.path()).unwrap();
        let store = common::switches::SwitchStore::open(&db);
        store
            .import(0, rules, common::switches::ImportMode::Replace)
            .unwrap();
        let p = Profile::new(0, 0, engine_with(list)).with_switches(Some(store.cell(0)));
        // keep the temp dir alive for the profile's lifetime
        std::mem::forget(dir);
        p
    }

    fn judge(
        p: &Profile,
        url: &str,
        source: &str,
        ty: RequestType,
    ) -> (MatchResult, Option<String>) {
        let mut v = p.engine.check(url, source, ty.as_str());
        let r = apply(p, url, source, ty, &mut v).map(|(_, r)| r);
        (v, r)
    }

    const PAGE: &str = "https://news.test/story";

    #[test]
    fn noop_defers_to_static() {
        let p = profile("news.test * * noop\n* * * allow\n", "||ads.test^\n");
        let (v, r) = judge(&p, "https://ads.test/a.js", PAGE, RequestType::Script);
        assert!(r.is_none());
        assert!(v.blocked, "static filtering still blocks");
        // and the allow the noop shadowed never applies
        let (v, _) = judge(&p, "https://ok.test/a.js", PAGE, RequestType::Script);
        assert!(!v.blocked);
    }

    #[test]
    fn allow_beats_static_important() {
        let p = profile(
            "news.test ads.test * allow\n",
            "||ads.test^$important\n||other.test^\n",
        );
        let (v, r) = judge(&p, "https://ads.test/a.js", PAGE, RequestType::Script);
        assert!(!v.blocked);
        assert_eq!(r.as_deref(), Some("news.test ads.test * allow"));
        assert_eq!(
            v.exception_rule.as_deref(),
            Some("news.test ads.test * allow")
        );
        // another host is not covered
        let (v, _) = judge(&p, "https://other.test/a.js", PAGE, RequestType::Script);
        assert!(v.blocked);
    }

    #[test]
    fn a_site_switched_off_gets_no_dynamic_filtering() {
        let p = profile(
            "news.test ads.test * block\n",
            "||other.test^\n@@$domain=news.test\n",
        );
        assert!(crate::filtering::site_off(&p, PAGE));
        let (v, r) = judge(&p, "https://ads.test/a.js", PAGE, RequestType::Script);
        assert!(
            !v.blocked && r.is_none(),
            "no dynamic rule where filtering is off"
        );
        // another page is still judged
        let (v, _) = judge(
            &p,
            "https://ads.test/a.js",
            "https://else.test/",
            RequestType::Script,
        );
        assert!(!v.blocked, "(no rule for else.test)");
        let p2 = profile("else.test ads.test * block\n", "");
        let (v, _) = judge(
            &p2,
            "https://ads.test/a.js",
            "https://else.test/",
            RequestType::Script,
        );
        assert!(v.blocked);
    }

    #[test]
    fn allow_is_reported_even_when_static_filtering_did_not_block() {
        // The extended rules may block what the engine does not; the caller needs the action.
        let p = profile("news.test ads.test * allow\n", "||other.test^\n");
        let mut v = p.engine.check("https://ads.test/a.js", PAGE, "script");
        assert!(!v.blocked);
        let r = apply(
            &p,
            "https://ads.test/a.js",
            PAGE,
            RequestType::Script,
            &mut v,
        );
        assert_eq!(r.map(|(a, _)| a), Some(Action::Allow));
    }

    #[test]
    fn block_beats_static_exception() {
        let p = profile("news.test * 3p block\n", "@@||cdn.test^\n");
        let (v, r) = judge(&p, "https://cdn.test/a.js", PAGE, RequestType::Script);
        assert!(v.blocked);
        assert_eq!(r.as_deref(), Some("news.test * 3p block"));
        assert_eq!(v.matched_rule.as_deref(), Some("news.test * 3p block"));
        assert!(v.exception_rule.is_none());
        // first-party requests are not 3p
        let (v, r) = judge(
            &p,
            "https://static.news.test/a.js",
            PAGE,
            RequestType::Script,
        );
        assert!(!v.blocked && r.is_none());
    }

    #[test]
    fn block_keeps_the_static_redirect() {
        let p = profile(
            "news.test ads.test * block\n",
            "||ads.test/x.js$redirect=noopjs\n",
        );
        let mut v = MatchResult::redirect("data:text/javascript;base64,AA==", "||ads.test/x.js");
        let r = apply(
            &p,
            "https://ads.test/x.js",
            PAGE,
            RequestType::Script,
            &mut v,
        )
        .map(|(_, r)| r);
        assert_eq!(r.as_deref(), Some("news.test ads.test * block"));
        assert!(v.blocked && v.redirect.is_some());
        assert_eq!(
            v.matched_rule.as_deref(),
            Some("news.test ads.test * block")
        );
    }

    #[test]
    fn url_rule_beats_host_rule_on_the_request_path() {
        let p = profile(
            "* * * block\nnews.test https://ok.test/lib/ * allow\n",
            "||ok.test^\n",
        );
        let (v, r) = judge(&p, "https://ok.test/lib/a.js", PAGE, RequestType::Script);
        assert!(!v.blocked);
        assert_eq!(r.as_deref(), Some("news.test https://ok.test/lib/ * allow"));
        let (v, _) = judge(&p, "https://ok.test/other.js", PAGE, RequestType::Script);
        assert!(v.blocked);
    }

    #[test]
    fn behind_the_scene_applies_without_page() {
        let p = profile("behind-the-scene * * block\n", "");
        let (v, r) = judge(&p, "https://x.test/", "", RequestType::Xhr);
        assert!(v.blocked);
        assert_eq!(r.as_deref(), Some("behind-the-scene * * block"));
        // a request of a page is not behind the scene
        let (v, _) = judge(&p, "https://x.test/", PAGE, RequestType::Xhr);
        assert!(!v.blocked);
    }

    #[test]
    fn top_level_documents_are_not_judged() {
        let p = profile("* * * block\n", "");
        let (v, r) = judge(&p, PAGE, PAGE, RequestType::Document);
        assert!(!v.blocked && r.is_none());
    }

    #[test]
    fn empty_profile_zero_cost() {
        let p = profile("no-popups: a.test true\n", "||ads.test^\n");
        assert!(p.switches.as_ref().unwrap().dynamic().is_none());
        let (v, r) = judge(&p, "https://ads.test/a.js", PAGE, RequestType::Script);
        assert!(v.blocked && r.is_none());
        // and a profile with no switch cell at all
        let bare = Profile::new(0, 0, Arc::new(filter_engine::SharedEngine::new()));
        let mut v = MatchResult::default();
        assert!(apply(&bare, "https://a.test/", PAGE, RequestType::Script, &mut v).is_none());
    }

    #[test]
    fn inline_script_block_injects_csp() {
        let p = profile("news.test * inline-script block\n", "");
        let h = HeaderMap::new();
        let csp = |url: &str, source: &str, ty, nonce| {
            inline_script_csp(
                &p,
                url,
                source,
                ty,
                StatusCode::OK,
                &h,
                Some("text/html"),
                nonce,
                None,
            )
        };
        assert_eq!(
            csp(PAGE, "", RequestType::Document, None).as_deref(),
            Some("script-src 'unsafe-eval' * blob: data:")
        );
        assert_eq!(
            csp(PAGE, "", RequestType::Document, Some("N1")).as_deref(),
            Some("script-src 'nonce-N1' 'unsafe-eval' * blob: data:")
        );
        // another site, a non-document response and a script are untouched
        assert!(csp("https://other.test/", "", RequestType::Document, None).is_none());
        assert!(inline_script_csp(
            &p,
            PAGE,
            "",
            RequestType::Document,
            StatusCode::OK,
            &h,
            Some("image/png"),
            None,
            None
        )
        .is_none());
        assert!(csp("https://news.test/a.js", PAGE, RequestType::Script, None).is_none());
        // a frame answers to the page that embeds it
        assert!(csp(
            "https://widget.test/f",
            PAGE,
            RequestType::Subdocument,
            None
        )
        .is_some());
        assert!(csp(
            "https://widget.test/f",
            "https://other.test/",
            RequestType::Subdocument,
            None
        )
        .is_none());
        // an allow does not inject
        let q = profile("news.test * inline-script allow\n", "");
        assert!(inline_script_csp(
            &q,
            PAGE,
            "",
            RequestType::Document,
            StatusCode::OK,
            &h,
            None,
            None,
            None
        )
        .is_none());
    }
}
