//! `$genericblock` (AdGuard): on a page a `$genericblock` exception covers, the generic blocking
//! rules (no permitted `$domain=`) are left out and everything else is judged as before. The
//! engine side of it: the second engine a build keeps, and the way a verdict falls back to it.

use std::cell::Cell;

use filter_engine::{
    build_set, GenericOff, ListFormat, ListInput, MatchResult, Query, SharedEngine,
};

const PAGE: &str = "https://site.example/";

const RULES: &str = "\
||ads.example^
||gen.example/ad.js
||spec.example/ad.js$domain=site.example
||neg.example/ad.js$domain=~other.example
||imp.example/ad.js$important
||imp.example/dom.js$important,domain=site.example
@@||exc.example/ad.js
||exc.example/ad.js$domain=site.example
||exc.example/gen.js
||red.example/a.js$script,redirect=noopjs
||redrule.example/a.js$script,redirect-rule=noopjs
||redrule.example/a.js$script,domain=site.example
||both.example/x.js
||both.example/x.js$removeparam=utm
||csp.example/$csp=script-src 'none'
@@||ok.example/a.js$domain=site.example
||ok.example/a.js
";

fn engine(rules: &str) -> SharedEngine {
    let e = SharedEngine::new();
    build_set(&[ListInput {
        id: "l".into(),
        content: rules.into(),
        format: ListFormat::Abp,
        ..Default::default()
    }])
    .install_into(&e);
    e
}

/// The verdict for a script request made by `src`, `gb`: whether a `$genericblock` exception
/// covers that page.
fn judge(e: &SharedEngine, url: &str, src: &str, gb: bool) -> MatchResult {
    judge_as(e, url, src, "script", gb)
}

fn judge_as(e: &SharedEngine, url: &str, src: &str, rtype: &str, gb: bool) -> MatchResult {
    e.check_gen_deferred_gb_q(&Query::new(url, src, rtype), &|_| {
        gb.then_some(GenericOff::Normal)
    })
    .0
}

#[test]
fn generic_rules_pass_and_the_rest_keep_blocking() {
    let e = engine(RULES);
    let blocked = |u: &str, gb: bool| judge(&e, u, PAGE, gb).blocked;
    // Without the exception everything blocks.
    for u in [
        "https://ads.example/x.js",
        "https://gen.example/ad.js",
        "https://spec.example/ad.js",
        "https://neg.example/ad.js",
        "https://imp.example/ad.js",
    ] {
        assert!(blocked(u, false), "{u}");
    }
    // A generic rule, a pure domain rule (the domain set) and a `~domain`-only rule pass.
    assert!(!blocked("https://gen.example/ad.js", true));
    assert!(!blocked("https://ads.example/x.js", true), "domain set");
    assert!(
        !blocked("https://neg.example/ad.js", true),
        "only `~domain`"
    );
    // A rule with a permitted domain, and a generic `$important` one (it outranks the
    // exception), keep blocking.
    assert!(blocked("https://spec.example/ad.js", true));
    assert!(
        blocked("https://imp.example/ad.js", true),
        "$important generic"
    );
    assert!(blocked("https://imp.example/dom.js", true));
    let r = judge(&e, "https://imp.example/ad.js", PAGE, true);
    assert_eq!(
        r.matched_rule.as_deref(),
        Some("||imp.example/ad.js$important")
    );
}

#[test]
fn exceptions_still_cancel_the_specific_rules() {
    let e = engine(RULES);
    // `@@||exc.example/ad.js` cancels the site rule as it always did, and the generic one it
    // never needed to.
    for gb in [false, true] {
        let r = judge(&e, "https://exc.example/ad.js", PAGE, gb);
        assert!(!r.blocked, "gb={gb}: {r:?}");
        assert_eq!(r.exception_rule.as_deref(), Some("@@||exc.example/ad.js"));
    }
    assert!(!judge(&e, "https://ok.example/a.js", PAGE, true).blocked);
    // On another site the exception is off by its domain and the generic rule blocks, unless
    // that site is a `$genericblock` page too.
    let other = "https://other.example/";
    assert!(judge(&e, "https://ok.example/a.js", other, false).blocked);
    assert!(!judge(&e, "https://ok.example/a.js", other, true).blocked);
}

#[test]
fn a_page_the_exception_does_not_cover_is_unaffected() {
    let e = engine(RULES);
    // The flag is about the issuing page: a frame of another site asks with its own.
    assert!(
        judge(
            &e,
            "https://gen.example/ad.js",
            "https://frame.example/",
            false
        )
        .blocked
    );
    assert!(!judge(&e, "https://gen.example/ad.js", PAGE, true).blocked);
}

#[test]
fn redirects_and_modifier_rules_are_not_generic_blocks() {
    let e = engine(RULES);
    // AdGuard files `$redirect` apart from the blocking slot, so a generic one still serves.
    let r = judge(&e, "https://red.example/a.js", PAGE, true);
    assert!(r.blocked && r.redirect.is_some(), "{r:?}");
    // A `$redirect-rule` answers a block, and a specific block is left.
    let r = judge(&e, "https://redrule.example/a.js", PAGE, true);
    assert!(r.blocked && r.redirect.is_some(), "{r:?}");
    // `$removeparam` is untouched by the exception: with the generic block gone the request goes
    // on, cleaned.
    let r = judge_as(
        &e,
        "https://both.example/x.js?utm=1&a=2",
        PAGE,
        "xhr",
        false,
    );
    assert!(r.blocked);
    let r = judge_as(&e, "https://both.example/x.js?utm=1&a=2", PAGE, "xhr", true);
    assert!(!r.blocked, "{r:?}");
    assert_eq!(
        r.rewritten_url.as_deref(),
        Some("https://both.example/x.js?a=2")
    );
}

#[test]
fn nothing_changes_off_such_pages_and_the_check_is_not_asked_for_allowed_requests() {
    let e = engine(RULES);
    let asked = Cell::new(0u32);
    let urls = [
        "https://ads.example/x.js",
        "https://gen.example/ad.js",
        "https://spec.example/ad.js",
        "https://neg.example/ad.js",
        "https://imp.example/ad.js",
        "https://exc.example/ad.js",
        "https://red.example/a.js",
        "https://both.example/x.js?utm=1",
        "https://none.example/x.js",
        "https://ok.example/a.js",
        "https://nothing.example/",
    ];
    let mut allowed = 0;
    for u in urls {
        let q = Query::new(u, PAGE, "script");
        let (plain, g1) = e.check_gen_deferred_q(&q);
        let (v, g2) = e.check_gen_deferred_gb_q(&q, &|_| {
            asked.set(asked.get() + 1);
            None
        });
        assert_eq!(format!("{plain:?}"), format!("{v:?}"), "{u}");
        assert_eq!(g1.id, g2.id);
        allowed += !plain.blocked as u32;
    }
    assert!(allowed >= 2);
    assert_eq!(
        asked.get() as usize,
        urls.len() - allowed as usize,
        "asked once per blocked request, never for an allowed one"
    );
}

#[test]
fn a_build_without_generic_blocking_rules_has_no_second_engine() {
    let e = engine("||x.example/a.js$domain=site.example\n@@||y.example^\n");
    assert!(!e.generation().has_specific());
    let e = engine(RULES);
    assert!(e.generation().has_specific());
}

#[test]
fn resources_reloaded_later_reach_the_second_engine() {
    let e = engine(RULES);
    assert!(judge(&e, "https://red.example/a.js", PAGE, true)
        .redirect
        .is_some());
    // A resource reload rebuilds the engine; the second one follows it.
    e.set_resources_from_json("[]").unwrap();
    let r = judge(&e, "https://red.example/a.js", PAGE, true);
    assert!(r.blocked, "still blocks, now as a plain block: {r:?}");
    assert!(e.generation().has_specific());
}

#[test]
fn the_ip_range_lists_are_not_filter_rules_and_stay_on() {
    let e = SharedEngine::new();
    build_set(&[
        ListInput {
            id: "l".into(),
            content: RULES.into(),
            format: ListFormat::Abp,
            ..Default::default()
        },
        ListInput {
            id: "ip".into(),
            content: "203.0.113.0/24\n".into(),
            ..Default::default()
        },
    ])
    .install_into(&e);
    for gb in [false, true] {
        let r = judge(&e, "https://203.0.113.7/x.js", PAGE, gb);
        assert!(r.blocked, "gb={gb}: {r:?}");
        assert!(r.matched_rule.unwrap().starts_with("ip-list:"));
    }
    assert!(!judge(&e, "https://gen.example/ad.js", PAGE, true).blocked);
}

fn judge_at(e: &SharedEngine, url: &str, level: Option<GenericOff>) -> MatchResult {
    e.check_gen_deferred_gb_q(&Query::new(url, PAGE, "script"), &|_| level)
        .0
}

#[test]
fn an_important_exception_also_leaves_out_generic_important_blocks() {
    let e = engine(RULES);
    let (normal, important) = (Some(GenericOff::Normal), Some(GenericOff::Important));
    // A plain exception leaves a generic `$important` block alone, an `$important` one does not.
    assert!(judge_at(&e, "https://imp.example/ad.js", normal).blocked);
    assert!(!judge_at(&e, "https://imp.example/ad.js", important).blocked);
    // Without any exception it blocks.
    assert!(judge_at(&e, "https://imp.example/ad.js", None).blocked);
    // A specific `$important` block, and the rest of the plain blocks, behave as at the lower
    // reach.
    let r = judge_at(&e, "https://imp.example/dom.js", important);
    assert_eq!(
        r.matched_rule.as_deref(),
        Some("||imp.example/dom.js$important,domain=site.example")
    );
    assert!(!judge_at(&e, "https://gen.example/ad.js", important).blocked);
    assert!(judge_at(&e, "https://spec.example/ad.js", important).blocked);
}

#[test]
fn the_second_engine_is_built_off_the_request_path_or_asked_for() {
    let url = "https://gen.example/ad.js";
    let q = Query::new(url, PAGE, "script");
    let on = |_: &filter_engine::Generation| Some(GenericOff::Normal);
    let e = engine(RULES);
    // Not built: the non-building check says which generation needs it and answers nothing.
    assert!(!e.generation().specific_ready());
    let Err(g) = e.check_gen_deferred_gb_ready_q(&q, &on) else {
        panic!("answered without the second engine");
    };
    assert!(!g.specific_ready());
    // A page the exception does not cover, and an allowed request, never need it.
    let Ok((plain, _)) = e.check_gen_deferred_gb_ready_q(&q, &|_| None) else {
        panic!("a page no exception covers needs no second engine");
    };
    assert!(plain.blocked);
    // Built off the path, the same check answers, and with the verdict the building one gives.
    e.ensure_specific(&g);
    assert!(e.generation().specific_ready());
    let Ok((r, _)) = e.check_gen_deferred_gb_ready_q(&q, &on) else {
        panic!("built, so it answers");
    };
    assert!(!r.blocked);
    // The building check builds it itself.
    let e = engine(RULES);
    assert!(!e.check_gen_deferred_gb_q(&q, &on).0.blocked);
    assert!(e.generation().specific_ready());
}

#[test]
fn warming_builds_the_second_engine_only_when_the_page_set_needs_it() {
    let e = engine(RULES);
    e.warm_specific(&|_| false);
    assert!(!e.generation().specific_ready());
    e.warm_specific(&|g| g.has_specific());
    assert!(e.generation().specific_ready());
    // A build without generic blocking rules has none to warm.
    let e = engine("||x.example/a.js$domain=site.example\n");
    e.warm_specific(&|_| true);
    assert!(!e.generation().specific_ready());
}
