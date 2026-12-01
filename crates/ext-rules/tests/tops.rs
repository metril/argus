//! A request that may belong to several tabs (a frame shared by tabs the proxy cannot tell
//! apart) is judged once per top page: blocking and rewriting rules apply if ANY top satisfies
//! them, exceptions lift only the tops they cover, and no known top is no top (never the page
//! itself in its place).

use ext_rules::*;

fn rule(raw: &str) -> ExtRule {
    let mut r = ExtRule::new(ExtKind::Other, raw);
    r.trusted = true;
    r
}

fn build(rules: &[&str]) -> ExtIndex {
    ExtIndex::build(&rules.iter().map(|r| rule(r)).collect::<Vec<_>>())
}

/// Is a script of `a.test` made inside a frame blocked, when the frame may belong to `tops`?
fn blocked(rules: &[&str], tops: &[&str]) -> bool {
    let b = build(rules);
    let l = ExtLayers::one(&b);
    let mut r = RequestInfo::new("https://a.test/x.js", "GET", ResourceType::Script);
    r.source_url = Some("https://frame.test/");
    l.request_decision_tops(&r, tops, Excepted::No)
        .block
        .is_some()
}

const T1: &str = "https://t1.test/p";
const T2: &str = "https://t2.test/p";
const T3: &str = "https://t3.test/p";

#[test]
fn a_blocking_top_rule_applies_if_any_top_satisfies_it() {
    let rules = ["||a.test^$top=t1.test,method=get"];
    assert!(blocked(&rules, &[T1]), "one top: as ever");
    assert!(!blocked(&rules, &[T2]));
    assert!(blocked(&rules, &[T1, T2]), "two tops, one satisfies");
    assert!(blocked(&rules, &[T2, T1]), "whatever the order");
    assert!(!blocked(&rules, &[T2, T3]));
    assert!(blocked(&rules, &[T3, T2, T1]), "three tops");
    // No known top: no positive `top=` entry matches.
    assert!(!blocked(&rules, &[]));
}

#[test]
fn a_negated_top_rule_applies_if_any_top_is_not_the_exempt_one() {
    // `top=~t1.test`: block everywhere but in a tab whose top page is t1.test.
    let rules = ["||a.test^$top=~t1.test,method=get"];
    assert!(!blocked(&rules, &[T1]), "the exempt tab alone: not blocked");
    assert!(blocked(&rules, &[T2]));
    // The frame may be in the exempt tab or in another: the proxy cannot tell, and the other tab
    // is one where uBO blocks, so it is blocked.
    assert!(blocked(&rules, &[T1, T2]));
    assert!(blocked(&rules, &[T2, T1]));
    // No known top reads as uBO's empty top hostname: every `~` entry matches.
    assert!(blocked(&rules, &[]));
}

#[test]
fn a_top_exception_lifts_only_when_every_top_is_covered() {
    let rules = [
        "||a.test^$method=get",
        "@@||a.test^$top=t1.test|t2.test,method=get",
    ];
    assert!(!blocked(&rules, &[T1]), "one covered top lifts");
    assert!(!blocked(&rules, &[T1, T2]), "both covered");
    assert!(
        blocked(&rules, &[T1, T3]),
        "a top that is not covered keeps the block"
    );
    assert!(blocked(&rules, &[T3, T1]));
    assert!(blocked(&rules, &[T3]));
    // No known top: the exception does not lift, whatever its entries.
    assert!(blocked(&rules, &[]));
    let neg = [
        "||a.test^$method=get",
        "@@||a.test^$top=~t3.test,method=get",
    ];
    assert!(!blocked(&neg, &[T1, T2]));
    assert!(blocked(&neg, &[T1, T3]));
    assert!(
        blocked(&neg, &[]),
        "an exception on `~` entries needs a known top too"
    );
}

#[test]
fn a_rule_and_an_exception_on_the_same_top_cancel_per_tab() {
    // Tab 1 (t1): the block rule applies and its exception too: not blocked; tab 2 (t2): the rule
    // does not apply. uBO blocks in neither tab, so neither does the proxy.
    let rules = [
        "||a.test^$top=t1.test,method=get",
        "@@||a.test^$top=t1.test,method=get",
    ];
    assert!(!blocked(&rules, &[T1, T2]));
    // A third tab where the rule applies and the exception does not keeps the block.
    let rules = [
        "||a.test^$top=t1.test|t3.test,method=get",
        "@@||a.test^$top=t1.test,method=get",
    ];
    assert!(blocked(&rules, &[T1, T3]));
    assert!(!blocked(&rules, &[T1, T2]));
}

#[test]
fn one_top_and_rules_without_a_top_are_one_judgement() {
    let b = build(&["||a.test^$method=get", "||c.test^$top=t1.test"]);
    let l = ExtLayers::one(&b);
    let mut r = RequestInfo::new("https://a.test/x.js", "GET", ResourceType::Script);
    r.source_url = Some("https://frame.test/");
    let one = l.request_decision_tops(&r, &[T1], Excepted::No);
    let mut plain = r;
    plain.top_url = Some(T1);
    assert_eq!(one, l.request_decision(&plain, Excepted::No));
    // Without a top rule the tops make no difference.
    let b = build(&["||a.test^$method=get"]);
    let l = ExtLayers::one(&b);
    let many = l.request_decision_tops(&r, &[T1, T2, T3], Excepted::No);
    assert_eq!(many, l.request_decision(&r, Excepted::No));
}

#[test]
fn the_response_plan_follows_the_same_rule() {
    let b = build(&["||a.test^$removeheader=x-secret,top=t1.test"]);
    let l = ExtLayers::for_responses(Some(&b), None);
    let rh = [("x-secret", "1")];
    let resp = ResponseInfo {
        status: 200,
        headers: &rh,
    };
    let mut r = RequestInfo::new("https://a.test/x.js", "GET", ResourceType::Script);
    r.source_url = Some("https://frame.test/");
    let edits = |tops: &[&str]| l.response_plan_tops(&r, tops, &resp).header_edits.len();
    assert_eq!(edits(&[T1]), 1);
    assert_eq!(edits(&[T2]), 0);
    assert_eq!(edits(&[T2, T1]), 1);
    assert_eq!(edits(&[]), 0);
}

#[test]
fn one_rule_must_cover_the_page_and_its_origin_probe() {
    // A front-page rule and an unrelated prefix rule do not make a host-wide exception together.
    let b = build(&["@@|https://x.test/|$document", "@@||x.test/argus$document"]);
    let l = ExtLayers::one(&b);
    let (page, probe) = ("https://x.test/", "https://x.test/argus-origin-probe/");
    assert!(l.page_exceptions(page).base.is_some());
    assert!(l.page_exceptions(probe).base.is_some());
    assert!(l.page_exceptions_covering(&[page, probe]).is_none());
    // One host-wide rule covers both.
    let b = build(&["@@||x.test^$document"]);
    let l = ExtLayers::one(&b);
    assert!(l.page_exceptions_covering(&[page, probe]).base.is_some());
}

/// A tie between tops that each rewrite the request goes to the first listed (the newest).
#[test]
fn a_tie_between_tops_goes_to_the_first_listed() {
    let b = build(&[
        "||a.test^$urltransform=/x.js/one.js/,top=t1.test",
        "||a.test^$urltransform=/x.js/two.js/,top=t2.test",
    ]);
    let l = ExtLayers::one(&b);
    let mut r = RequestInfo::new("https://a.test/x.js", "GET", ResourceType::Script);
    r.source_url = Some("https://frame.test/");
    let to = |tops: &[&str]| {
        l.request_decision_tops(&r, tops, Excepted::No)
            .rewrite_url
            .map(|u| u.0)
    };
    assert_eq!(to(&[T1, T2]).as_deref(), Some("https://a.test/one.js"));
    assert_eq!(to(&[T2, T1]).as_deref(), Some("https://a.test/two.js"));
    assert_eq!(to(&[T3, T2]).as_deref(), Some("https://a.test/two.js"));
}

/// The response plans of several tops are united where the two layers' merge unites outputs;
/// what cannot be united (the one `$referrerpolicy`, the userscripts switched off) is the first
/// listed top's.
#[test]
fn the_response_plans_of_several_tops_are_united() {
    let b = build(&[
        "||a.test^$removeheader=x-one,top=t1.test",
        "||a.test^$removeheader=x-two,top=t2.test",
        "||a.test^$replace=/aa/bb/,top=t1.test",
        "||a.test^$replace=/cc/dd/,top=t2.test",
        "||a.test^$replace=/ee/ff/",
    ]);
    let l = ExtLayers::for_responses(Some(&b), None);
    let rh = [
        ("x-one", "1"),
        ("x-two", "1"),
        ("content-type", "text/plain"),
    ];
    let resp = ResponseInfo {
        status: 200,
        headers: &rh,
    };
    let mut r = RequestInfo::new("https://a.test/x.txt", "GET", ResourceType::Xhr);
    r.source_url = Some("https://frame.test/");
    let plan = |tops: &[&str]| l.response_plan_tops(&r, tops, &resp);
    let names = |p: &ResponsePlan<'_>| {
        let mut v: Vec<String> = p
            .header_edits
            .iter()
            .map(|e| e.name().to_string())
            .collect();
        v.sort();
        v
    };
    // One top: its own rules only.
    let one = plan(&[T1]);
    assert_eq!(names(&one), ["x-one"]);
    assert_eq!(one.body.len(), 2, "its replace and the top-less one");
    // Two tops: both tabs' rules apply (a rule that applies in any of them), once each.
    let both = plan(&[T1, T2]);
    assert_eq!(names(&both), ["x-one", "x-two"]);
    assert_eq!(both.body.len(), 3, "t1's, t2's and the shared replace once");
    assert_eq!(
        names(&plan(&[T2, T1])),
        ["x-one", "x-two"],
        "order does not matter"
    );
    // A third top no rule names adds nothing and drops nothing.
    let three = plan(&[T3, T1, T2]);
    assert_eq!(names(&three), ["x-one", "x-two"]);
    assert_eq!(three.body.len(), 3);
}

#[test]
fn a_blocking_response_plan_of_any_top_wins() {
    let b = build(&[
        "/blk$header=x-ad:yes,top=t1.test",
        "||a.test^$referrerpolicy=origin,top=t1.test",
        "||a.test^$referrerpolicy=no-referrer,top=t2.test",
    ]);
    let l = ExtLayers::for_responses(Some(&b), None);
    let rh = [("x-ad", "yes"), ("content-type", "text/html")];
    let resp = ResponseInfo {
        status: 200,
        headers: &rh,
    };
    let mut r = RequestInfo::new("https://a.test/blk", "GET", ResourceType::Document);
    r.top_url = None;
    let plan = |tops: &[&str]| l.response_plan_tops(&r, tops, &resp);
    assert!(plan(&[T1, T2]).block.is_some());
    assert!(plan(&[T2, T1]).block.is_some(), "a block of any top wins");
    assert!(plan(&[T2, T3]).block.is_none());
}
