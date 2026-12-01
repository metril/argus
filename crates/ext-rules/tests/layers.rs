//! A profile's own rules judged together with the lists' (the two layers of `ExtLayers`): the
//! precedence matrix, per-output merging, and equivalence with a single index where the layers
//! cannot disagree.

use ext_rules::*;
use std::net::IpAddr;

fn rule(raw: &str) -> ExtRule {
    let mut r = ExtRule::new(ExtKind::Other, raw);
    r.trusted = true;
    r.list = "L".into();
    r
}

fn build(rules: &[&str]) -> ExtIndex {
    ExtIndex::build(&rules.iter().map(|r| rule(r)).collect::<Vec<_>>())
}

fn get(url: &str, ty: ResourceType) -> RequestInfo<'_> {
    let mut r = RequestInfo::new(url, "GET", ty);
    r.source_url = Some("https://page.example/");
    r
}

/// `Some(is_own)`: the block slot of a request to `https://a.test/x` and whose rule holds it.
fn block(base: &[&str], own: &[&str], exc: Excepted) -> Option<bool> {
    let (b, o) = (build(base), build(own));
    let l = ExtLayers::new(Some(&b), Some(&o));
    let d = l.request_decision(&get("https://a.test/x", ResourceType::Xhr), exc);
    d.block.map(ExtLayers::is_own)
}

const BLOCK: &str = "||a.test^$method=get";
const IMPORTANT: &str = "||a.test^$method=get,important";
const EXC: &str = "@@||a.test^$method=get";
const EXC_IMPORTANT: &str = "@@||a.test^$method=get,important";

#[test]
fn an_own_exception_cancels_a_list_block_even_when_important() {
    assert_eq!(block(&[BLOCK], &[EXC], Excepted::No), None);
    assert_eq!(block(&[IMPORTANT], &[EXC], Excepted::No), None);
    assert_eq!(block(&[IMPORTANT], &[EXC_IMPORTANT], Excepted::No), None);
    // Control: the same two rules in one index keep the important block.
    let one = build(&[IMPORTANT, EXC]);
    let d = one.request_decision(&get("https://a.test/x", ResourceType::Xhr));
    assert!(d.block.is_some());
}

#[test]
fn a_list_exception_never_cancels_an_own_block() {
    assert_eq!(block(&[EXC], &[BLOCK], Excepted::No), Some(true));
    assert_eq!(block(&[EXC_IMPORTANT], &[BLOCK], Excepted::No), Some(true));
    assert_eq!(block(&[EXC], &[IMPORTANT], Excepted::No), Some(true));
    // ... while it still cancels a list block.
    assert_eq!(block(&[BLOCK, EXC], &[], Excepted::No), None);
}

#[test]
fn inside_one_layer_the_usual_rules_stay() {
    // Own: an `$important` block beats a plain exception, a plain block does not.
    assert_eq!(block(&[], &[IMPORTANT, EXC], Excepted::No), Some(true));
    assert_eq!(block(&[], &[BLOCK, EXC], Excepted::No), None);
    assert_eq!(block(&[], &[IMPORTANT, EXC_IMPORTANT], Excepted::No), None);
    // Base: the same.
    assert_eq!(block(&[IMPORTANT, EXC], &[], Excepted::No), Some(false));
    assert_eq!(block(&[BLOCK, EXC], &[], Excepted::No), None);
}

#[test]
fn an_unrelated_own_exception_changes_nothing() {
    assert_eq!(
        block(&[BLOCK], &["@@||b.test^$method=get"], Excepted::No),
        Some(false)
    );
}

#[test]
fn the_logged_block_is_the_first_own_rule_else_the_first_list_rule() {
    assert_eq!(block(&[BLOCK], &[BLOCK], Excepted::No), Some(true));
    assert_eq!(
        block(&[BLOCK], &["||b.test^$method=get"], Excepted::No),
        Some(false)
    );
}

#[test]
fn the_engine_exception_reaches_by_layer() {
    // A list engine's `@@` suppresses list blocks only, `$important` ones excepted.
    assert_eq!(block(&[BLOCK], &[], Excepted::Base), None);
    assert_eq!(block(&[IMPORTANT], &[], Excepted::Base), Some(false));
    assert_eq!(block(&[], &[BLOCK], Excepted::Base), Some(true));
    assert_eq!(block(&[BLOCK], &[BLOCK], Excepted::Base), Some(true));
    // The own engine's `@@` suppresses every list block, and own ones that are not important.
    assert_eq!(block(&[BLOCK], &[], Excepted::Own), None);
    assert_eq!(block(&[IMPORTANT], &[], Excepted::Own), None);
    assert_eq!(block(&[], &[BLOCK], Excepted::Own), None);
    assert_eq!(block(&[], &[IMPORTANT], Excepted::Own), Some(true));
    assert_eq!(block(&[BLOCK], &[IMPORTANT], Excepted::Own), Some(true));
    // The list's `$important` block and the own block both survive a list engine's exception; the
    // own one is the one logged.
    assert_eq!(block(&[IMPORTANT], &[BLOCK], Excepted::Base), Some(true));
    assert_eq!(block(&[IMPORTANT], &[BLOCK], Excepted::Own), None);
}

#[test]
fn an_own_badfilter_switches_off_the_list_rule_it_names_and_not_the_reverse() {
    let bad = "||a.test^$method=get,badfilter";
    assert_eq!(block(&[BLOCK], &[bad], Excepted::No), None);
    // Only the rule with that text: another one stays.
    assert_eq!(
        block(&["||a.test/x^$method=get"], &[bad], Excepted::No),
        Some(false)
    );
    // A list's `$badfilter` never touches an own rule.
    assert_eq!(block(&[bad], &[BLOCK], Excepted::No), Some(true));
    // And it still does its job inside its own layer.
    assert_eq!(block(&[BLOCK, bad], &[], Excepted::No), None);
    assert_eq!(block(&[], &[BLOCK, bad], Excepted::No), None);
}

fn with_headers<'a>(url: &'a str, h: &'a [(&'a str, &'a str)]) -> RequestInfo<'a> {
    RequestInfo {
        headers: h,
        source_url: Some("https://page.example/"),
        ..RequestInfo::new(url, "GET", ResourceType::Script)
    }
}

fn blocked_with(base: &[&str], own: &[&str], h: &[(&str, &str)]) -> Option<bool> {
    let (b, o) = (build(base), build(own));
    let l = ExtLayers::new(Some(&b), Some(&o));
    l.request_decision(&with_headers("https://a.example/s.js", h), Excepted::No)
        .block
        .map(ExtLayers::is_own)
}

#[test]
fn a_header_exception_reaches_across_layers_in_one_direction() {
    let h = [("x-a", "1")];
    let block = "||a.example^$requestheader=x-a";
    // An own `@@$header` cancels a list `$requestheader` block (uBO keeps both in one realm), and
    // so does its own request-header exception.
    for exc in [
        "@@||a.example^$header=x-a",
        "@@||a.example^$requestheader=x-a",
        "@@||a.example^$script",
    ] {
        assert_eq!(blocked_with(&[block], &[exc], &h), None, "{exc}");
    }
    // The exception of another value leaves it blocked.
    assert_eq!(
        blocked_with(&[block], &["@@||a.example^$requestheader=x-b"], &h),
        Some(false)
    );
    // `$important` list blocks lose to an own exception too.
    assert_eq!(
        blocked_with(
            &["||a.example^$requestheader=x-a,important"],
            &["@@||a.example^$header=x-a"],
            &h
        ),
        None
    );
    // A list's exception never cancels an own `$requestheader` block.
    for exc in [
        "@@||a.example^$header=x-a",
        "@@||a.example^$requestheader=x-a",
    ] {
        assert_eq!(blocked_with(&[exc], &[block], &h), Some(true), "{exc}");
    }
    // The own block still reads the request's headers.
    assert_eq!(blocked_with(&[], &[block], &[]), None);
    assert_eq!(blocked_with(&[], &[block], &h), Some(true));
}

fn redirect(base: &[&str], own: &[&str]) -> Option<(String, bool)> {
    let (b, o) = (build(base), build(own));
    let l = ExtLayers::new(Some(&b), Some(&o));
    let d = l.request_decision(
        &get("https://r.test/a.js", ResourceType::Script),
        Excepted::No,
    );
    d.redirect.map(|(n, id)| (n, ExtLayers::is_own(id)))
}

#[test]
fn redirects_go_by_priority_and_a_tie_goes_to_the_own_layer() {
    let r = |name: &str| format!("||r.test/a.js$redirect={name}");
    assert_eq!(
        redirect(&[&r("noopjs:5")], &[&r("nooptext:1")]),
        Some(("noopjs".into(), false))
    );
    assert_eq!(
        redirect(&[&r("noopjs:1")], &[&r("nooptext:5")]),
        Some(("nooptext".into(), true))
    );
    assert_eq!(
        redirect(&[&r("noopjs:3")], &[&r("nooptext:3")]),
        Some(("nooptext".into(), true))
    );
    assert_eq!(
        redirect(&[&r("noopjs")], &[]),
        Some(("noopjs".into(), false))
    );
    // An own exception cancels the list's redirect even when `$important`; a list exception does
    // not cancel the own one.
    let exc = "@@||r.test/a.js$redirect";
    assert_eq!(redirect(&[&r("noopjs")], &[exc]), None);
    assert_eq!(
        redirect(&[&format!("{},important", r("noopjs"))], &[exc]),
        None
    );
    assert_eq!(
        redirect(&[exc], &[&r("noopjs")]),
        Some(("noopjs".into(), true))
    );
}

#[test]
fn the_engine_exception_covers_a_redirect_by_layer() {
    let (b, o) = (
        build(&["||r.test/a.js$redirect=noopjs:9"]),
        build(&["||r.test/a.js$redirect=nooptext:1"]),
    );
    let l = ExtLayers::new(Some(&b), Some(&o));
    let req = get("https://r.test/a.js", ResourceType::Script);
    // The list engine's exception removes the winning list redirect; the own one takes its place.
    let d = l.request_decision(&req, Excepted::Base);
    assert_eq!(d.redirect.as_ref().map(|r| r.0.as_str()), Some("nooptext"));
    // The own engine's exception removes both.
    let d = l.request_decision(&req, Excepted::Own);
    assert!(d.redirect.is_none());
}

fn decide(base: &[&str], own: &[&str], url: &str, h: &[(&str, &str)]) -> RequestDecision {
    let (b, o) = (build(base), build(own));
    let l = ExtLayers::new(Some(&b), Some(&o));
    let mut r = with_headers(url, h);
    r.resource_type = ResourceType::Document;
    r.source_url = None;
    l.request_decision(&r, Excepted::No)
}

#[test]
fn removeparam_is_the_union_of_both_layers_and_exceptions_pair_by_layer() {
    let url = "https://s.test/p?a=1&b=2&c=3";
    let cleaned = |d: &RequestDecision| d.cleaned_url.as_ref().map(|c| c.0.clone());
    let d = decide(
        &["||s.test^$removeparam=a"],
        &["||s.test^$removeparam=b"],
        url,
        &[],
    );
    assert_eq!(cleaned(&d).as_deref(), Some("https://s.test/p?c=3"));
    // Own exception for a list's parameter; a list exception for an own one does nothing.
    let d = decide(
        &["||s.test^$removeparam=a"],
        &["@@||s.test^$removeparam=a", "||s.test^$removeparam=b"],
        url,
        &[],
    );
    assert_eq!(cleaned(&d).as_deref(), Some("https://s.test/p?a=1&c=3"));
    let d = decide(
        &["@@||s.test^$removeparam=b"],
        &["||s.test^$removeparam=b"],
        url,
        &[],
    );
    assert_eq!(cleaned(&d).as_deref(), Some("https://s.test/p?a=1&c=3"));
}

#[test]
fn urltransforms_apply_in_sequence_the_lists_first() {
    let d = decide(
        &["||s.test/*$urltransform=/a/b/"],
        &["||s.test/*$urltransform=/b/c/"],
        "https://s.test/a",
        &[],
    );
    assert_eq!(
        d.rewrite_url.as_ref().map(|u| u.0.as_str()),
        Some("https://s.test/c")
    );
    // Reversed roles: the own transform runs second, so it never sees the list's input.
    let d = decide(
        &["||s.test/*$urltransform=/b/c/"],
        &["||s.test/*$urltransform=/a/b/"],
        "https://s.test/a",
        &[],
    );
    assert_eq!(
        d.rewrite_url.as_ref().map(|u| u.0.as_str()),
        Some("https://s.test/b")
    );
}

#[test]
fn request_cookies_and_headers_are_the_union() {
    let h = [("cookie", "c0=1; c1=2; c2=3"), ("x-client-data", "z")];
    let d = decide(
        &[
            "||s.test^$cookie=c0",
            "||s.test^$removeheader=request:x-client-data",
        ],
        &["||s.test^$cookie=c1"],
        "https://s.test/",
        &h,
    );
    let edits = format!("{:?}", d.header_edits);
    assert!(
        edits.contains("c2=3") && !edits.contains("c0") && !edits.contains("c1"),
        "{edits}"
    );
    assert!(edits.contains("x-client-data"), "{edits}");
    // An own exception re-admits the list's cookie.
    let d = decide(
        &["||s.test^$cookie=c0"],
        &["@@||s.test^$cookie=c0"],
        "https://s.test/",
        &h,
    );
    assert!(d.header_edits.is_empty(), "{:?}", d.header_edits);
}

#[test]
fn top_rules_in_either_layer_judge_the_top_page() {
    let (b, o) = (
        build(&["||t.test^$top=a.example"]),
        build(&["||u.test^$top=b.example"]),
    );
    let l = ExtLayers::new(Some(&b), Some(&o));
    assert!(l.has_top_rules());
    let at = |url: &'static str, top: &'static str| {
        let mut r = get(url, ResourceType::Script);
        r.top_url = Some(top);
        l.request_decision(&r, Excepted::No).block
    };
    assert!(at("https://t.test/x", "https://a.example/").is_some());
    assert!(at("https://t.test/x", "https://b.example/").is_none());
    assert!(at("https://u.test/x", "https://b.example/").is_some_and(ExtLayers::is_own));
    assert!(at("https://u.test/x", "https://a.example/").is_none());
    let plain = build(&["||t.test^"]);
    assert!(!ExtLayers::new(Some(&plain), None).has_top_rules());
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn network_rules_an_own_verdict_wins_else_the_lists() {
    let verdict = |base: &[&str], own: &[&str]| {
        let (b, o) = (build(base), build(own));
        let l = ExtLayers::new(Some(&b), Some(&o));
        match l.network_decision(ip("10.0.0.7"), 443) {
            NetworkVerdict::Block(i) => ("block", ExtLayers::is_own(i)),
            NetworkVerdict::Bypass(i) => ("bypass", ExtLayers::is_own(i)),
            NetworkVerdict::None => ("none", false),
        }
    };
    assert_eq!(verdict(&["10.0.0.7$network"], &[]), ("block", false));
    assert_eq!(verdict(&[], &["10.0.0.7$network"]), ("block", true));
    // An own bypass beats a list's block; a list's bypass does not cancel an own block.
    assert_eq!(
        verdict(&["10.0.0.7$network"], &["@@10.0.0.7$network"]),
        ("bypass", true)
    );
    assert_eq!(
        verdict(&["@@10.0.0.7$network"], &["10.0.0.7$network"]),
        ("block", true)
    );
    // Own rules that do not match the endpoint leave the lists' verdict.
    assert_eq!(
        verdict(&["10.0.0.7$network"], &["10.0.0.8$network"]),
        ("block", false)
    );
    // An own `$badfilter` switches off the list's rule.
    assert_eq!(
        verdict(&["10.0.0.7$network"], &["10.0.0.7$network,badfilter"]),
        ("none", false)
    );
    assert_eq!(
        verdict(&["10.0.0.7$network,badfilter"], &["10.0.0.7$network"]),
        ("block", true)
    );
    // An own network rule counts for the view's flags.
    let o = build(&["10.0.0.7$network"]);
    assert!(ExtLayers::new(None, Some(&o)).has_network_rules());
}

#[test]
fn cname_an_own_exemption_beats_a_list_block_and_not_the_reverse() {
    let verdict = |base: &[&str], own: &[&str]| {
        let (b, o) = (build(base), build(own));
        let l = ExtLayers::new(Some(&b), Some(&o));
        let r = get("https://metrics.site.example/p.js", ResourceType::Script);
        let d = l.cname_decision(&r, "tracker.example");
        (
            d.block.map(ExtLayers::is_own),
            d.exempt.map(ExtLayers::is_own),
        )
    };
    let block = "||tracker.example^$cname";
    let exc = "@@||tracker.example^$cname";
    assert_eq!(verdict(&[block], &[]), (Some(false), None));
    assert_eq!(verdict(&[block], &[exc]), (None, Some(true)));
    assert_eq!(verdict(&[exc], &[block]), (Some(true), None));
    assert_eq!(verdict(&[exc], &[]), (None, Some(false)));
    assert_eq!(verdict(&[block], &[block]), (Some(true), None));
}

#[test]
fn urlskip_the_own_target_comes_first() {
    let skip = |base: &[&str], own: &[&str]| {
        let (b, o) = (build(base), build(own));
        let l = ExtLayers::new(Some(&b), Some(&o));
        let mut r = get(
            "https://sn.test/st?url=https%3A%2F%2Fdest.example%2F&to=https%3A%2F%2Fother.example%2F",
            ResourceType::Document,
        );
        r.source_url = None;
        l.urlskip_target(&r, false).map(|t| t.0)
    };
    let (u, t) = (
        "||sn.test/st?$doc,urlskip=?url",
        "||sn.test/st?$doc,urlskip=?to",
    );
    assert_eq!(skip(&[u], &[]).as_deref(), Some("https://dest.example/"));
    assert_eq!(skip(&[u], &[t]).as_deref(), Some("https://other.example/"));
    assert_eq!(skip(&[t], &[u]).as_deref(), Some("https://dest.example/"));
    // An own exception cancels the list's skip; a list exception does not cancel the own one.
    assert_eq!(skip(&[u], &["@@||sn.test^$urlskip"]), None);
    assert_eq!(
        skip(&["@@||sn.test^$urlskip"], &[u]).as_deref(),
        Some("https://dest.example/")
    );
}

#[test]
fn ip_rules_exceptions_and_the_engine_exception_by_layer() {
    let decide = |base: &[&str], own: &[&str], exc: Excepted| {
        let (b, o) = (build(base), build(own));
        let l = ExtLayers::new(Some(&b), Some(&o));
        let r = get("https://x.top/", ResourceType::Document);
        l.ip_decision(&r, ip("13.143.164.28"), exc)
            .map(ExtLayers::is_own)
    };
    let rule = "||x.top^$doc,ipaddress=13.143.164.28";
    let exc = "@@||x.top^$doc,ipaddress=13.143.164.28";
    assert_eq!(decide(&[rule], &[], Excepted::No), Some(false));
    assert_eq!(decide(&[], &[rule], Excepted::No), Some(true));
    assert_eq!(decide(&[rule], &[exc], Excepted::No), None);
    assert_eq!(decide(&[exc], &[rule], Excepted::No), Some(true));
    assert_eq!(decide(&[rule], &[], Excepted::Base), None);
    assert_eq!(decide(&[rule], &[rule], Excepted::Base), Some(true));
    assert_eq!(decide(&[rule], &[rule], Excepted::Own), None);
    let (b, o) = (build(&[rule]), build(&[]));
    assert!(ExtLayers::new(Some(&b), Some(&o)).has_ip_rules());
}

#[test]
fn page_level_exceptions_and_switches_union() {
    let (b, o) = (
        build(&["@@||a.test^$stealth=webrtc", "@@||g.test^$genericblock"]),
        build(&["@@||a.test^$stealth=useragent", "@@||h.test^$generichide"]),
    );
    let l = ExtLayers::new(Some(&b), Some(&o));
    let off = l.stealth_off(&RequestInfo::new(
        "https://a.test/",
        "GET",
        ResourceType::Document,
    ));
    assert_eq!(
        off,
        stealth::parse_value("webrtc").unwrap() | stealth::parse_value("useragent").unwrap()
    );
    assert!(l.genericblock("https://g.test/").is_some());
    assert!(l.genericblock("https://h.test/").is_none());
    assert!(l.generichide("https://h.test/"));
    assert!(!l.generichide("https://g.test/"));
    assert!(l.has_genericblock());
    let o2 = build(&[
        "@@||g.test^$genericblock,badfilter",
        "@@||q.test^$genericblock",
    ]);
    let l = ExtLayers::new(Some(&b), Some(&o2));
    assert!(l.genericblock("https://g.test/").is_none(), "own badfilter");
    assert!(l.genericblock("https://q.test/").is_some());
}

#[test]
fn page_exempt_and_removeparam_exemption_by_layer() {
    let (b, o) = (
        build(&["@@||a.test^$document", "@@||s.test^$removeparam=x"]),
        build(&["@@||b.test^$document", "@@||s.test^$removeparam=y"]),
    );
    let l = ExtLayers::new(Some(&b), Some(&o));
    let at = |u: &'static str| l.page_exempt(&RequestInfo::new(u, "GET", ResourceType::Document));
    assert!(at("https://a.test/") && at("https://b.test/") && !at("https://c.test/"));
    let req = RequestInfo::new("https://s.test/p?x=1&y=2", "GET", ResourceType::Document);
    // Params the lists' engine dropped: an exemption of either layer re-admits them; params the
    // own engine dropped: only an own exemption does.
    let mut both = l.removeparam_exemption(&req, false).unwrap().1;
    both.sort();
    assert_eq!(both, ["x", "y"]);
    assert_eq!(l.removeparam_exemption(&req, true).unwrap().1, ["y"]);
}

#[test]
fn an_own_layer_without_a_list_index_still_works() {
    let o = build(&[BLOCK]);
    let l = ExtLayers::new(None, Some(&o));
    let d = l.request_decision(&get("https://a.test/x", ResourceType::Xhr), Excepted::No);
    let id = d.block.expect("blocked");
    assert!(ExtLayers::is_own(id));
    assert_eq!(l.rule(id).map(|r| r.raw.as_str()), Some(BLOCK));
    assert!(l.has_request_rules());
    // No layers at all: nothing.
    let none = ExtLayers::new(None, None);
    assert!(!none.has_request_rules());
    assert!(none
        .request_decision(&get("https://a.test/x", ResourceType::Xhr), Excepted::No)
        .is_noop());
}

#[test]
fn own_rules_that_cannot_act_on_requests_leave_the_single_index_path() {
    let b = build(&[BLOCK]);
    for own in [
        "||a.test^$replace=/a/b/",
        "##^script:has-text(x)",
        "||a.test^$referrerpolicy=origin",
    ] {
        let o = build(&[own]);
        assert!(!o.acts_on_requests(), "{own}");
        assert!(!ExtLayers::new(Some(&b), Some(&o)).has_own(), "{own}");
    }
    for own in [
        BLOCK,
        "10.0.0.1$network",
        "||a.test^$method=get,badfilter",
        "@@||g.test^$genericblock",
    ] {
        let o = build(&[own]);
        assert!(o.acts_on_requests(), "{own}");
        assert!(ExtLayers::new(Some(&b), Some(&o)).has_own(), "{own}");
    }
}

// ---- equivalence ---------------------------------------------------------------------------------

/// Deterministic generator (xorshift): the tests need no randomness crate and must not flake.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn positive(rng: &mut Rng) -> String {
    let (h, k) = (rng.below(3), rng.below(3));
    match rng.below(4) {
        0 => format!("||h{h}.test^$removeparam=p{k}"),
        1 => format!("||h{h}.test^$urltransform=/s{k}/t{k}/"),
        2 => format!("||h{h}.test^$cookie=c{k}"),
        _ => format!("||h{h}.test^$removeheader=request:x-client-data"),
    }
}

fn own_only(rng: &mut Rng) -> String {
    let (h, k) = (rng.below(3), rng.below(3));
    match rng.below(4) {
        0 => format!("@@||h{h}.test^$removeparam=p{k}"),
        1 => format!("@@||h{h}.test^$cookie=c{k}"),
        2 => format!("@@||h{h}.test^$removeheader"),
        _ => format!("{},badfilter", positive(rng)),
    }
}

/// A decision with its rule ids resolved to the rules' text, so two indexes can be compared.
fn shape(l: ExtLayers<'_>, d: &RequestDecision) -> String {
    let raw = |id: RuleId| l.rule(id).map(|r| r.raw.clone()).unwrap_or_default();
    format!(
        "block={:?} rewrite={:?} cleaned={:?} edits={:?} matched={:?} redirect={:?}",
        d.block.map(raw),
        d.rewrite_url.as_ref().map(|(u, id)| (u.clone(), raw(*id))),
        d.cleaned_url.as_ref().map(|(u, id)| (u.clone(), raw(*id))),
        d.header_edits,
        d.matched.iter().map(|&i| raw(i)).collect::<Vec<_>>(),
        d.redirect.as_ref().map(|(n, id)| (n.clone(), raw(*id))),
    )
}

#[test]
fn layers_equal_one_index_where_they_cannot_disagree() {
    // The lists hold no exception, `$badfilter` or `$important`: two layers judge exactly as the
    // concatenated rules in one index do (own exceptions and badfilters included).
    let mut rng = Rng(0x9e3779b97f4a7c15);
    let cookie = "c0=1; c1=2; c2=3";
    for round in 0..400 {
        let base: Vec<String> = (0..rng.below(7)).map(|_| positive(&mut rng)).collect();
        let own: Vec<String> = (0..rng.below(7))
            .map(|_| {
                if rng.below(3) == 0 {
                    own_only(&mut rng)
                } else {
                    positive(&mut rng)
                }
            })
            .collect();
        let b = build(&base.iter().map(String::as_str).collect::<Vec<_>>());
        let o = build(&own.iter().map(String::as_str).collect::<Vec<_>>());
        let cat: Vec<&str> = base.iter().chain(&own).map(String::as_str).collect();
        let c = build(&cat);
        let layers = ExtLayers::new(Some(&b), Some(&o));
        let single = ExtLayers::one(&c);
        for h in 0..3 {
            let url = format!("https://h{h}.test/s0s1s2?p0=1&p1=2&p2=3");
            let hdr = [("cookie", cookie), ("x-client-data", "z")];
            let mut r = RequestInfo::new(&url, "GET", ResourceType::Document);
            r.headers = &hdr;
            let (x, y) = (
                layers.request_decision(&r, Excepted::No),
                single.request_decision(&r, Excepted::No),
            );
            assert_eq!(
                shape(layers, &x),
                shape(single, &y),
                "round {round}: base {base:?} own {own:?} url {url}"
            );
        }
    }
}

#[test]
fn an_empty_own_layer_changes_nothing() {
    // `Two(base, empty)` equals `One(base)`: the view with an own index that holds no rule.
    let mut rng = Rng(42);
    for round in 0..100 {
        let base: Vec<String> = (0..rng.below(8)).map(|_| positive(&mut rng)).collect();
        let b = build(&base.iter().map(String::as_str).collect::<Vec<_>>());
        let empty = build(&[]);
        // An index with nothing in it is dropped from the view, so the view is the single index.
        let l = ExtLayers::new(Some(&b), Some(&empty));
        assert!(!l.has_own());
        let url = "https://h1.test/s0s1s2?p0=1&p1=2&p2=3";
        let hdr = [("cookie", "c0=1; c1=2"), ("x-client-data", "z")];
        let mut r = RequestInfo::new(url, "GET", ResourceType::Document);
        r.headers = &hdr;
        let (x, y) = (l.request_decision(&r, Excepted::No), b.request_decision(&r));
        assert_eq!(
            shape(l, &x),
            shape(ExtLayers::one(&b), &y),
            "round {round}: {base:?}"
        );
    }
}

// ---- the rule viewer -----------------------------------------------------------------------------

#[test]
fn own_exceptions_that_reach_response_outputs_are_not_enforced() {
    let flagged = |raw: &str| own_rule_not_enforced(&rule(raw)).is_some();
    // Their request-side half works; what they would cancel on responses and pages is applied
    // from the lists only, so nothing is cancelled there yet.
    for raw in [
        "@@||site.test^$content",
        "@@||site.test^$specifichide",
        "@@||site.test^$elemhide",
        "@@||site.test^$jsinject",
        "@@||site.test^$generichide",
        "@@||site.test^$extension",
        "@@||site.test^$replace",
        "||site.test^$replace=/a/b/",
        "||site.test^$replace=/a/b/,badfilter",
        "||site.test^$csp=img-src 'none',badfilter",
    ] {
        assert!(flagged(raw), "{raw}");
    }
    // Request-side exceptions and rules, page-level ones the layers do cover, and header policies.
    for raw in [
        "@@||site.test^$removeparam=x",
        // `@@$document` is a type: it cancels request-side rules (and the overlay engine's own
        // document handling), with no response output of its own.
        "@@||site.test^$document",
        "@@||site.test^$genericblock",
        "||site.test^$method=get",
        "||site.test^$method=get,badfilter",
        "||site.test^$csp=img-src 'none'",
        "10.0.0.1$network",
    ] {
        assert!(!flagged(raw), "{raw}");
    }
}
