//! Page-level `@@...$urlblock` / `@@...$document` exceptions: which exceptions cover a page, and
//! what they lift of the requests the page makes, layer by layer (the lists' exception lifts the
//! lists' rules only; the profile's own lifts both layers').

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

/// The decision for a request made by `https://p.test/`, judged with the reach of the page-level
/// exceptions the two layers hold for that page (as the proxy does).
fn decide(base: &[&str], own: &[&str], url: &str) -> RequestDecision {
    decide_from(base, own, url, "https://p.test/")
}

fn decide_from(base: &[&str], own: &[&str], url: &str, page: &str) -> RequestDecision {
    let (b, o) = (build(base), build(own));
    let l = ExtLayers::new(Some(&b), Some(&o));
    let mut r = RequestInfo::new(url, "GET", ResourceType::Xhr);
    r.source_url = Some(page);
    r.page_off = l.page_exceptions(page).level();
    l.request_decision(&r, Excepted::No)
}

const BLOCK: &str = "||a.test^$method=get";
const IMPORTANT: &str = "||a.test^$method=get,important";
const URLBLOCK: &str = "@@||p.test^$urlblock";
const DOCUMENT: &str = "@@||p.test^$document";

#[test]
fn the_exceptions_that_cover_a_page_are_the_urlblock_and_document_ones() {
    let b = build(&[
        URLBLOCK,
        "@@||q.test^$document",
        "@@||r.test^",
        "@@||s.test^$script",
        "@@||t.test^$csp",
        "@@||u.test^$genericblock",
        "@@||v.test^$urlblock,domain=other.test",
        "@@||w.test^$urlblock,badfilter",
        "@@||w.test^$urlblock",
    ]);
    let at = |u: &str| b.page_exceptions(u);
    assert!(b.has_page_exceptions());
    assert_eq!(at("https://p.test/").level(), PageOff::Base);
    assert_eq!(at("https://q.test/x").level(), PageOff::Base);
    for u in [
        "https://r.test/",
        "https://s.test/",
        "https://t.test/",
        "https://u.test/",
        "https://v.test/",
        "https://w.test/",
        "https://z.test/",
    ] {
        assert!(at(u).is_none(), "{u}");
    }
    assert!(!build(&["||a.test^", "@@||r.test^"]).has_page_exceptions());
    assert!(build(&["||a.test^", "@@||r.test^"])
        .page_exceptions("https://r.test/")
        .is_none());
}

#[test]
fn a_page_exception_per_layer_gives_its_reach() {
    let (b, o, none) = (build(&[URLBLOCK]), build(&[DOCUMENT]), build(&[]));
    let page = "https://p.test/";
    let of = |l: ExtLayers<'_>| l.page_exceptions(page);
    assert_eq!(of(ExtLayers::new(Some(&b), None)).level(), PageOff::Base);
    assert_eq!(
        of(ExtLayers::new(Some(&none), Some(&o))).level(),
        PageOff::Own
    );
    assert_eq!(of(ExtLayers::new(Some(&b), Some(&o))).level(), PageOff::Own);
    let both = of(ExtLayers::new(Some(&b), Some(&o)));
    assert!(both.base.is_some() && both.own.is_some());
    let l = ExtLayers::new(Some(&b), Some(&o));
    assert!(!ExtLayers::is_own(both.base.unwrap()));
    assert!(ExtLayers::is_own(both.own.unwrap()));
    assert_eq!(l.rule(both.own.unwrap()).unwrap().raw, DOCUMENT);
    // The reach over each layer's rules.
    assert!(PageOff::Base.suppresses(0) && !PageOff::Base.suppresses(1));
    assert!(PageOff::Own.suppresses(0) && PageOff::Own.suppresses(1));
    assert!(!PageOff::No.suppresses(0));
}

#[test]
fn a_list_page_exception_lifts_a_list_block_important_or_not() {
    for blk in [BLOCK, IMPORTANT] {
        assert!(decide(&[blk], &[], "https://a.test/x").block.is_some());
        assert!(
            decide(&[blk, URLBLOCK], &[], "https://a.test/x")
                .block
                .is_none(),
            "{blk}"
        );
        assert!(
            decide(&[blk, DOCUMENT], &[], "https://a.test/x")
                .block
                .is_none(),
            "{blk}"
        );
    }
    // Control: without the exception, or from another page, the block stands.
    assert!(decide(&[BLOCK], &[], "https://a.test/x").block.is_some());
    assert!(decide(&[IMPORTANT], &[], "https://a.test/x")
        .block
        .is_some());
    assert!(decide_from(
        &[IMPORTANT, URLBLOCK],
        &[],
        "https://a.test/x",
        "https://other.test/"
    )
    .block
    .is_some());
}

#[test]
fn an_own_page_exception_lifts_both_layers_and_a_list_one_never_an_own_rule() {
    // Own exception, list block (even `$important`).
    for blk in [BLOCK, IMPORTANT] {
        assert!(decide(&[blk], &[URLBLOCK], "https://a.test/x")
            .block
            .is_none());
        assert!(decide(&[blk], &[DOCUMENT], "https://a.test/x")
            .block
            .is_none());
    }
    // Own exception, own block.
    for blk in [BLOCK, IMPORTANT] {
        assert!(decide(&[], &[blk, URLBLOCK], "https://a.test/x")
            .block
            .is_none());
    }
    // List exception, own block: stays, and is the own rule.
    for blk in [BLOCK, IMPORTANT] {
        let d = decide(&[URLBLOCK], &[blk], "https://a.test/x");
        assert!(d.block.is_some_and(ExtLayers::is_own), "{blk}");
        let d = decide(&[DOCUMENT], &[blk], "https://a.test/x");
        assert!(d.block.is_some_and(ExtLayers::is_own), "{blk}");
    }
    // Both layers block, the list's exception lifts the list's block only: the own one is named.
    let d = decide(&[BLOCK, URLBLOCK], &[BLOCK], "https://a.test/x");
    assert!(d.block.is_some_and(ExtLayers::is_own));
}

#[test]
fn removeparam_urltransform_and_redirect_are_lifted_the_same_way() {
    let url = "https://a.test/s?x=1&y=2";
    let rp = "||a.test^$removeparam=x";
    let ut = "||a.test^$urltransform=/s/t/";
    let rd = "||a.test^$redirect=noopjs";
    for r in [rp, ut, rd] {
        let d = decide(&[r], &[], url);
        assert!(!d.is_noop(), "control {r}");
        let d = decide(&[r, URLBLOCK], &[], url);
        assert!(d.is_noop(), "{r}: {d:?}");
        let d = decide(&[r], &[URLBLOCK], url);
        assert!(d.is_noop(), "{r}: {d:?}");
        // A list exception does not lift an own rule.
        let d = decide(&[URLBLOCK], &[r], url);
        assert!(!d.is_noop(), "{r}");
    }
    // `$removeparam` of the lists is lifted, an own one next to it still cleans.
    let d = decide(&[rp, URLBLOCK], &["||a.test^$removeparam=y"], url);
    assert_eq!(d.cleaned_url.unwrap().0, "https://a.test/s?x=1");
    // `$cookie` edits go too (AdGuard KB: `$urlblock` "disables all `$cookie` rules").
    let hdr = [("cookie", "c=1; d=2")];
    let (b, o) = (build(&["||a.test^$cookie=c", URLBLOCK]), build(&[]));
    let l = ExtLayers::new(Some(&b), Some(&o));
    let mut r = RequestInfo::new("https://a.test/x", "GET", ResourceType::Xhr);
    r.source_url = Some("https://p.test/");
    r.headers = &hdr;
    r.page_off = PageOff::Base;
    assert!(l.request_decision(&r, Excepted::No).header_edits.is_empty());
}

#[test]
fn a_requestheader_block_and_a_denyallow_block_are_lifted() {
    let hdr = [("x-a", "1")];
    let (b, o) = (
        build(&[
            "||a.test^$requestheader=x-a",
            "||c.test^$denyallow=cdn.test",
            URLBLOCK,
        ]),
        build(&[]),
    );
    let l = ExtLayers::new(Some(&b), Some(&o));
    for (u, h) in [
        ("https://a.test/x", &hdr[..]),
        ("https://c.test/x", &[][..]),
    ] {
        let mut r = RequestInfo::new(u, "GET", ResourceType::Xhr);
        r.source_url = Some("https://other.test/");
        r.headers = h;
        assert!(l.request_decision(&r, Excepted::No).block.is_some(), "{u}");
        r.page_off = PageOff::Base;
        assert!(l.request_decision(&r, Excepted::No).block.is_none(), "{u}");
    }
}

#[test]
fn an_ipaddress_block_is_lifted_by_the_page_exception_of_its_layer() {
    let ip: IpAddr = "1.2.3.4".parse().unwrap();
    let rule_ip = "||a.test^$ipaddress=1.2.3.4";
    let judge = |base: &[&str], own: &[&str], off: PageOff| {
        let (b, o) = (build(base), build(own));
        let l = ExtLayers::new(Some(&b), Some(&o));
        let mut r = RequestInfo::new("https://a.test/x", "GET", ResourceType::Script);
        r.source_url = Some("https://p.test/");
        r.page_off = off;
        l.ip_decision(&r, ip, Excepted::No)
    };
    assert!(judge(&[rule_ip], &[], PageOff::No).is_some());
    assert!(judge(&[rule_ip], &[], PageOff::Base).is_none());
    assert!(judge(&[rule_ip], &[], PageOff::Own).is_none());
    assert!(judge(&[], &[rule_ip], PageOff::Base).is_some());
    assert!(judge(&[], &[rule_ip], PageOff::Own).is_none());
}

#[test]
fn the_index_flag_is_set_only_by_page_exceptions() {
    assert!(build(&[URLBLOCK]).has_page_exceptions());
    assert!(build(&[DOCUMENT]).has_page_exceptions());
    assert!(!build(&["@@||a.test^$method=get", "||a.test^$urlblock"]).has_page_exceptions());
    assert!(!build(&["@@||a.test^$csp"]).has_page_exceptions());
}

#[test]
fn the_exception_kinds_report_what_they_switch_off() {
    let b = build(&[
        "@@||u.test^$urlblock",
        "@@||c.test^$content",
        "@@||d.test^$document",
        "@@||r.test^$replace",
    ]);
    let m = |u: &str| b.page_exceptions(u);
    let url_mask = m("https://u.test/").base_mask;
    for t in [
        target::BLOCK,
        target::CSP,
        target::COOKIE,
        target::REMOVEHEADER,
        target::PERMISSIONS,
        target::REMOVEPARAM,
    ] {
        assert_ne!(url_mask & t, 0, "urlblock {t}");
    }
    assert_eq!(
        url_mask & (target::REPLACE | target::JSONPRUNE | target::HTML),
        0
    );
    assert!(m("https://u.test/").base.is_some());
    let content = m("https://c.test/");
    assert!(
        content.base.is_none(),
        "a `$content` exception is no request-level lift"
    );
    assert!(content.base_any.is_some());
    for t in [
        target::REPLACE,
        target::JSONPRUNE,
        target::XMLPRUNE,
        target::HLS,
        target::HTML,
    ] {
        assert_ne!(content.base_mask & t, 0);
    }
    assert_eq!(content.base_mask & (target::COOKIE | target::BLOCK), 0);
    let doc = m("https://d.test/");
    assert!(doc.base.is_some() && doc.base_mask & target::REPLACE != 0);
    assert!(
        m("https://r.test/").is_none(),
        "`$replace` alone is a rule exception, not page-level"
    );
    // Asked about two URLs, only what covers both stays.
    let both = m("https://u.test/").both(m("https://c.test/"));
    assert!(both.is_none() || both.base.is_none());
    assert_eq!(
        m("https://d.test/").both(m("https://d.test/")),
        m("https://d.test/")
    );
    // The own exception reaches both layers, the lists' its own.
    let (o, none) = (build(&["@@||d.test^$document"]), build(&[]));
    let l = ExtLayers::new(Some(&none), Some(&o));
    let masks = l.page_exceptions("https://d.test/").masks();
    assert!(masks[0] & target::COOKIE != 0 && masks[1] & target::COOKIE != 0);
    let l = ExtLayers::new(Some(&o), Some(&none));
    let masks = l.page_exceptions("https://d.test/").masks();
    assert!(masks[0] & target::COOKIE != 0 && masks[1] == 0);
}

#[test]
fn cookie_and_removeheader_edits_of_the_request_are_lifted_by_the_page() {
    let hdr = [("cookie", "c=1; d=2"), ("x-a", "1")];
    for rule in ["||a.test^$cookie=c", "||a.test^$removeheader=request:x-a"] {
        let (b, o) = (build(&[rule, URLBLOCK]), build(&[]));
        let l = ExtLayers::new(Some(&b), Some(&o));
        let mut r = RequestInfo::new("https://a.test/x", "GET", ResourceType::Xhr);
        r.headers = &hdr;
        assert!(
            !l.request_decision(&r, Excepted::No).header_edits.is_empty(),
            "{rule}"
        );
        r.page_off = PageOff::Base;
        assert!(
            l.request_decision(&r, Excepted::No).header_edits.is_empty(),
            "{rule}"
        );
    }
    // A list's exception leaves an own rule's edit.
    let (b, o) = (build(&[URLBLOCK]), build(&["||a.test^$cookie=c"]));
    let l = ExtLayers::new(Some(&b), Some(&o));
    let mut r = RequestInfo::new("https://a.test/x", "GET", ResourceType::Xhr);
    r.headers = &hdr;
    r.page_off = PageOff::Base;
    assert!(!l.request_decision(&r, Excepted::No).header_edits.is_empty());
}

/// The response plan leaves out the rules the page's exceptions reach, per layer.
#[test]
fn the_response_plan_leaves_out_what_the_pages_exceptions_reach() {
    let rules = [
        "||a.test^$replace=/x/y/",
        "||a.test^$removeheader=x-secret",
        "||a.test^$jsonprune=$.ads",
    ];
    let rh = [
        ("content-type", "application/json"),
        ("x-secret", "1"),
        ("set-cookie", "c=1"),
    ];
    let resp = ResponseInfo {
        status: 200,
        headers: &rh,
    };
    let plan_with = |base: &[&str], own: &[&str], mask: [u32; 2]| {
        let (b, o) = (build(base), build(own));
        let l = ExtLayers::for_responses(Some(&b), Some(&o));
        let mut r = RequestInfo::new("https://a.test/x.json", "GET", ResourceType::Xhr);
        r.page_mask = mask;
        let p = l.response_plan(&r, &resp);
        (p.header_edits.len(), p.body.len())
    };
    let all = [target::ALL; 2];
    let none = [0; 2];
    let (edits, bodies) = plan_with(&rules, &[], none);
    assert!(edits > 0 && bodies > 0);
    // `$document` (everything): nothing of the lists' stays.
    assert_eq!(plan_with(&rules, &[], all), (0, 0));
    // `$urlblock` takes the header edit, `$content` the body rewrites.
    let url = [target::COOKIE | target::REMOVEHEADER | target::PERMISSIONS; 2];
    let content = [target::REPLACE | target::JSONPRUNE | target::HTML | target::HLS; 2];
    assert_eq!(plan_with(&rules, &[], url).0, 0);
    assert!(plan_with(&rules, &[], url).1 > 0);
    assert_eq!(plan_with(&rules, &[], content).1, 0);
    assert!(plan_with(&rules, &[], content).0 > 0);
    // A list's exception (reaching the lists' layer only) leaves an own rule.
    let list_only = [target::ALL, 0];
    let (edits, bodies) = plan_with(&rules[..1], &rules[1..2], list_only);
    assert!(edits > 0 && bodies == 0, "{edits} {bodies}");
}
