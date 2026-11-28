//! What the proxy hooks need from the index: redirect priorities and exceptions, `$urlskip` trust,
//! the `$ipaddress` candidate test and its upstream-proxy state, `$generichide` without a response.

use ext_rules::*;
use filter_engine::formats::classify_rejected;

fn rule(raw: &str, trusted: bool) -> ExtRule {
    let mut r = classify_rejected(raw).unwrap_or_else(|| ExtRule::new(ExtKind::Other, raw));
    r.trusted = trusted;
    r.list = "L".into();
    r
}

fn build_as(raws: &[&str], trusted: bool) -> ExtIndex {
    ExtIndex::build(&raws.iter().map(|r| rule(r, trusted)).collect::<Vec<_>>())
}

fn req<'a>(url: &'a str, ty: ResourceType, src: Option<&'a str>) -> RequestInfo<'a> {
    RequestInfo {
        source_url: src,
        ..RequestInfo::new(url, "GET", ty)
    }
}

#[test]
fn the_highest_redirect_priority_wins_and_the_first_of_equals() {
    let i = build_as(
        &[
            "*$script,redirect=noopjs:5,to=a.example",
            "*$script,redirect=nooptext:10,to=a.example",
            "*$script,redirect=noopcss,to=a.example",
        ],
        false,
    );
    let d = i.request_decision(&req("https://a.example/x.js", ResourceType::Script, None));
    assert_eq!(d.redirect.as_ref().map(|r| r.0.as_str()), Some("nooptext"));
    let i = build_as(
        &[
            "*$script,redirect=noopjs,to=a.example",
            "*$script,redirect=nooptext,to=a.example",
        ],
        false,
    );
    let d = i.request_decision(&req("https://a.example/x.js", ResourceType::Script, None));
    assert_eq!(d.redirect.as_ref().map(|r| r.0.as_str()), Some("noopjs"));
}

#[test]
fn redirect_rule_never_blocks_by_itself_and_exceptions_name_the_resource() {
    let i = build_as(&["*$script,redirect-rule=noopjs:3,to=a.example"], false);
    let d = i.request_decision(&req("https://a.example/x.js", ResourceType::Script, None));
    assert!(d.block.is_none() && d.redirect.is_none());
    assert_eq!(
        d.redirect_rule.as_ref().map(|r| r.0.as_str()),
        Some("noopjs")
    );
    // An exception names the resource, not its priority; a bare one covers every resource.
    for ex in [
        "@@*$script,redirect-rule=noopjs,to=a.example",
        "@@*$script,redirect-rule,to=a.example",
        "@@*$script,redirect=noopjs,to=a.example",
    ] {
        let i = build_as(&["*$script,redirect-rule=noopjs:3,to=a.example", ex], false);
        let d = i.request_decision(&req("https://a.example/x.js", ResourceType::Script, None));
        assert!(d.redirect_rule.is_none(), "{ex}");
    }
    let i = build_as(
        &[
            "*$script,redirect-rule=noopjs:3,to=a.example",
            "@@*$script,redirect-rule=nooptext,to=a.example",
        ],
        false,
    );
    let d = i.request_decision(&req("https://a.example/x.js", ResourceType::Script, None));
    assert!(d.redirect_rule.is_some(), "another resource's exception");
}

#[test]
fn badfiltered_redirects_do_nothing() {
    let r = "*$script,redirect=noopjs,to=a.example";
    let i = build_as(&[r, &format!("{r},badfilter")], false);
    let d = i.request_decision(&req("https://a.example/x.js", ResourceType::Script, None));
    assert!(d.redirect.is_none() && d.block.is_none());
    assert_eq!(i.state_of(0), Some(&RuleState::Badfiltered));
}

#[test]
fn urlskip_needs_a_trusted_list_but_its_exceptions_do_not() {
    let rules = [
        "||shortnest.com/st?$doc,urlskip=?url",
        "@@||shortnest.com^$urlskip",
    ];
    let i = build_as(&rules, false);
    assert_eq!(i.state_of(0), Some(&RuleState::DroppedUntrusted));
    assert_eq!(i.state_of(1), Some(&RuleState::Active));
    let r = req(
        "https://shortnest.com/st?url=https%3A%2F%2Fdest.example%2F",
        ResourceType::Document,
        None,
    );
    assert!(i.urlskip_target(&r, false).is_none(), "untrusted: no skip");
    let i = build_as(&rules[..1], true);
    assert_eq!(i.state_of(0), Some(&RuleState::Active));
    assert_eq!(
        i.urlskip_target(&r, false).map(|t| t.0).as_deref(),
        Some("https://dest.example/")
    );
    assert!(i.has_urlskip_rules());
}

#[test]
fn ip_candidates_ignore_the_address_and_only_arm_matching_requests() {
    let i = build_as(
        &[
            "||bad.example^$doc,ipaddress=loopback",
            "||only3p.example^$3p,ipaddress=lan",
        ],
        false,
    );
    assert!(i.has_ip_rules());
    let doc = |u| req(u, ResourceType::Document, None);
    assert!(i.ip_candidate(&doc("https://bad.example/")));
    assert!(!i.ip_candidate(&doc("https://other.example/")));
    assert!(!i.ip_candidate(&req(
        "https://bad.example/x.js",
        ResourceType::Script,
        Some("https://p.example/")
    )));
    let none = build_as(&["||x.example^"], false);
    assert!(!none.has_ip_rules() && !none.ip_candidate(&doc("https://x.example/")));
}

#[test]
fn ipaddress_rules_report_not_enforced_behind_an_upstream_proxy() {
    let i = build_as(
        &[
            "||bad.example^$doc,ipaddress=loopback",
            "*$script,redirect=noopjs,to=plain.example",
        ],
        false,
    );
    assert_eq!(i.state_of(0), Some(&RuleState::Active));
    set_origin_ip_unknown(true);
    assert_eq!(
        i.state_of(0),
        Some(&RuleState::NotEnforced(IP_BLIND_WHY.into()))
    );
    assert_eq!(i.state_of(1), Some(&RuleState::Active), "other rules stay");
    set_origin_ip_unknown(false);
    assert_eq!(i.state_of(0), Some(&RuleState::Active));
}

#[test]
fn generichide_is_known_without_a_response() {
    let i = build_as(
        &[
            "@@||site.example^$generichide",
            "@@*$ghide,domain=b.example",
            "@@||nope.example^$genericblock",
        ],
        false,
    );
    assert!(i.generichide("https://site.example/p"));
    assert!(i.generichide("https://b.example/"));
    assert!(!i.generichide("https://other.example/"));
    assert!(!i.generichide("https://nope.example/"));
    assert_eq!(i.state_of(0), Some(&RuleState::Active));
    assert!(matches!(i.state_of(2), Some(RuleState::NotEnforced(r)) if r.contains("genericblock")));
}

/// The page bits a response plan reports for each hide exception: what the proxy hands to
/// `mask_cosmetics` together with the main engine's own cosmetics.
#[test]
fn hide_exceptions_report_their_page_bits_alone_and_combined() {
    use target::{GENERICHIDE as G, PCSS, SPECIFICHIDE as S};
    let bits = |rules: &[&str]| {
        let i = build_as(rules, false);
        let h = [("content-type", "text/html")];
        let req = req("https://site.example/", ResourceType::Document, None);
        let p = i.response_plan(
            &req,
            &ResponseInfo {
                status: 200,
                headers: &h,
            },
        );
        (p.disabled, i.generichide("https://site.example/"))
    };
    assert_eq!(bits(&[]), (0, false));
    assert_eq!(bits(&["@@||site.example^$generichide"]), (G, true));
    assert_eq!(bits(&["@@||site.example^$specifichide"]), (S, false));
    let (both, gh) = bits(&["@@||site.example^$generichide,specifichide"]);
    assert_eq!(both & (G | S), G | S);
    assert!(gh);
    let (two, gh) = bits(&["@@||site.example^$ghide", "@@||site.example^$shide"]);
    assert_eq!(two & (G | S), G | S);
    assert!(gh);
    let (eh, _) = bits(&["@@||site.example^$elemhide"]);
    assert!(eh & PCSS != 0 && eh & S != 0);
}
