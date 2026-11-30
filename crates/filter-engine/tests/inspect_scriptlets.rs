//! The per-line viewer judges `##+js()` rules by the same scriptlet policy the build applies: a
//! rule the build leaves out is not shown as applied.

use filter_engine::inspect::{
    classify_list_with, Classified, ExtState, ExtVerdict, Filter, Kind, Live, SCRIPTLET_MISSING,
};
use filter_engine::{
    build_set_checked, merge_resources_json, ExtRule, ListInput, ScriptletPolicy,
    BUNDLED_REDIRECTS_JSON, BUNDLED_RESOURCES_JSON,
};

const RULES: &str = "! t\n\
a.test##+js(trusted-set-cookie, a, b)\n\
b.test##+js(no-such-scriptlet-xyz)\n\
c.test##+js(set-constant, x, true)\n\
d.test##.banner\n\
||ads.test^\n";

fn policy() -> ScriptletPolicy {
    let lib = merge_resources_json(BUNDLED_RESOURCES_JSON, BUNDLED_REDIRECTS_JSON).unwrap();
    let lib: Vec<adblock::resources::Resource> = serde_json::from_str(&lib).unwrap();
    ScriptletPolicy::from_resources(&lib)
}

fn input(trusted: bool) -> ListInput {
    ListInput {
        id: "l".into(),
        content: RULES.into(),
        trusted,
        ..Default::default()
    }
}

fn enforce(r: &[ExtRule]) -> Vec<ExtVerdict> {
    r.iter().map(|_| ExtVerdict::enforced()).collect()
}

fn state_of(c: &Classified, line: u32) -> (Kind, Option<&'static str>) {
    let r = c.records.iter().find(|r| r.line == line).unwrap();
    (r.kind, r.ext_state().map(|s| s.as_str()))
}

#[test]
fn an_untrusted_list_waits_on_trust_and_an_unknown_scriptlet_is_unsupported() {
    let p = policy();
    let c = classify_list_with(&input(false), None, &enforce, Some(&p));
    assert_eq!(state_of(&c, 2), (Kind::Extended, Some("needs_trust")));
    assert_eq!(state_of(&c, 3), (Kind::Extended, Some("unsupported")));
    let r = c.records.iter().find(|r| r.line == 3).unwrap();
    assert_eq!(c.reason(r), Some(SCRIPTLET_MISSING));
    // a scriptlet that does not need trust, and a plain cosmetic rule, are applied
    assert_eq!(state_of(&c, 4), (Kind::Cosmetic, None));
    assert_eq!(state_of(&c, 5), (Kind::Cosmetic, None));
    assert_eq!(state_of(&c, 6).0, Kind::Network);
    assert_eq!(
        (c.counts.scriptlet_needs_trust, c.counts.scriptlet_missing),
        (1, 1)
    );
    // the viewer's counts: the waiting line, the issues group, and not "applied"
    assert_eq!(c.count(Filter::State(ExtState::NEEDS_TRUST)), 1);
    assert_eq!(c.count(Filter::Unsupported), 1);
    assert_eq!(c.group_counts[0], 2, "issues");
    assert_eq!(
        c.group_counts[1], 3,
        "applied: two cosmetic and one network"
    );
}

#[test]
fn a_trusted_list_applies_what_the_library_has() {
    let p = policy();
    let c = classify_list_with(&input(true), None, &enforce, Some(&p));
    assert_eq!(state_of(&c, 2), (Kind::Cosmetic, None));
    assert_eq!(state_of(&c, 3), (Kind::Extended, Some("unsupported")));
    assert_eq!(c.counts.scriptlet_needs_trust, 0);
    assert_eq!(c.count(Filter::State(ExtState::NEEDS_TRUST)), 0);
}

#[test]
fn without_a_policy_every_scriptlet_rule_is_cosmetic() {
    let c = classify_list_with(&input(false), None, &enforce, None);
    for line in [2, 3, 4, 5] {
        assert_eq!(state_of(&c, line), (Kind::Cosmetic, None), "{line}");
    }
}

/// The viewer's figures are the build's: the same report fields, the same cosmetic total.
#[test]
fn the_figures_equal_the_builds_report() {
    let p = policy();
    for trusted in [false, true] {
        let i = input(trusted);
        let built = build_set_checked(std::slice::from_ref(&i), None, Some(&p));
        let live = Live {
            origins: &built.origins,
            domains: &built.domains,
        };
        let c = classify_list_with(&i, Some(live), &enforce, Some(&p));
        let rep = &built.reports[0];
        assert_eq!(
            c.counts.scriptlet_missing, rep.scriptlet_missing,
            "{trusted}"
        );
        assert_eq!(
            c.counts.scriptlet_needs_trust, rep.scriptlet_needs_trust,
            "{trusted}"
        );
        assert_eq!(c.counts.cosmetic, rep.cosmetic, "{trusted}");
        assert_eq!(c.counts.network, rep.network, "{trusted}");
    }
}
