//! A rule written for some browser variants only (`!#if env_firefox`) applies to requests of
//! those variants.

use ext_rules::*;
use filter_engine::variant::{CHROMIUM, FIREFOX, SAFARI};

fn rule(raw: &str, variants: u8) -> ExtRule {
    let mut r = ExtRule::new(ExtKind::Other, raw);
    r.trusted = true;
    r.variants = variants;
    r.list = "L".into();
    r
}

fn blocked(i: &ExtIndex, variant: u8) -> bool {
    let mut req = RequestInfo::new("https://x.test/a.js", "GET", ResourceType::Script);
    req.source_url = Some("https://page.test/");
    req.variant = variant;
    i.request_decision(&req).block.is_some()
}

#[test]
fn ext_rule_variant_filtered() {
    let i = ExtIndex::build(&[
        rule("||x.test^$script,header=content-type:x", FIREFOX),
        rule("||x.test/a.js$script,method=get", FIREFOX | SAFARI),
        rule("||y.test^$script,method=get", 0),
    ]);
    assert!(blocked(&i, FIREFOX));
    assert!(blocked(&i, SAFARI));
    assert!(!blocked(&i, CHROMIUM));
    // An unknown client is Chromium on desktop.
    assert!(!blocked(&i, 0));
    // A rule for every variant is not restricted.
    let all = ExtIndex::build(&[rule("||x.test^$script,method=get", 0)]);
    assert!(blocked(&all, CHROMIUM) && blocked(&all, FIREFOX));
}
