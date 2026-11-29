//! A selector that a generic rule and a site's own rule both have: adblock-rust returns one merged
//! set, so the page's origin of it is asked of the overlap rules the build keeps.

use filter_engine::{build_set, ListFormat, ListInput, SharedEngine};

fn engine(rules: &str) -> SharedEngine {
    let e = SharedEngine::new();
    build_set(&[ListInput {
        id: "l".into(),
        content: format!("{rules}\n"),
        format: ListFormat::Abp,
        ..Default::default()
    }])
    .install_into(&e);
    e
}

#[test]
fn a_site_rule_with_a_generic_rules_text_is_the_sites() {
    let e = engine(
        "##div[data-ad]\nsite.test##div[data-ad]\nexc.test##div[data-ad]\nexc.test#@#div[data-ad]\n\
         ##[data-only-generic]\nplain.test##[data-only-site]\n##.by-class\nclass.test##.by-class",
    );
    // The merged set cannot tell the two apart: every page gets `div[data-ad]`.
    assert!(e.generic_cosmetics().contains("div[data-ad]"));
    for host in ["site", "other", "plain"] {
        let c = e.cosmetic_for(&format!("https://{host}.test/"));
        assert!(
            c.hide_selectors.iter().any(|s| s == "div[data-ad]"),
            "{host}"
        );
    }
    // The overlap says which pages have a rule of their own for it.
    assert_eq!(e.site_overlap("https://site.test/"), ["div[data-ad]"]);
    assert!(e.site_overlap("https://other.test/").is_empty());
    // A selector only a site has is no overlap (it is not in the generic set at all).
    assert!(e.site_overlap("https://plain.test/").is_empty());
    // The site's own exception cancels its rule, as it does in the engine.
    assert!(e.site_overlap("https://exc.test/").is_empty());
    // A generic class selector is not in the merged set (the page asks for it by class), so a
    // site's rule for the same class is plainly the site's and needs no overlap.
    assert!(!e.generic_cosmetics().contains(".by-class"));
    assert!(e.site_overlap("https://class.test/").is_empty());
    assert!(e
        .cosmetic_for("https://class.test/")
        .hide_selectors
        .iter()
        .any(|s| s == ".by-class"));
}

#[test]
fn no_overlap_no_work() {
    let e = engine("##[data-g]\nsite.test##[data-s]");
    assert!(e.site_overlap("https://site.test/").is_empty());
}
