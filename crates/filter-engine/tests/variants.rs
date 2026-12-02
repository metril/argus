//! Per-browser list variants: `!#if env_*` branches become overlays only a matching browser sees.

use filter_engine::inspect::{classify_list, ExtVerdict, Kind};
use filter_engine::variant::{self, ALL, CHROMIUM, EDGE, FIREFOX, MOBILE_SHIFT, SAFARI};
use filter_engine::{
    build_set, convert, ConvertOptions, ListFormat, ListInput, MatchResult, Query, SharedEngine,
};

fn input(id: &str, content: &str) -> ListInput {
    ListInput {
        id: id.into(),
        content: content.into(),
        format: ListFormat::Auto,
        allowlist: false,
        trusted: false,
        includes: Default::default(),
        source_url: None,
    }
}

fn engine(lists: &[&str]) -> SharedEngine {
    let inputs: Vec<ListInput> = lists
        .iter()
        .enumerate()
        .map(|(i, c)| input(&format!("l{i}"), c))
        .collect();
    let e = SharedEngine::new();
    build_set(&inputs).install_into(&e);
    e
}

fn check(e: &SharedEngine, host: &str, v: u8) -> MatchResult {
    let url = format!("https://{host}/x.js");
    let q = Query::new(&url, "https://site.test/", "script");
    let (base, g) = e.check_gen_deferred_q(&q);
    e.merge_variants(&g, v, &q, base)
}

fn blocked(e: &SharedEngine, host: &str, v: u8) -> bool {
    check(e, host, v).blocked
}

const MOBILE: u8 = 1 << MOBILE_SHIFT;

#[test]
fn variant_mask_eval_and_or_not() {
    let c = convert(
        "!#if env_firefox && !env_mobile\n||a.test^\n!#endif\n\
         !#if env_firefox || env_safari\n||b.test^\n!#endif\n\
         !#if !env_chromium\n||c.test^\n!#endif\n\
         !#if env_firefox\n||d.test^\n!#else\n||e.test^\n!#endif\n",
        &ConvertOptions::default(),
    );
    let mask_of = |h: &str| {
        c.variants
            .iter()
            .find(|p| p.rules.contains(h))
            .unwrap_or_else(|| panic!("{h}"))
            .mask
    };
    assert_eq!(mask_of("a.test"), FIREFOX);
    assert_eq!(
        mask_of("b.test"),
        FIREFOX | SAFARI | (FIREFOX << MOBILE_SHIFT) | (SAFARI << MOBILE_SHIFT)
    );
    // Not Chromium: every Chromium-family variant is out (Edge is Chromium too).
    assert_eq!(mask_of("c.test") & (CHROMIUM | EDGE), 0);
    assert_ne!(mask_of("c.test") & FIREFOX, 0);
    assert_eq!(mask_of("d.test") | mask_of("e.test"), ALL);
    assert_eq!(mask_of("d.test") & mask_of("e.test"), 0);
    // Nothing of a variant branch is in the rules every variant gets.
    assert!(c.rules.is_empty());
}

#[test]
fn ubo_unknown_keeps_both_branches_all_variants() {
    let c = convert(
        "!#if env_newthing\n||x.test^\n!#else\n||y.test^\n!#endif\n",
        &ConvertOptions::default(),
    );
    assert!(c.variants.is_empty());
    assert!(c.rules.contains("||x.test^") && c.rules.contains("||y.test^"));
}

#[test]
fn firefox_ua_gets_firefox_branch() {
    let e = engine(&["!#if env_firefox\n||ff.test^\n!#endif\n||all.test^\n"]);
    assert!(blocked(&e, "ff.test", FIREFOX));
    assert!(!blocked(&e, "ff.test", CHROMIUM));
    assert!(!blocked(&e, "ff.test", SAFARI));
    assert!(blocked(&e, "all.test", CHROMIUM) && blocked(&e, "all.test", FIREFOX));
}

#[test]
fn firefox_else_branch_not_for_firefox() {
    let e = engine(&["!#if env_firefox\n||ff.test^\n!#else\n||other.test^\n!#endif\n"]);
    assert!(blocked(&e, "other.test", CHROMIUM));
    assert!(blocked(&e, "other.test", SAFARI));
    assert!(!blocked(&e, "other.test", FIREFOX));
    assert!(blocked(&e, "ff.test", FIREFOX));
}

#[test]
fn mobile_hint_variant() {
    let e = engine(&["!#if env_mobile\n||m.test^\n!#endif\n"]);
    assert!(blocked(&e, "m.test", CHROMIUM << MOBILE_SHIFT));
    assert!(blocked(&e, "m.test", SAFARI << MOBILE_SHIFT));
    assert!(!blocked(&e, "m.test", CHROMIUM));
}

#[test]
fn edge_sees_env_edge_and_chromium() {
    let e = engine(&["!#if env_edge\n||e.test^\n!#endif\n!#if env_chromium\n||c.test^\n!#endif\n"]);
    assert!(blocked(&e, "e.test", EDGE) && blocked(&e, "c.test", EDGE));
    assert!(!blocked(&e, "e.test", CHROMIUM) && blocked(&e, "c.test", CHROMIUM));
}

#[test]
fn unknown_client_chromium_desktop() {
    let e =
        engine(&["!#if env_chromium\n||c.test^\n!#endif\n!#if env_firefox\n||f.test^\n!#endif\n"]);
    assert_eq!(variant::effective(0), CHROMIUM);
    assert!(blocked(&e, "c.test", 0));
    assert!(!blocked(&e, "f.test", 0));
}

#[test]
fn overlay_exception_cancels_base_block() {
    let e = engine(&["||x.test^\n!#if env_firefox\n@@||x.test^\n!#endif\n"]);
    assert!(blocked(&e, "x.test", CHROMIUM));
    let r = check(&e, "x.test", FIREFOX);
    assert!(!r.blocked && r.exception_rule.is_some(), "{r:?}");
}

#[test]
fn base_exception_cancels_overlay_block() {
    let e = engine(&["@@||x.test^\n!#if env_firefox\n||x.test^\n!#endif\n||y.test^\n"]);
    assert!(!blocked(&e, "x.test", FIREFOX));
    assert!(blocked(&e, "y.test", FIREFOX));
}

#[test]
fn important_overlay_beats_base_exception() {
    let e = engine(&["@@||x.test^\n!#if env_firefox\n||x.test^$important\n!#endif\n"]);
    assert!(blocked(&e, "x.test", FIREFOX));
    assert!(!blocked(&e, "x.test", CHROMIUM));
}

#[test]
fn variant_badfilter_moves_base_rule() {
    // The base rule stays for every browser but Firefox.
    let e = engine(&["||x.test/ad.js\n!#if env_firefox\n||x.test/ad.js$badfilter\n!#endif\n"]);
    let url = "https://x.test/ad.js";
    let at = |v| {
        let q = Query::new(url, "https://site.test/", "script");
        let (b, g) = e.check_gen_deferred_q(&q);
        e.merge_variants(&g, v, &q, b).blocked
    };
    assert!(at(CHROMIUM));
    assert!(at(SAFARI));
    assert!(!at(FIREFOX));
    // A pure domain rule too.
    let e = engine(&["||y.test^\n!#if env_safari\n||y.test^$badfilter\n!#endif\n"]);
    assert!(blocked(&e, "y.test", CHROMIUM) && blocked(&e, "y.test", FIREFOX));
    assert!(!blocked(&e, "y.test", SAFARI));
}

#[test]
fn variant_cosmetic_hide_and_exception() {
    let e = engine(&[
        "site.test##.base\n!#if env_firefox\nsite.test##.ff\nsite.test#@#.base\n!#endif\n",
    ]);
    let hides = |v| {
        e.cosmetic_for_variant("https://site.test/", v)
            .hide_selectors
    };
    let ff = hides(FIREFOX);
    assert!(
        ff.contains(&".ff".to_string()) && !ff.contains(&".base".to_string()),
        "{ff:?}"
    );
    let ch = hides(CHROMIUM);
    assert!(
        ch.contains(&".base".to_string()) && !ch.contains(&".ff".to_string()),
        "{ch:?}"
    );
}

#[test]
fn no_variant_lines_no_overlay() {
    let built = build_set(&[input(
        "l",
        "||a.test^\n!#if env_newthing\n||b.test^\n!#endif\n",
    )]);
    assert!(built.variants.is_empty() && built.base_sx.is_empty());
    let e = SharedEngine::new();
    built.install_into(&e);
    assert!(!e.generation().has_variants());
}

#[test]
fn inspect_shows_variant_mask() {
    let l = input("l", "||a.test^\n!#if env_firefox\n||b.test^\n!#endif\n");
    let c = classify_list(&l, None, &|e| {
        e.iter().map(|_| ExtVerdict::enforced()).collect()
    });
    let rec = |n: u32| {
        c.records
            .iter()
            .find(|r| r.line == n && r.kind == Kind::Network)
    };
    assert_eq!(rec(1).unwrap().variant, 0);
    let b = rec(3).expect("the firefox rule is a network rule");
    assert_eq!(b.variant, FIREFOX | (FIREFOX << MOBILE_SHIFT));
    assert_eq!(variant::describe(b.variant), "firefox");
    let _ = MOBILE;
}

const SRC: &str = r#"
import { registerScriptlet } from './base.js';
export function mark(...args) { return args.join(''); }
registerScriptlet(mark, { name: 'mark.js' });
export function other(...args) { return args.join(''); }
registerScriptlet(other, { name: 'other.js' });
"#;

fn scripts_for(list: &str) -> SharedEngine {
    let e = SharedEngine::new();
    let json =
        serde_json::to_string(&filter_engine::convert_ubo_sources(&[SRC]).resources).unwrap();
    e.set_resources_from_json(&json).unwrap();
    build_set(&[input("l", list)]).install_into(&e);
    e
}

/// A site's scriptlet list branches per browser (the way real lists do for washingtonpost.com):
/// each browser gets its branch, and an exception of one engine cancels the other's scriptlet.
#[test]
fn variant_scriptlet_washingtonpost() {
    let e = scripts_for(
        "washingtonpost.com##+js(mark, base)\n\
         !#if env_firefox\nwashingtonpost.com##+js(mark, ff)\n!#else\nwashingtonpost.com##+js(other, rest)\n!#endif\n\
         !#if env_safari\nwashingtonpost.com#@#+js(mark, base)\n!#endif\n",
    );
    let js = |v| {
        e.cosmetic_for_variant("https://www.washingtonpost.com/a", v)
            .injected_script
    };
    let ff = js(FIREFOX);
    assert!(
        ff.contains("base") && ff.contains("ff") && !ff.contains("rest"),
        "{ff}"
    );
    let ch = js(CHROMIUM);
    assert!(
        ch.contains("base") && ch.contains("rest") && !ch.contains("ff"),
        "{ch}"
    );
    // Safari's overlay excepts the base scriptlet.
    let sf = js(SAFARI);
    assert!(sf.contains("rest") && !sf.contains("base"), "{sf}");
    // Another site gets nothing.
    assert!(e
        .cosmetic_for_variant("https://other.test/", FIREFOX)
        .injected_script
        .is_empty());
}

#[test]
fn an_exception_in_any_overlay_cancels_a_block_of_another_overlay() {
    // Two overlays the Firefox browser sees (different masks): one blocks, one excepts, in
    // either order of appearance; the base holds nothing.
    for lists in [
        "!#if env_firefox\n||x.test^\n!#endif\n!#if env_firefox || env_safari\n@@||x.test^\n!#endif\n",
        "!#if env_firefox || env_safari\n@@||x.test^\n!#endif\n!#if env_firefox\n||x.test^\n!#endif\n",
    ] {
        let e = engine(&[lists]);
        let r = check(&e, "x.test", FIREFOX);
        assert!(!r.blocked && r.exception_rule.is_some(), "{lists}: {r:?}");
    }
    // `$important` still wins over the other overlay's exception.
    let e = engine(&[
        "!#if env_firefox\n||x.test^$important\n!#endif\n!#if env_firefox || env_safari\n@@||x.test^\n!#endif\n",
    ]);
    assert!(blocked(&e, "x.test", FIREFOX));
    // An overlay's block is cancelled by the base's exception whichever overlay holds it.
    let e = engine(&[
        "@@||x.test^\n!#if env_firefox\n||x.test^\n!#endif\n!#if env_firefox || env_safari\n||x.test^\n!#endif\n",
    ]);
    assert!(!blocked(&e, "x.test", FIREFOX));
}

#[test]
fn variant_overlays_reach_generic_class_and_id_hiding() {
    let e = engine(&[
        "##.base\n!#if env_firefox\n##.ff\n###ffid\n!#endif\n!#if env_safari\nsite.test#@#.base\n!#endif\n",
    ]);
    let sel = |v| {
        e.dynamic_hide_selectors(
            "https://site.test/",
            &["base".into(), "ff".into()],
            &["ffid".into()],
            v,
        )
    };
    let ff = sel(FIREFOX);
    assert!(
        ff.contains(&".ff".to_string()) && ff.contains(&"#ffid".to_string()),
        "{ff:?}"
    );
    assert!(ff.contains(&".base".to_string()), "{ff:?}");
    let ch = sel(CHROMIUM);
    assert!(!ch.contains(&".ff".to_string()) && ch.contains(&".base".to_string()));
    // Safari's overlay excepts the base's generic hide.
    let sf = sel(SAFARI);
    assert!(!sf.contains(&".base".to_string()), "{sf:?}");
}
