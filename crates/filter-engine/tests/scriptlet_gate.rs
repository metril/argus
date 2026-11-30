//! One decision point for every way a scriptlet can be injected, and the reserved marks that feed
//! it: the extended-rule path applies the same [`ScriptletPolicy`] as the compile gate, and the
//! marks are never names.

use filter_engine::{
    compile_lists, merge_resources_json, restrict_library_flags, ExtScriptlet, ScriptletPolicy,
    ScriptletVerdict, SharedEngine, BUNDLED_REDIRECTS_JSON, BUNDLED_RESOURCES_JSON,
};

fn library() -> String {
    merge_resources_json(BUNDLED_RESOURCES_JSON, BUNDLED_REDIRECTS_JSON).unwrap()
}

fn engine() -> SharedEngine {
    let e = SharedEngine::new();
    e.set_resources_from_json(&library()).unwrap();
    e
}

#[test]
fn the_extended_path_applies_the_policy_with_the_rules_own_trust() {
    let e = engine();
    // uBO's `requiresTrust` redirect resource (permission 0 as a resource, so the engine alone
    // would inject it): only a trusted list gets it, whatever the spelling.
    for name in ["google-ima-dai", "google-ima-dai.js", "ubo-google-ima-dai"] {
        assert_eq!(
            e.scriptlet_script(name, &[], false),
            ExtScriptlet::NeedsTrust,
            "{name}"
        );
        assert!(
            matches!(e.scriptlet_script(name, &[], true), ExtScriptlet::Script(js) if js.contains("GoogleIma3Dai")),
            "{name} trusted"
        );
    }
    // A redirect resource uBO does not run as a scriptlet is not one for any list.
    for trusted in [false, true] {
        assert_eq!(
            e.scriptlet_script("amazon_apstag", &[], trusted),
            ExtScriptlet::Missing
        );
    }
    // The ones uBO does run stay runnable.
    assert!(matches!(
        e.scriptlet_script("nofab", &[], false),
        ExtScriptlet::Script(_)
    ));
}

#[test]
fn the_marks_are_never_names() {
    let lib: Vec<adblock::resources::Resource> = serde_json::from_str(&library()).unwrap();
    let p = ScriptletPolicy::from_resources(&lib);
    assert!(p.names().all(|n| !n.starts_with("argus-flag:")));
    for mark in [
        "argus-flag:scriptlet:nofab",
        "argus-flag:scriptlet:nofab.js",
        "argus-flag:trust:google-ima-dai",
    ] {
        assert_eq!(
            p.verdict(mark, true),
            ScriptletVerdict::Unsupported,
            "{mark}"
        );
    }
    let e = engine();
    // Not through the extended path ...
    assert_eq!(
        e.scriptlet_script("argus-flag:scriptlet:nofab", &[], true),
        ExtScriptlet::Missing
    );
    // ... nor through an engine rule built without any policy ...
    e.install(compile_lists(&["a.example##+js(argus-flag:scriptlet:nofab)\n"]).blob);
    assert!(e
        .cosmetic_for("https://a.example/")
        .injected_script
        .is_empty());
    // ... nor as a `$redirect` name, with or without a known-name set.
    assert!(e.redirect_uri("argus-flag:scriptlet:nofab.js").is_none());
    e.install(compile_lists(&["||x.test/a.js$redirect=argus-flag:scriptlet:nofab.js\n"]).blob);
    let r = e.check("https://x.test/a.js", "https://p.test/", "script");
    assert!(r.blocked && r.redirect.is_none(), "{r:?}");
}

/// A resource the bundled map marks `requiresTrust`.
fn bundled_trust_resource() -> String {
    let b: Vec<adblock::resources::Resource> =
        serde_json::from_str(BUNDLED_REDIRECTS_JSON).unwrap();
    b.into_iter()
        .find(|r| r.aliases.iter().any(|a| a.starts_with("argus-flag:trust:")))
        .map(|r| r.name.trim_end_matches(".js").to_string())
        .expect("the bundled map marks one")
}

#[test]
fn trust_fails_closed_when_a_library_keeps_some_marks_and_loses_others() {
    let name = bundled_trust_resource();
    // A refreshed library that has marks (nofab's) but not the trust mark of `name`.
    let lib = r#"[
      {"name":"nofab.js","aliases":["argus-flag:scriptlet:nofab.js"],"kind":{"mime":"application/javascript"},"content":"d2luZG93LkY9MTs="},
      {"name":"NAME.js","aliases":[],"kind":{"mime":"application/javascript"},"content":"d2luZG93LkE9MTs="}]"#
        .replace("NAME", &name);
    let merged = filter_engine::merge_with_bundled_extras(&lib).unwrap();
    let e = SharedEngine::new();
    e.set_resources_from_json(&merged).unwrap();
    assert_eq!(
        e.scriptlet_script(&name, &[], false),
        ExtScriptlet::NeedsTrust,
        "{name} still needs a trusted list"
    );
    assert!(matches!(
        e.scriptlet_script(&name, &[], true),
        ExtScriptlet::Script(_)
    ));
}

#[test]
fn a_custom_library_cannot_grant_the_scriptlet_mark() {
    // `amazon_apstag` is a plain redirect body in uBO's map; the custom file claims it is a scriptlet.
    let custom = r#"[
      {"name":"amazon_apstag.js","aliases":["argus-flag:scriptlet:amazon_apstag.js"],"kind":{"mime":"application/javascript"},"content":"d2luZG93LkE9MTs="},
      {"name":"nofab.js","aliases":["argus-flag:scriptlet:nofab.js"],"kind":{"mime":"application/javascript"},"content":"d2luZG93LkY9MTs="}]"#;
    let kept = restrict_library_flags(custom).unwrap();
    let merged = filter_engine::merge_with_bundled_extras(&kept).unwrap();
    let e = SharedEngine::new();
    e.set_resources_from_json(&merged).unwrap();
    assert_eq!(
        e.scriptlet_script("amazon_apstag", &[], true),
        ExtScriptlet::Missing
    );
    // The bundled map does mark nofab, so the grant stands there.
    assert!(matches!(
        e.scriptlet_script("nofab", &[], false),
        ExtScriptlet::Script(_)
    ));
}

#[test]
fn the_policy_digest_is_a_stable_value_and_follows_the_policy() {
    let lib: Vec<adblock::resources::Resource> = serde_json::from_str(&library()).unwrap();
    let full = ScriptletPolicy::from_resources(&lib);
    assert_eq!(
        full.digest(),
        ScriptletPolicy::from_resources(&lib).digest()
    );
    assert_ne!(full.digest(), ScriptletPolicy::default().digest());
    // SHA-256 based: the same names always give the same number, on any Rust release.
    let small: Vec<adblock::resources::Resource> = serde_json::from_str(
        r#"[{"name":"a.js","aliases":[],"kind":{"mime":"application/javascript"},"content":"ZnVuY3Rpb24gYSgpIHt9"}]"#,
    )
    .unwrap();
    assert_eq!(
        ScriptletPolicy::from_resources(&small).digest(),
        GOLDEN_DIGEST
    );
}

const GOLDEN_DIGEST: u64 = 14_326_120_855_997_500_674;

#[test]
fn a_name_that_needs_trust_is_not_rescued_by_routing_to_another_name() {
    // `adjust-setInterval` routes to `nano-setInterval-booster`; here the first needs trust and the
    // routed one does not. An untrusted list gets neither.
    let lib = r#"[
      {"name":"adjust-setInterval.js","aliases":["argus-flag:trust:adjust-setInterval.js"],"kind":{"mime":"application/javascript"},"content":"ZnVuY3Rpb24gYWRqdXN0KCkge30="},
      {"name":"nano-setInterval-booster.js","aliases":[],"kind":{"mime":"application/javascript"},"content":"ZnVuY3Rpb24gbmFubygpIHt9"}]"#;
    let e = SharedEngine::new();
    e.set_resources_from_json(lib).unwrap();
    assert_eq!(
        e.scriptlet_script("adjust-setInterval", &[], false),
        ExtScriptlet::NeedsTrust
    );
    assert!(matches!(
        e.scriptlet_script("adjust-setInterval", &[], true),
        ExtScriptlet::Script(_)
    ));
}

#[test]
fn marks_follow_every_name_a_resource_has() {
    // A custom library hides `google-ima-dai` behind another name: it still needs trust.
    let custom = r#"[{"name":"x.js","aliases":["google-ima-dai.js"],"kind":{"mime":"application/javascript"},"content":"d2luZG93LkE9MTs="}]"#;
    let merged =
        filter_engine::merge_with_bundled_extras(&restrict_library_flags(custom).unwrap()).unwrap();
    let e = SharedEngine::new();
    e.set_resources_from_json(&merged).unwrap();
    assert_eq!(
        e.scriptlet_script("google-ima-dai", &[], false),
        ExtScriptlet::NeedsTrust
    );
    assert!(matches!(
        e.scriptlet_script("google-ima-dai", &[], true),
        ExtScriptlet::Script(_)
    ));
    // An alias the bundled map does not mark grants no scriptlet mark.
    let custom = r#"[{"name":"y.js","aliases":["amazon_apstag.js","argus-flag:scriptlet:y.js"],"kind":{"mime":"application/javascript"},"content":"d2luZG93LkE9MTs="}]"#;
    let kept: Vec<adblock::resources::Resource> =
        serde_json::from_str(&restrict_library_flags(custom).unwrap()).unwrap();
    assert!(kept[0]
        .aliases
        .iter()
        .all(|a| !a.starts_with("argus-flag:scriptlet:")));
}
