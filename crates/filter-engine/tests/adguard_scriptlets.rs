//! AdGuard scriptlets bundled from `adguard-scriptlets.json`: every documented name resolves,
//! `trusted-*` ones need a trusted list, and the `ag:` wrapper follows AdGuard's calling convention.
#![cfg(feature = "bundled-ubo-resources")]

use filter_engine::{
    build_set, bundled_adguard_snapshot, compile_lists, convert, merge_with_bundled_extras,
    ConvertOptions, Converted, ExtKind, ListFormat, ListInput, SharedEngine,
    BUNDLED_RESOURCES_JSON,
};

fn one(rule: &str) -> Converted {
    convert(
        &format!("{rule}\n"),
        &ConvertOptions {
            format: ListFormat::Adguard,
            ..Default::default()
        },
    )
}

fn engine_with(rules: &str, trusted: bool) -> SharedEngine {
    let e = SharedEngine::new();
    let json = merge_with_bundled_extras(BUNDLED_RESOURCES_JSON).unwrap();
    e.set_resources_from_json(&json).unwrap();
    build_set(&[ListInput {
        id: "l".into(),
        content: format!("{rules}\n"),
        format: ListFormat::Adguard,
        allowlist: false,
        trusted,
        includes: Default::default(),
    }])
    .install_into(&e);
    e
}

fn script(rules: &str, trusted: bool) -> String {
    engine_with(rules, trusted)
        .cosmetic_for("https://site.test/")
        .injected_script
}

/// Resource names and aliases of the uBO library.
fn ubo_names() -> std::collections::HashSet<String> {
    let v: Vec<serde_json::Value> = serde_json::from_str(BUNDLED_RESOURCES_JSON).unwrap();
    v.iter()
        .flat_map(|r| {
            std::iter::once(r["name"].as_str().unwrap().to_string()).chain(
                r["aliases"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|a| a.as_str().unwrap().to_string()),
            )
        })
        .collect()
}

/// The table comes from the corelibs metadata the snapshot was generated from: 81 documented
/// scriptlets plus the 20 `trusted-*` ones, 369 names with their aliases.
#[test]
fn all_ag_wiki_names_resolve() {
    let snap = bundled_adguard_snapshot();
    assert_eq!(snap.version, "2.6.0");
    assert_eq!(snap.names.len(), 101);
    let ubo = ubo_names();
    let ag: std::collections::HashSet<&str> =
        snap.resources.iter().map(|r| r.name.as_str()).collect();
    let (mut alias, mut native, mut own) = (0, 0, 0);
    let mut total = 0;
    for entry in &snap.names {
        for name in entry {
            total += 1;
            let c = one(&format!("a.example#%#//scriptlet('{name}', 'x')"));
            assert!(c.ext.is_empty(), "{name} handed off: {:?}", c.ext);
            let line = c.rules.lines().next().unwrap_or_default();
            let target = line
                .strip_prefix("a.example##+js(")
                .and_then(|l| l.strip_suffix(", x)"))
                .unwrap_or_else(|| panic!("{name}: bad rule {line:?}"));
            if let Some(n) = target.strip_prefix("ag:") {
                assert!(
                    ag.contains(format!("ag:{n}.js").as_str()),
                    "{name} -> {target}"
                );
                assert_eq!(n, entry[0], "{name} goes to its own entry");
                own += 1;
            } else {
                assert!(
                    ubo.contains(&format!("{target}.js")) || ubo.contains(target),
                    "{name} -> {target} is not in the uBO library"
                );
                if filter_engine::formats::scriptlet_alias_table()
                    .iter()
                    .any(|(a, u)| *a == name && *u == target)
                {
                    alias += 1;
                } else {
                    native += 1;
                }
            }
        }
    }
    assert_eq!(total, 369);
    assert_eq!(alias + native + own, total);
    println!("routes: {alias} endorsed alias, {native} native uBO, {own} ag");
    // Every function resource is the target of at least its own canonical name.
    assert!(own >= snap.resources.len(), "ag route: {own}");
}

/// Every `ag:` resource passes through the engine to a script that parses.
#[test]
fn every_ag_function_injects() {
    let snap = bundled_adguard_snapshot();
    let mut rules = String::new();
    for r in &snap.resources {
        let n = r.name.trim_end_matches(".js");
        rules.push_str(&format!("site.test#%#//scriptlet('{}', 'a')\n", &n[3..]));
    }
    let js = script(&rules, true);
    for r in &snap.resources {
        let id = format!(
            "argusAg_{}",
            &r.name[3..r.name.len() - 3].replace(['-', '.'], "_")
        );
        assert!(js.contains(&format!("{id}(\"a\")")), "{id} not injected");
    }
}

#[test]
fn trusted_json_set_needs_trust() {
    let rule = "site.test#%#//scriptlet('trusted-json-set', 'a.b', 'x', '1')";
    assert_eq!(script(rule, false), "", "untrusted list must not inject it");
    let js = script(rule, true);
    assert!(
        js.contains("argusAg_trusted_json_set(\"a.b\", \"x\", \"1\")"),
        "{js}"
    );
    // AdGuard's `ubo-` spelling of a trusted name needs trust as well.
    let r2 = "site.test#%#//scriptlet('trusted-prevent-xhr', 'x')";
    assert_eq!(script(r2, false), "");
    assert!(!script(r2, true).is_empty());
    // A plain AdGuard scriptlet runs from any list.
    let r3 = "site.test#%#//scriptlet('prevent-constructor', 'Foo')";
    assert!(script(r3, false).contains("argusAg_prevent_constructor"));
}

#[test]
fn call_nothrow_aliases_ubo() {
    let c = one("a.example#%#//scriptlet('call-nothrow', 'Foo.bar')");
    assert_eq!(c.rules.trim(), "a.example##+js(call-nothrow, Foo.bar)");
    for n in ["ubo-call-nothrow.js", "ubo-call-nothrow", "call-nothrow.js"] {
        let c = one(&format!("a.example#%#//scriptlet('{n}', 'Foo.bar')"));
        assert_eq!(
            c.rules.trim(),
            "a.example##+js(call-nothrow, Foo.bar)",
            "{n}"
        );
    }
    assert!(ubo_names().contains("call-nothrow.js"));
}

/// The wrapper follows AdGuard's injector: `fn(source, args)` with the corelibs `source`, and the
/// function's own once-per-window guard keeps a second identical call from running.
#[test]
fn ag_wrapper_runs_once() {
    let snap = bundled_adguard_snapshot();
    let r = snap
        .resources
        .iter()
        .find(|r| r.name == "ag:prevent-constructor.js")
        .unwrap();
    use base64::Engine as _;
    let text = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(&r.content)
            .unwrap(),
    )
    .unwrap();
    assert!(
        text.starts_with("function argusAg_prevent_constructor() {"),
        "{text:.80}"
    );
    for part in [
        "engine: \"corelibs\"",
        "version: \"2.6.0\"",
        "verbose: false",
        "uniqueId: \"argus\"",
        "name: \"prevent-constructor\"",
    ] {
        assert!(text.contains(part), "{part}");
    }
    // The bundled function carries AdGuard's guard keyed on `uniqueId + name + args`.
    assert!(text.contains("Window.prototype.toString[uniqueIdentifier]"));
    // Two rules for the same call give two invocations of one function definition.
    let js = script(
        "site.test#%#//scriptlet('prevent-constructor', 'Foo')\nsite.test#%#//scriptlet('prevent-constructor', 'Foo')",
        false,
    );
    assert_eq!(
        js.matches("function argusAg_prevent_constructor()").count(),
        1
    );
}

/// `#@%#//scriptlet(...)` cancels an `ag:` scriptlet, also in the empty form that cancels all.
#[test]
fn ag_scriptlet_exceptions() {
    let on = "site.test#%#//scriptlet('prevent-constructor', 'Foo')";
    assert!(!script(on, false).is_empty());
    let exc = format!("{on}\nsite.test#@%#//scriptlet('prevent-constructor', 'Foo')");
    assert_eq!(script(&exc, false), "");
    // A different argument list is a different rule.
    let other = format!("{on}\nsite.test#@%#//scriptlet('prevent-constructor', 'Bar')");
    assert!(!script(&other, false).is_empty());
    let c = one("site.test#@%#//scriptlet('prevent-constructor', 'Foo')");
    assert_eq!(
        c.rules.trim(),
        "site.test#@#+js(ag:prevent-constructor, Foo)"
    );
    assert!(c.ext.is_empty());
    // The empty form is an extended-rule exception for every scriptlet of the page.
    let c = one("site.test#@%#//scriptlet()");
    assert_eq!(c.ext.len(), 1);
    assert_eq!(c.ext[0].kind, ExtKind::Scriptlet);
}

/// A refreshed uBO library does not lose or shadow the pinned AdGuard resources.
#[test]
fn refresh_keeps_the_pinned_adguard_resources() {
    let snap = bundled_adguard_snapshot();
    // A fetched library without any, and a stale cache holding an older `ag:` entry.
    let stale = serde_json::json!([{
        "name": "ag:prevent-constructor.js", "aliases": [],
        "kind": {"mime": "application/javascript"},
        "content": "ZnVuY3Rpb24gb2xkKCl7fQ==",
    }]);
    for base in [BUNDLED_RESOURCES_JSON.to_string(), stale.to_string()] {
        let merged = merge_with_bundled_extras(&base).unwrap();
        let v: Vec<serde_json::Value> = serde_json::from_str(&merged).unwrap();
        let ag: Vec<&serde_json::Value> = v
            .iter()
            .filter(|r| r["name"].as_str().unwrap().starts_with("ag:"))
            .collect();
        assert_eq!(ag.len(), snap.resources.len());
        let pc = ag
            .iter()
            .find(|r| r["name"] == "ag:prevent-constructor.js")
            .unwrap();
        assert_ne!(
            pc["content"], "ZnVuY3Rpb24gb2xkKCl7fQ==",
            "stale entry shadowed the pin"
        );
    }
}

#[test]
fn rules_compile_without_extended_leftovers() {
    let c = one("a.example#%#//scriptlet('googletagservices-gpt')");
    let compiled = compile_lists(&[&c.rules]);
    assert!(c.ext.is_empty());
    let l = &compiled.per_list[0];
    assert_eq!((l.cosmetic, l.ext, l.rejected), (1, 0, 0));
}

/// A generic rule (no domain) is handed to the extended path and resolves to the same function.
#[test]
fn generic_ag_rule_resolves_through_scriptlet_script() {
    let c = one("#%#//scriptlet('prevent-constructor', 'Foo')");
    let out = compile_lists(&[&c.rules]);
    assert_eq!(
        out.per_list[0].ext_rules[0].raw,
        "##+js(ag:prevent-constructor, Foo)"
    );
    let e = engine_with("", false);
    let js = e
        .scriptlet_script("ag:prevent-constructor", &["Foo".into()], false)
        .expect("resolves");
    assert!(js.contains("argusAg_prevent_constructor(\"Foo\")"));
    let args = ["a".to_string()];
    assert!(e
        .scriptlet_script("ag:trusted-json-set", &args, false)
        .is_none());
    assert!(e
        .scriptlet_script("ag:trusted-json-set", &args, true)
        .is_some());
}

/// The build report and the per-line viewer count a rule that uses an AdGuard-only scriptlet as an
/// applied cosmetic rule, no longer as an unsupported scriptlet.
#[test]
fn report_and_viewer_show_ag_scriptlets_as_enforced() {
    use filter_engine::inspect::{classify_list, ExtVerdict, Kind};
    let input = ListInput {
        id: "ag".into(),
        content: "a.example#%#//scriptlet('prevent-constructor', 'Foo')\na.example#%#//scriptlet('no-such-thing')\n".into(),
        format: ListFormat::Adguard,
        ..Default::default()
    };
    let built = build_set(std::slice::from_ref(&input));
    let r = &built.reports[0];
    assert_eq!((r.cosmetic, r.ext), (1, 1), "{r:?}");
    let c = classify_list(&input, None, &|e: &[filter_engine::ExtRule]| {
        e.iter().map(|_| ExtVerdict::enforced()).collect()
    });
    let kinds: Vec<Kind> = c.records.iter().map(|r| r.kind).collect();
    assert_eq!(kinds, [Kind::Cosmetic, Kind::Extended]);
}
