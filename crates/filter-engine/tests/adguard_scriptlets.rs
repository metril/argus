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
        source_url: None,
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
        rules.push_str(&format!("site.test##+js({n}, a)\n"));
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

fn resource_text(name: &str) -> String {
    use base64::Engine as _;
    let r = bundled_adguard_snapshot()
        .resources
        .iter()
        .find(|r| r.name == name)
        .unwrap();
    String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(&r.content)
            .unwrap(),
    )
    .unwrap()
}

/// The wrapper follows AdGuard's injector: `fn(source, args)` with the corelibs `source`. The
/// function's own once-per-window guard (`if (source.uniqueId)`, injector.ts `addCall`) is kept,
/// with the id taken from a binding of the bundle's scope (`argusGuardId`, defined per run by the
/// proxy: the document's own random value), never a fixed or per-process text: the guard writes
/// `Window.prototype.toString[uniqueId + name + "_" + args]`, which a page can list. adblock-rust
/// de-duplicates identical calls inside one bundle (its `script_injections` is a map keyed by the
/// call text) but not a bundle injected twice, so the guard stays (the browser test injects the
/// whole bundle a second time).
#[test]
fn ag_wrapper_runs_once() {
    let text = resource_text("ag:prevent-constructor.js");
    assert!(
        text.starts_with("function argusAg_prevent_constructor() {"),
        "{text:.80}"
    );
    for part in [
        "engine: \"corelibs\"",
        "version: \"2.6.0\"",
        "verbose: false",
        "name: \"prevent-constructor\"",
    ] {
        assert!(text.contains(part), "{part}");
    }
    // The same text in every resource and on every start: the id is the scope's binding.
    let guard = filter_engine::adguard_scriptlets::GUARD_BINDING;
    for r in &bundled_adguard_snapshot().resources {
        let t = resource_text(&r.name);
        assert!(t.contains(&format!("uniqueId: {guard} }}")), "{}", r.name);
        assert!(!t.contains("__ARGUS_AG_UID__"), "{}", r.name);
    }
    // The bundled function carries AdGuard's guard keyed on `uniqueId + name + args`, skipped
    // when the id is empty.
    assert!(text.contains("Window.prototype.toString[uniqueIdentifier]"));
    assert!(text.contains("source.uniqueId&&"));
    // Two rules for the same call give one definition and one invocation.
    let js = script(
        "site.test#%#//scriptlet('prevent-constructor', 'Foo')\nsite.test#%#//scriptlet('prevent-constructor', 'Foo')",
        false,
    );
    assert_eq!(
        js.matches("function argusAg_prevent_constructor()").count(),
        1
    );
    assert_eq!(
        js.matches("argusAg_prevent_constructor(\"Foo\")").count(),
        1
    );
    assert!(!js.to_lowercase().contains("\"argus\""), "no fixed marker");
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

/// A refreshed uBO library does not lose or shadow the pinned AdGuard resources, whether the
/// shadow is a resource named `ag:...` or any resource carrying an `ag:` alias (any case, with or
/// without `.js`).
#[test]
fn refresh_keeps_the_pinned_adguard_resources() {
    let snap = bundled_adguard_snapshot();
    let stale_body = "ZnVuY3Rpb24gb2xkKCl7fQ==";
    let res = |name: &str, aliases: &[&str]| {
        serde_json::json!({
            "name": name, "aliases": aliases,
            "kind": {"mime": "application/javascript"}, "content": stale_body,
        })
    };
    // A fetched library without any, a stale cache holding an older `ag:` entry, and shadows by
    // alias: an untrusted resource claiming the id of a trusted-only function.
    let stale = serde_json::json!([res("ag:prevent-constructor.js", &[])]);
    let by_alias = serde_json::json!([
        res("x.js", &["ag:trusted-json-set.js"]),
        res(
            "y.js",
            &["AG:Prevent-Constructor", "ag:noeval", "keep-me.js"]
        ),
        res("AG:Remove-In-Shadow-Dom.js", &[]),
    ]);
    for base in [
        BUNDLED_RESOURCES_JSON.to_string(),
        stale.to_string(),
        by_alias.to_string(),
    ] {
        let merged = merge_with_bundled_extras(&base).unwrap();
        let v: Vec<serde_json::Value> = serde_json::from_str(&merged).unwrap();
        let ag_id = |s: &serde_json::Value| s.as_str().unwrap().to_lowercase().starts_with("ag:");
        let ag: Vec<&serde_json::Value> = v.iter().filter(|r| ag_id(&r["name"])).collect();
        assert_eq!(ag.len(), snap.resources.len());
        // No resource but the pinned ones answers to an `ag:` id.
        for r in &v {
            if !ag_id(&r["name"]) {
                assert!(
                    !r["aliases"].as_array().unwrap().iter().any(ag_id),
                    "shadow alias on {}",
                    r["name"]
                );
            }
        }
        for want in snap.resources.iter() {
            let got = ag.iter().find(|r| r["name"] == want.name.as_str()).unwrap();
            assert_eq!(
                got["content"], want.content,
                "{} is the pinned code",
                want.name
            );
            assert_ne!(got["content"], stale_body, "stale entry shadowed the pin");
        }
    }
    // The trust bit of the pinned function survives a shadow attempt.
    let merged = merge_with_bundled_extras(&by_alias.to_string()).unwrap();
    let engine = SharedEngine::new();
    engine.set_resources_from_json(&merged).unwrap();
    build_set(&[ListInput {
        id: "l".into(),
        content: "site.test#%#//scriptlet('trusted-json-set', 'a.b', 'x', '1')\n".into(),
        format: ListFormat::Adguard,
        trusted: false,
        ..Default::default()
    }])
    .install_into(&engine);
    assert_eq!(
        engine.cosmetic_for("https://site.test/").injected_script,
        ""
    );
    // The unrelated alias on the same library entry stays.
    let v: Vec<serde_json::Value> = serde_json::from_str(&merged).unwrap();
    assert!(v
        .iter()
        .any(|r| r["name"] == "y.js" && r["aliases"] == serde_json::json!(["keep-me.js"])));
}

/// A buffer the tracing subscriber writes to.
#[derive(Clone, Default)]
struct LogBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Routing is decided at conversion time against the bundled uBO library: a refreshed library that
/// lacks a target (here `call-nothrow` and `href-sanitizer` with its `urlskip.fn` dependency, both
/// endorsed targets) gets it from the bundled one, and each is logged at warn.
#[test]
fn refreshed_library_missing_targets_are_filled_and_logged() {
    let all: Vec<serde_json::Value> = serde_json::from_str(BUNDLED_RESOURCES_JSON).unwrap();
    let live: Vec<&serde_json::Value> = all
        .iter()
        .filter(|r| {
            !["call-nothrow.js", "href-sanitizer.js", "urlskip.fn"]
                .contains(&r["name"].as_str().unwrap())
        })
        .collect();
    assert_eq!(live.len(), all.len() - 3);
    let base = serde_json::to_string(&live).unwrap();
    let buf = LogBuf::default();
    let sub = tracing_subscriber::fmt()
        .with_writer({
            let b = buf.clone();
            move || b.clone()
        })
        .with_ansi(false)
        .finish();
    let merged =
        tracing::subscriber::with_default(sub, || merge_with_bundled_extras(&base)).unwrap();
    let log = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    for t in ["call-nothrow", "href-sanitizer"] {
        let lines: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("WARN") && l.contains(&format!("`{t}`")))
            .collect();
        assert_eq!(lines.len(), 1, "one warn for {t}: {log}");
    }
    assert!(!log.contains("`set-constant`"), "{log}");
    // The dependency came along, and rules for both targets still inject.
    let v: Vec<serde_json::Value> = serde_json::from_str(&merged).unwrap();
    assert!(v.iter().any(|r| r["name"] == "urlskip.fn"));
    let e = SharedEngine::new();
    e.set_resources_from_json(&merged).unwrap();
    build_set(&[ListInput {
        id: "l".into(),
        content: "a.example#%#//scriptlet('call-nothrow', 'Foo.bar')\n\
                  a.example#%#//scriptlet('href-sanitizer', 'a[href]', '?u')\n"
            .into(),
        format: ListFormat::Adguard,
        ..Default::default()
    }])
    .install_into(&e);
    let js = e.cosmetic_for("https://a.example/").injected_script;
    assert!(
        js.contains("callNothrow(\"Foo.bar\")") || js.contains("(\"Foo.bar\")"),
        "{js}"
    );
    assert!(js.contains("\"a[href]\", \"?u\""), "{js}");
    let dep = base64_text(v.iter().find(|r| r["name"] == "urlskip.fn").unwrap());
    let head = dep.lines().next().unwrap();
    assert!(js.contains(head), "dependency not injected: {head}");
    // A complete library logs nothing.
    let buf2 = LogBuf::default();
    let sub = tracing_subscriber::fmt()
        .with_writer({
            let b = buf2.clone();
            move || b.clone()
        })
        .with_ansi(false)
        .finish();
    tracing::subscriber::with_default(sub, || merge_with_bundled_extras(BUNDLED_RESOURCES_JSON))
        .unwrap();
    assert!(buf2.0.lock().unwrap().is_empty());
}

fn base64_text(r: &serde_json::Value) -> String {
    use base64::Engine as _;
    String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(r["content"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
}

/// The name a converted rule's `+js()` calls.
fn js_target(rule: &str) -> String {
    let c = one(rule);
    assert!(c.ext.is_empty(), "{rule}: handed off {:?}", c.ext);
    let line = c.rules.lines().next().unwrap_or_default().to_string();
    let call = line
        .split("+js(")
        .nth(1)
        .unwrap_or_else(|| panic!("{rule}: no +js in {line:?}"));
    call.split([',', ')']).next().unwrap().trim().to_string()
}

/// Where AdGuard's scriptlet takes an argument (or a value) its endorsed uBO scriptlet reads
/// differently, the rule runs AdGuard's code; where they agree it keeps the uBO route. One real
/// rule per scriptlet from the cached public lists (`real`) or, where no real rule uses the
/// argument, the same rule with it added (`synth`).
///
/// AdGuard (wiki + corelibs function) against uBO (bundled library), by parameter:
/// - set-constant: property, value, stack, valueWrapper, setProxyTrap | uBO chain, value, then
///   `as=`/`runAt=` pairs; values noopCallbackFunc/noopPromiseResolve/noopPromiseReject/yes/no unknown
/// - trusted-set-constant: property, value, stack | chain, value, pairs; values must be `json:`/`{}`
/// - prevent-fetch: propsToMatch, responseBody (default emptyObj), responseConfig | propsToMatch,
///   responseBody (default ''), responseType (status 403 only)
/// - json-prune: props, required, stack, mode | props, needles, stack; no JSONPath in uBO
/// - json-prune-fetch/xhr-response: props, required, propsToMatch, stack, mode | props, needles,
///   `propsToMatch=` / `stackToMatch=` pairs
/// - evaldata-prune: props, required, stack | props, needles
/// - href-sanitizer: selector, attribute, transform | selector, source
/// - m3u-prune: props, urlToMatch, verbose | pattern, urlPattern
/// - xml-prune: props, optionalProp, urlToMatch, verbose | selector, selectorCheck, urlPattern, pairs
/// - remove-node-text: nodeName, textMatch, parentSelector | nodeName, includes, pairs
/// - prevent-innerHTML: selector, pattern, replacement | selector, pattern
/// - prevent-addEventListener: type, listener, `elements`, selector, noProtect | type, pattern,
///   pairs (`elements=` is the same pair)
/// - prevent-window-open: match (legacy 0/1), delay, replacement obj|log | pattern, delay, decoy blank|obj
/// - remove-attr / remove-class: names, selector, applying (default `asap stay`) | token, selector,
///   behavior (default: one lazy pass)
/// - set-cookie[-reload]: name, value, path, domain | name, value, path, pairs (`domain=`)
/// - trusted-set-cookie[-reload]: name, value, offsetExpiresSec, path, domain | same, pairs
/// - trusted-click-element: selectors, extraMatch, delay, reload, observerTimeoutSec | first three
/// - trusted-prune-inbound-object: functionName, props, required, stack | entryPoint, argPos, props,
///   needles, pairs
/// - trusted-replace-node-text: nodeName, textMatch, pattern, replacement | nodeName, pattern,
///   replacement, pairs (`includes=`)
/// - trusted-replace-argument: methodPath, index, value (`replace:/`), pattern, stack, verbose |
///   propChain, argpos, value (`repl:/`), pairs
/// - trusted-replace-outbound-text: methodPath, textToReplace, replacement, decodeMethod, stack,
///   logContent | propChain, pattern, replacement, pairs
/// - trusted-replace-fetch/xhr-response: pattern, replacement, propsToMatch, verbose | first three, pairs
#[test]
fn argument_shape_picks_adguard_code_where_ubo_differs() {
    // (rule, expected target)
    let real: &[(&str, &str)] = &[
        // set-constant: `stack` / `valueWrapper`, and a value uBO does not know
        ("online.tokyu-dept.co.jp#%#//scriptlet('set-constant', 'addProductClickEventToTemplate', '', '', 'asFunction')", "ag:set-constant"),
        ("#%#//scriptlet('set-constant', 'navigator.getBattery', 'noopPromiseResolve')", "ag:set-constant"),
        ("southpark.*,southparkstudios.*#%#//scriptlet('set-constant', 'vtg', 'emptyObj')", "set-constant"),
        ("globo.com#%#//scriptlet('trusted-set-constant', 'dataLayer', '[{\"bd_suser_provider\": \"1\"}]')", "ag:trusted-set-constant"),
        ("nbclosangeles.com#%#//scriptlet('trusted-set-constant', 'ns_', '{\"StreamingAnalytics\":{}}')", "trusted-set-constant"),
        // prevent-fetch: responseConfig, and the `emptyObj` default of the body
        ("watch.plex.tv#%#//scriptlet('prevent-fetch', '/doubleclick\\.com/ method:HEAD', '', 'opaque')", "ag:prevent-fetch"),
        ("gamemod.blog.fc2.com#%#//scriptlet('prevent-fetch', 'pagead2.googlesyndication.com', 'true', 'cors')", "ag:prevent-fetch"),
        ("nicovideo.jp#%#//scriptlet('prevent-fetch', 'stella.nicovideo.jp')", "ag:prevent-fetch"),
        ("example.org#%#//scriptlet('prevent-fetch', 'pagead2.googlesyndication.com', 'emptyObj')", "no-fetch-if"),
        // json-prune: JSONPath
        ("anime3rb.com#%#//scriptlet('json-prune', '[?(@.i && @.b)]$.e')", "ag:json-prune"),
        ("dzen.ru#%#//scriptlet('json-prune', 'ssrData.exportResponse.feedData.adPixelsLink')", "json-prune"),
        ("tomshw.it#%#//scriptlet('json-prune-fetch-response', 'components.[-].snapshot.[=]./www\\.amazon\\./', '', 'livewire/update')", "ag:json-prune-fetch-response"),
        ("player.smotrim.ru#%#//scriptlet('json-prune-fetch-response', 'data.template.disable_registration')", "json-prune-fetch-response"),
        ("coupang.com#%#//scriptlet('json-prune-xhr-response', 'tracking', 'feeds', 'n-api/recommend/feeds')", "ag:json-prune-xhr-response"),
        ("idnes.cz#%#//scriptlet('evaldata-prune', 'evilad05', '', 'uni.js')", "ag:evaldata-prune"),
        ("m.nivod2.com#%#//scriptlet('evaldata-prune', 'entity.commercial')", "evaldata-prune"),
        ("m.bunjang.co.kr#%#//scriptlet('href-sanitizer', 'a[href^=\"/products/\"]', '?imp_id', 'removeParam')", "ag:href-sanitizer"),
        ("mashable.com#%#//scriptlet('href-sanitizer', 'a[href^=\"https://zdcs.link/\"]', '?u')", "href-sanitizer"),
        ("warszawa.in#%#//scriptlet('remove-node-text', '#text', '/^\\s*Reklama\\s*$/', '#sidebar')", "ag:remove-node-text"),
        ("woman.mynavi.jp#%#//scriptlet('remove-node-text', 'script', 'am_FPID')", "remove-node-text"),
        ("tap4porn.cc#%#//scriptlet('prevent-innerHTML', 'script', 'popundersPerIP')", "prevent-innerHTML"),
        ("lewin-brzeski.pl#%#//scriptlet('prevent-addEventListener', 'DOMContentLoaded', 'showCookieModal', '', '', 'true')", "ag:prevent-addEventListener"),
        ("logitechg.com#%#//scriptlet('prevent-addEventListener', 'click', '', 'elements', 'a.btn')", "addEventListener-defuser"),
        ("jrhokkaido.co.jp#%#//scriptlet('prevent-addEventListener', 'DOMContentLoaded', 'pt_enable')", "addEventListener-defuser"),
        ("ebd.cda.pl#%#//scriptlet(\"prevent-window-open\", \"0\", \"cda.pl\")", "ag:prevent-window-open"),
        ("apkmoddone.com#%#//scriptlet('prevent-window-open', '/jump/next.php?', '10', 'obj')", "window.open-defuser"),
        ("valleybreeze.com#%#//scriptlet('remove-attr', 'hidden', '#asset-content[hidden]')", "ag:remove-attr"),
        ("f4scdn.com#%#//scriptlet('remove-attr', 'data-block-adblock', '.player-wrap', 'asap stay')", "remove-attr"),
        ("hgtv.com#%#//scriptlet('remove-class', 'block-user', '#root.block-user')", "ag:remove-class"),
        ("sbs.co.kr#%#//scriptlet('set-cookie', '__suuid', '1', '/', '.sbs.co.kr')", "ag:set-cookie"),
        ("itmedia.co.jp#%#//scriptlet('set-cookie', 'cX_G', '1')", "set-cookie"),
        ("spb.docdoc.ru#%#//scriptlet('set-cookie-reload', 'UserAgreementWithCookieVersion', '2', '/', 'docdoc.ru')", "ag:set-cookie-reload"),
        ("pracuj.pl#%#//scriptlet('set-cookie-reload', 'gptrackCookie', '1')", "set-cookie-reload"),
        ("err.ee#%#//scriptlet('trusted-set-cookie', 'errCookieConsent', 'necessary%2Cembed', '', '/', 'err.ee')", "ag:trusted-set-cookie"),
        ("globo.com#%#//scriptlet('trusted-set-cookie', '_ga', '1.1')", "trusted-set-cookie"),
        ("tarifcheck.de#%#//scriptlet('trusted-set-cookie-reload', 'consent', 'false_false_true', '1day', '/', 'tarifcheck.de')", "ag:trusted-set-cookie-reload"),
        ("sexvideos.xyz#%#//scriptlet('trusted-set-cookie-reload', 'clckcnt', '1')", "trusted-set-cookie-reload"),
        ("yahoo.com#%#//scriptlet('trusted-click-element', '#didomi-host button', '', '', 'reloadAfterClick:500')", "ag:trusted-click-element"),
        ("bombuj.si#%#//scriptlet('trusted-click-element', '#players p', '', '300')", "trusted-click-element"),
        ("kikar.co.il#%#//scriptlet('trusted-prune-inbound-object', 'Object.entries', '*', '300x600')", "ag:trusted-prune-inbound-object"),
        ("dragonnest.com#%#//scriptlet('trusted-replace-node-text', 'script', 'SetGAOutbound', 'gtag != null', 'false')", "ag:trusted-replace-node-text"),
        ("bilibili.com#%#//scriptlet('trusted-replace-argument', 'history.pushState', '2', 'replace:/(?<=[?&])spm_id_from=[^&#]*&?//g')", "ag:trusted-replace-argument"),
        ("cinemar.cc#%#//scriptlet('trusted-replace-argument', 'String.prototype.indexOf', '0', '\"none\"', 'VAST')", "ag:trusted-replace-argument"),
        // Kept on uBO: every argument is read the same way.
        ("mtv.fi#%#//scriptlet('m3u-prune', '/https:\\/\\/prism-ads-cdn\\.a2d\\.tv\\//', '.m3u8')", "m3u-prune"),
        ("serially.it#%#//scriptlet('xml-prune', 'xpath(//*[name()=\"Period\"])', '', '.mpd')", "xml-prune"),
        ("uploadmall.com#%#//scriptlet('trusted-replace-outbound-text', 'atob', '//pagead2.googlesyndication.com/a.js', 'data:text/javascript;base64,KCk9Pnt9')", "trusted-replace-outbound-text"),
        ("wirkaufens.de#%#//scriptlet('trusted-replace-fetch-response', '/\"ip\":\".*?\"/', '\"ip\":\"\"', 'api.ipify.org')", "trusted-replace-fetch-response"),
        ("filext.com#%#//scriptlet('trusted-replace-xhr-response', '/.*_preview_video.*/', '', '/acs')", "trusted-replace-xhr-response"),
        ("mobile01.com#%#//scriptlet('trusted-replace-node-text', 'script')", "trusted-replace-node-text"),
    ];
    // No real rule uses these AdGuard-only arguments (yet): the same shapes with them added.
    let synth: &[(&str, &str)] = &[
        (
            "a.example#%#//scriptlet('m3u-prune', '/x/', '.m3u8', 'true')",
            "ag:m3u-prune",
        ),
        (
            "a.example#%#//scriptlet('xml-prune', 'xpath(//a)', '', '.mpd', 'true')",
            "ag:xml-prune",
        ),
        (
            "a.example#%#//scriptlet('prevent-innerHTML', 'script', 'x', '<b></b>')",
            "ag:prevent-innerHTML",
        ),
        (
            "a.example#%#//scriptlet('trusted-replace-outbound-text', 'atob', 'a', 'b', 'base64')",
            "ag:trusted-replace-outbound-text",
        ),
        (
            "a.example#%#//scriptlet('trusted-replace-fetch-response', '/a/', 'b', 'x', 'true')",
            "ag:trusted-replace-fetch-response",
        ),
        (
            "a.example#%#//scriptlet('trusted-replace-xhr-response', '/a/', 'b', 'x', 'true')",
            "ag:trusted-replace-xhr-response",
        ),
        (
            "a.example#%#//scriptlet('set-constant', 'a.b', 'true', 'stack.js')",
            "ag:set-constant",
        ),
        (
            "a.example#%#//scriptlet('json-prune', 'a b', '', '', 'legacy')",
            "ag:json-prune",
        ),
        (
            "a.example#%#//scriptlet('prevent-window-open', 'x', '1', 'log')",
            "ag:prevent-window-open",
        ),
    ];
    for (rule, want) in real.iter().chain(synth) {
        assert_eq!(&js_target(rule), want, "{rule}");
    }
    // Every scriptlet in the shape table is endorsed, has the function resource, and appears above.
    let aliases = filter_engine::formats::scriptlet_alias_table();
    let snap = bundled_adguard_snapshot();
    for name in filter_engine::formats::scriptlet_arg_shape_names() {
        assert!(
            aliases.iter().any(|(a, _)| *a == name),
            "{name} is not endorsed"
        );
        assert!(
            snap.resources
                .iter()
                .any(|r| r.name == format!("ag:{name}.js")),
            "{name} has no ag: resource"
        );
        assert!(
            real.iter()
                .chain(synth)
                .any(|(r, w)| r.contains(&format!("'{name}'")) && *w == format!("ag:{name}")),
            "{name} has no ag-route case"
        );
    }
    // uBO's own spellings of an AdGuard scriptlet follow the same shape (AdGuard runs its function).
    assert_eq!(
        js_target("a.example#%#//scriptlet('ubo-set-constant.js', 'a.b', 'true', 'stack.js')"),
        "ag:set-constant"
    );
    assert_eq!(
        js_target("a.example#%#//scriptlet('ubo-set-constant.js', 'a.b', 'true')"),
        "set-constant"
    );
    // Empty arguments keep their position, and reach the function that way.
    let js = script(
        "site.test#%#//scriptlet('json-prune-fetch-response', 'a.b', '', 'x/y')",
        false,
    );
    assert!(
        js.contains("argusAg_json_prune_fetch_response(\"a.b\", \"\", \"x/y\")"),
        "{js}"
    );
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
        .script()
        .expect("resolves");
    assert!(js.contains("argusAg_prevent_constructor(\"Foo\")"));
    let args = ["a".to_string()];
    assert!(e
        .scriptlet_script("ag:trusted-json-set", &args, false)
        .script()
        .is_none());
    assert!(e
        .scriptlet_script("ag:trusted-json-set", &args, true)
        .script()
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

/// Every one of the 369 names the converter can route (with and without arguments) ends in a
/// script from the bundled library as the service loads it, and none is reported missing.
#[test]
fn every_converted_name_injects_and_resolves() {
    let snap = bundled_adguard_snapshot();
    let names: Vec<&String> = snap.names.iter().flatten().collect();
    let mut rules = String::new();
    for (i, n) in names.iter().enumerate() {
        rules.push_str(&format!("h{i}.test#%#//scriptlet('{n}')\n"));
    }
    let e = engine_with(&rules, true);
    let json = merge_with_bundled_extras(BUNDLED_RESOURCES_JSON).unwrap();
    let res: Vec<adblock::resources::Resource> = serde_json::from_str(&json).unwrap();
    let known = filter_engine::ScriptletPolicy::from_resources(&res);
    let built = filter_engine::build_set_checked(
        &[ListInput {
            id: "l".into(),
            content: rules.clone(),
            format: ListFormat::Adguard,
            allowlist: false,
            trusted: true,
            includes: Default::default(),
            source_url: None,
        }],
        None,
        Some(&known),
    );
    assert_eq!(
        built.reports[0].scriptlet_missing_names,
        Vec::<String>::new()
    );
    assert_eq!(built.reports[0].scriptlet_missing, 0);
    let mut bad = vec![];
    for (i, n) in names.iter().enumerate() {
        let js = e
            .cosmetic_for(&format!("https://h{i}.test/"))
            .injected_script;
        if js.is_empty() {
            bad.push(format!(
                "{n} => {}",
                one(&format!("a.test#%#//scriptlet('{n}')")).rules.trim()
            ));
        }
    }
    assert!(bad.is_empty(), "{} fail: {bad:#?}", bad.len());
}
