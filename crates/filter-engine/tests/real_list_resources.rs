//! Every scriptlet and `$redirect` name a list can use resolves as uBlock Origin resolves it:
//! it injects / redirects, or it is `none` (uBO's reserved value: no redirect). Run the library
//! the way the service loads it (bundled snapshot plus the pinned extras).
#![cfg(feature = "bundled-ubo-resources")]

use std::collections::{BTreeMap, BTreeSet};

use filter_engine::{
    build_set_checked, known_redirect_names, merge_with_bundled_extras, ListFormat, ListInput,
    ScriptletPolicy, SharedEngine, BUNDLED_RESOURCES_JSON,
};

fn library() -> Vec<adblock::resources::Resource> {
    serde_json::from_str(&merge_with_bundled_extras(BUNDLED_RESOURCES_JSON).unwrap()).unwrap()
}

fn engine() -> SharedEngine {
    let e = SharedEngine::new();
    e.set_resources_from_json(&merge_with_bundled_extras(BUNDLED_RESOURCES_JSON).unwrap())
        .unwrap();
    e
}

fn input(id: &str, content: String, format: ListFormat) -> ListInput {
    ListInput {
        id: id.into(),
        content,
        format,
        allowlist: false,
        trusted: false,
        includes: Default::default(),
        source_url: None,
    }
}

/// Build `rules` as the service does (checked against the library) and install them.
fn built(rules: &[&str]) -> (SharedEngine, filter_engine::ListReport) {
    built_for(rules, false)
}

fn built_for(rules: &[&str], trusted: bool) -> (SharedEngine, filter_engine::ListReport) {
    let lib = library();
    let e = engine();
    let b = build_set_checked(
        &[ListInput {
            trusted,
            ..input("l", rules.join("\n") + "\n", ListFormat::Abp)
        }],
        Some(&known_redirect_names(&lib)),
        Some(&ScriptletPolicy::from_resources(&lib)),
    );
    let report = b.reports[0].clone();
    b.install_into(&e);
    (e, report)
}

/// uBO imports every text `$redirect` resource as a scriptlet too: `+js(nofab)` defines the
/// FuckAdBlock stubs, `+js(noeval)`, `+js(popads.net)`, `+js(popads-dummy)`, `+js(fingerprint2)`
/// and `+js(google-ima)` run the same neutered scripts. They inject, and the build report must not
/// call them unsupported.
#[test]
fn text_redirect_resources_run_as_scriptlets() {
    let names = [
        "nofab",
        "nofab.js",
        "noeval",
        "noeval-silent",
        "popads.net",
        "popads-dummy",
        "fingerprint2",
        "fingerprint3",
        "google-ima",
        "nobab2",
        "prebid-ads",
    ];
    let rules: Vec<String> = names
        .iter()
        .enumerate()
        .map(|(i, n)| format!("h{i}.test##+js({n})"))
        .collect();
    let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
    let (e, r) = built(&rules);
    assert_eq!(r.scriptlet_missing, 0, "{:?}", r.scriptlet_missing_names);
    for (i, n) in names.iter().enumerate() {
        let js = e
            .cosmetic_for(&format!("https://h{i}.test/"))
            .injected_script;
        assert!(!js.is_empty(), "+js({n}) injects nothing");
    }
    // A name no library has is still reported.
    let (_, r) = built(&["h.test##+js(no-such-scriptlet)"]);
    assert_eq!(r.scriptlet_missing_names, ["no-such-scriptlet"]);
}

/// `$rewrite=abp-resource:blank-mp4` is `redirect=blank-mp4` (uBO lists `abp-resource:blank-mp4`
/// as an alias of its `noop-1s.mp4`): the converted rule must find the resource.
#[test]
fn abp_resource_names_redirect_to_their_resource() {
    // The library as an earlier version cached it: only the `abp-resource:` spellings.
    let mut old: Vec<adblock::resources::Resource> =
        serde_json::from_str(filter_engine::BUNDLED_REDIRECTS_JSON).unwrap();
    for r in &mut old {
        r.aliases
            .retain(|a| !matches!(a.as_str(), "blank-js" | "blank-mp3" | "blank-mp4"));
    }
    let json = merge_with_bundled_extras(&serde_json::to_string(&old).unwrap()).unwrap();
    let lib: Vec<adblock::resources::Resource> = serde_json::from_str(&json).unwrap();
    let e = SharedEngine::new();
    e.set_resources_from_json(&json).unwrap();
    let text = [
        "||m.test/v.mp4$rewrite=abp-resource:blank-mp4",
        "||m.test/s.js$script,rewrite=abp-resource:blank-js",
        "||m.test/a.mp3$media,rewrite=abp-resource:blank-mp3",
    ]
    .join("\n");
    let b = build_set_checked(
        &[input("l", text + "\n", ListFormat::Abp)],
        Some(&known_redirect_names(&lib)),
        None,
    );
    let r = b.reports[0].clone();
    b.install_into(&e);
    assert_eq!(r.redirect_missing, 0, "{:?}", r.redirect_missing_names);
    for (path, ty, mime) in [
        ("v.mp4", "media", "video/mp4"),
        ("s.js", "script", "application/javascript"),
        ("a.mp3", "media", "audio/mp3"),
    ] {
        let v = e.check(&format!("https://m.test/{path}"), "https://site.test/", ty);
        assert!(v.blocked, "{path}");
        let res = v
            .redirect_resource()
            .unwrap_or_else(|| panic!("{path} is not redirected"));
        assert_eq!(res.mime, mime, "{path}");
    }
}

/// `redirect=none` is uBO's reserved value: not a missing resource, and with a priority it wins
/// over a lower-priority redirect, leaving a plain block.
#[test]
fn redirect_none_is_a_known_value_and_cancels_lower_priority_redirects() {
    let (e, r) = built(&[
        "||n.test^$script,redirect=noopjs:1",
        "||n.test^$script,redirect=none:5",
        "||n2.test^$script,redirect=noopjs",
        "||n3.test^$script,redirect=noopjs:-1",
    ]);
    assert_eq!(r.redirect_missing, 0, "{:?}", r.redirect_missing_names);
    let v = e.check("https://n.test/a.js", "https://site.test/", "script");
    assert!(v.blocked && v.redirect_resource().is_none(), "{v:?}");
    let v = e.check("https://n2.test/a.js", "https://site.test/", "script");
    assert!(v.redirect_resource().is_some());
}

// ---- the cached public lists ------------------------------------------------------------------

/// Distinct `##+js(name` and `$redirect=name` values of a list with how many rules use each.
fn names_used(text: &str) -> (BTreeMap<String, usize>, BTreeMap<String, usize>) {
    let (mut js, mut redir) = (BTreeMap::new(), BTreeMap::new());
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        if let Some((pre, call)) = line.split_once("+js(") {
            if pre.contains("##") && !pre.contains("#@#") {
                let name = call.split([',', ')']).next().unwrap_or("").trim();
                *js.entry(name.to_string()).or_insert(0) += 1;
            }
            continue;
        }
        if line.contains("##")
            || line.contains("#@#")
            || line.contains("#?#")
            || line.starts_with("@@")
        {
            continue;
        }
        let Some((_, opts)) = line.rsplit_once('$') else {
            continue;
        };
        for tok in opts.split(',') {
            let Some((k, v)) = tok.split_once('=') else {
                continue;
            };
            if !matches!(k, "redirect" | "redirect-rule" | "rewrite") {
                continue;
            }
            let v = v.strip_prefix("abp-resource:").unwrap_or(v);
            let v = match v.rsplit_once(':') {
                Some((n, p)) if p.parse::<i32>().is_ok() => n,
                _ => v,
            };
            *redir.entry(v.to_string()).or_insert(0) += 1;
        }
    }
    (js, redir)
}

/// Production lists (a directory of cached list files), from `ARGUS_LISTS_DIR`: every scriptlet and
/// redirect name used resolves; the build reports no missing one.
/// `cargo test -p filter-engine --release --test real_list_resources -- --ignored --nocapture`
#[test]
#[ignore = "needs ARGUS_LISTS_DIR"]
fn every_name_in_the_cached_lists_resolves_as_ubo_does() {
    let dir = std::env::var("ARGUS_LISTS_DIR").expect("ARGUS_LISTS_DIR");
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    paths.sort();
    let mut inputs = Vec::new();
    let (mut js, mut redir) = (
        BTreeMap::<String, usize>::new(),
        BTreeMap::<String, usize>::new(),
    );
    for p in &paths {
        let Ok(text) = std::fs::read_to_string(p) else {
            continue;
        };
        let title = text
            .lines()
            .take(10)
            .find_map(|l| l.split_once("Title:").map(|x| x.1.trim().to_string()))
            .unwrap_or_default();
        let id = p.file_name().unwrap().to_string_lossy();
        let (j, r) = names_used(&text);
        for (k, v) in j {
            *js.entry(k).or_insert(0) += v;
        }
        for (k, v) in r {
            *redir.entry(k).or_insert(0) += v;
        }
        inputs.push(input(
            &format!("{}|{title}", &id[..6]),
            text,
            ListFormat::Auto,
        ));
    }
    let lib = library();
    let (kr, ks) = (
        known_redirect_names(&lib),
        ScriptletPolicy::from_resources(&lib),
    );
    let built = build_set_checked(&inputs, Some(&kr), Some(&ks));
    let mut bad = Vec::new();
    for (i, r) in inputs.iter().zip(&built.reports) {
        eprintln!(
            "{}: scriptlet_missing={} {:?} redirect_missing={} {:?}",
            i.id,
            r.scriptlet_missing,
            r.scriptlet_missing_names,
            r.redirect_missing,
            r.redirect_missing_names
        );
        if r.scriptlet_missing + r.redirect_missing > 0 {
            bad.push(i.id.clone());
        }
    }
    // Engine level: each name really injects / redirects (or is `none`).
    let e = engine();
    let mut rules = String::new();
    let js_names: Vec<&String> = js.keys().filter(|n| !n.is_empty()).collect();
    for (i, n) in js_names.iter().enumerate() {
        rules.push_str(&format!("h{i}.test##+js({n})\n"));
    }
    build_set_checked(
        &[ListInput {
            trusted: true,
            ..input("probe", rules, ListFormat::Abp)
        }],
        None,
        Some(&ks),
    )
    .install_into(&e);
    let mut unexplained: BTreeSet<String> = BTreeSet::new();
    for (i, n) in js_names.iter().enumerate() {
        if e.cosmetic_for(&format!("https://h{i}.test/"))
            .injected_script
            .is_empty()
        {
            unexplained.insert(format!("+js({n}) x{}", js[*n]));
        }
    }
    for (n, c) in &redir {
        if n != "none" && e.redirect_uri(n).is_none() {
            unexplained.insert(format!("redirect={n} x{c}"));
        }
    }
    eprintln!(
        "{} distinct scriptlet names ({} rules), {} distinct redirect names ({} rules)",
        js.len(),
        js.values().sum::<usize>(),
        redir.len(),
        redir.values().sum::<usize>()
    );
    assert!(unexplained.is_empty(), "unexplained: {unexplained:#?}");
    assert!(bad.is_empty(), "lists with missing names: {bad:?}");
}

/// uBO imports only its function scriptlets and the `$redirect` resources its map marks
/// `data: 'text'` as scriptlets; `amazon_apstag`, `chartbeat` and `ampproject_v0` are redirect-only
/// there. They must not inject here (the engine would run any script resource by name), and the
/// report says why.
#[test]
fn resources_ubo_does_not_import_as_scriptlets_do_not_inject() {
    let names = [
        "amazon_apstag",
        "chartbeat",
        "ampproject_v0",
        "google-analytics_analytics",
    ];
    let rules: Vec<String> = names
        .iter()
        .enumerate()
        .map(|(i, n)| format!("h{i}.test##+js({n})"))
        .collect();
    let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
    let (e, r) = built_for(&rules, true);
    // The last one is `data: 'text'` upstream: a scriptlet.
    assert_eq!(r.scriptlet_missing, 3, "{:?}", r.scriptlet_missing_names);
    assert_eq!(r.scriptlet_missing_names, &names[..3]);
    for (i, n) in names.iter().enumerate() {
        let js = e
            .cosmetic_for(&format!("https://h{i}.test/"))
            .injected_script;
        assert_eq!(js.is_empty(), i < 3, "+js({n}): {} bytes", js.len());
    }
    // They still redirect.
    for n in &names[..3] {
        assert!(e.redirect_uri(&format!("{n}.js")).is_some(), "{n}");
    }
}

/// `requiresTrust` in uBO's map (`google-ima-dai`) and the `trusted-*` function scriptlets inject
/// from a trusted list only; the same resource still serves as `$redirect` from any list.
#[test]
fn requires_trust_names_wait_for_a_trusted_list_and_still_redirect() {
    let rules = [
        "h0.test##+js(google-ima-dai)",
        "h1.test##+js(trusted-set-cookie, a, b)",
        "h2.test##+js(google-ima)",
        "||ima.test/dai.js$script,redirect=google-ima3-dai",
    ];
    for (trusted, injects) in [(false, false), (true, true)] {
        let (e, r) = built_for(&rules, trusted);
        assert_eq!(r.scriptlet_missing, 0);
        assert_eq!(
            r.scriptlet_needs_trust,
            if trusted { 0 } else { 2 },
            "{:?}",
            r.scriptlet_needs_trust_names
        );
        for i in [0, 1] {
            let js = e
                .cosmetic_for(&format!("https://h{i}.test/"))
                .injected_script;
            assert_eq!(!js.is_empty(), injects, "trusted={trusted} h{i}");
        }
        // A scriptlet that needs no trust runs from any list.
        assert!(!e
            .cosmetic_for("https://h2.test/")
            .injected_script
            .is_empty());
        let v = e.check("https://ima.test/dai.js", "https://site.test/", "script");
        let res = v.redirect_resource().expect("redirect resource");
        assert!(
            String::from_utf8_lossy(&res.body).contains("google"),
            "trusted={trusted}"
        );
    }
}

/// The policy is the one predicate: for every `.js` name of the library, the engine injects
/// exactly when the policy lets the (trusted) list run it.
#[test]
fn the_policy_and_the_engine_agree_on_every_library_name() {
    let lib = library();
    let policy = ScriptletPolicy::from_resources(&lib);
    let mut ids: Vec<String> = lib
        .iter()
        .flat_map(|r| std::iter::once(&r.name).chain(&r.aliases))
        .filter(|n| n.ends_with(".js") && !n.starts_with("argus-flag:"))
        .map(|n| n.trim_end_matches(".js").to_string())
        .collect();
    ids.sort();
    ids.dedup();
    let rules: Vec<String> = ids
        .iter()
        .enumerate()
        .map(|(i, n)| format!("h{i}.test##+js({n})"))
        .collect();
    let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
    let (e, r) = built_for(&rules, true);
    let mut disagree = Vec::new();
    for (i, n) in ids.iter().enumerate() {
        let injects = !e
            .cosmetic_for(&format!("https://h{i}.test/"))
            .injected_script
            .is_empty();
        let runs = policy.verdict(n, true) == filter_engine::ScriptletVerdict::Runs;
        if injects != runs {
            disagree.push(format!("{n}: injects={injects} policy runs={runs}"));
        }
    }
    assert!(disagree.is_empty(), "{disagree:#?}");
    let unsupported = ids
        .iter()
        .filter(|n| policy.verdict(n, true) != filter_engine::ScriptletVerdict::Runs)
        .count();
    assert_eq!(r.scriptlet_missing, unsupported, "report");
}
