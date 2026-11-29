//! AdGuard scriptlets: conversion of AdGuard Scriptlets' `dist/scriptlets.corelibs.json` into
//! function resources, and the name table that routes AdGuard's scriptlet names.
//!
//! The corelibs file lists one entry per scriptlet: every name it answers to (`names[0]` is the
//! canonical one) and a self-contained function `function X(source, args) { ... }`. AdGuard's own
//! injector calls it as `X(source, args)` with `source = {name, args, engine, version, verbose,
//! uniqueId}` (`src/helpers/injector.ts`: `addCall` / `passSourceAndProps`); the function guards
//! itself against running twice for one `uniqueId + name + args` per window.
//!
//! Entries whose canonical name Argus already aliases to a uBO scriptlet (the endorsed table in
//! `formats::ext`) keep using the uBO code. The others become function resources named
//! `ag:<canonical>.js`, wrapped so adblock-rust can call them with the rule's arguments:
//!
//! ```js
//! function argusAg_name() {
//!     const args = Array.prototype.slice.call(arguments);
//!     function X(source, args) { /* AdGuard's code, unchanged */ }
//!     X({ name: "name", args, engine: "corelibs", version: "2.6.0", verbose: false,
//!         uniqueId: "argus" }, args);
//! }
//! ```
//!
//! The corelibs file is untrusted data: it is only parsed as JSON, never run here; every
//! resource passes [`crate::validate_resources`] like any other library.

use std::collections::HashMap;
use std::sync::OnceLock;

use adblock::resources::{MimeType, PermissionMask, Resource, ResourceType};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::scriptlet_resources::{validate_resources, DroppedResource, TRUSTED_PERMISSION};

/// Prefix of the resource names (`ag:<name>.js`) and of the `+js()` name a rule is rewritten to.
pub const AG_PREFIX: &str = "ag:";

#[derive(Deserialize)]
struct CoreLibs {
    version: String,
    scriptlets: Vec<CoreEntry>,
}

#[derive(Deserialize)]
struct CoreEntry {
    names: Vec<String>,
    scriptlet: String,
}

/// The bundled snapshot (`resources/adguard-scriptlets.json`).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct AdguardSnapshot {
    /// `@adguard/scriptlets` version the file came from.
    pub version: String,
    /// Upstream repository commit of that release.
    pub commit: String,
    /// Every scriptlet AdGuard documents: canonical name first, then all its aliases.
    pub names: Vec<Vec<String>>,
    /// Function resources (`ag:<canonical>.js`) for the entries uBO has no endorsed equivalent of.
    pub resources: Vec<Resource>,
}

/// Result of [`convert_adguard_scriptlets`].
#[derive(Default)]
pub struct AdguardConversion {
    pub snapshot: AdguardSnapshot,
    pub dropped: Vec<DroppedResource>,
}

/// The function name at the start of `src` (`function Name(`).
fn leading_function_name(src: &str) -> Option<&str> {
    let rest = src.trim_start().strip_prefix("function")?;
    let rest = rest.trim_start();
    let end = rest.find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))?;
    let (name, tail) = rest.split_at(end);
    (!name.is_empty() && tail.trim_start().starts_with('(')).then_some(name)
}

fn wrapper_ident(canonical: &str) -> String {
    let mut s = String::from("argusAg_");
    s.extend(
        canonical
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }),
    );
    s
}

/// The callable resource text for one AdGuard function.
fn wrap(canonical: &str, version: &str, func: &str, fname: &str) -> String {
    let q = |s: &str| serde_json::to_string(s).unwrap_or_default();
    format!(
        "function {id}() {{\n\
         const args = Array.prototype.slice.call(arguments);\n\
         {func}\n\
         {fname}({{ name: {name}, args: args, engine: \"corelibs\", version: {ver}, verbose: false, \
         uniqueId: \"argus\" }}, args);\n}}",
        id = wrapper_ident(canonical),
        name = q(canonical),
        ver = q(version),
    )
}

/// Convert AdGuard's `scriptlets.corelibs.json`. `endorsed` says whether a canonical name already
/// has a uBO scriptlet (those entries keep their names but get no resource of their own).
pub fn convert_adguard_scriptlets(
    corelibs_json: &str,
    commit: &str,
    endorsed: impl Fn(&str) -> bool,
) -> Result<AdguardConversion, String> {
    let lib: CoreLibs =
        serde_json::from_str(corelibs_json).map_err(|e| format!("not a corelibs file: {e}"))?;
    let mut dropped = Vec::new();
    let mut names = Vec::new();
    let mut resources = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for e in lib.scriptlets {
        let Some(canonical) = e.names.first().cloned() else {
            continue;
        };
        if let Some(dup) = e.names.iter().find(|n| !seen.insert((*n).clone())) {
            dropped.push(DroppedResource {
                name: canonical.clone(),
                reason: format!("name `{dup}` is listed twice"),
            });
            continue;
        }
        names.push(e.names.clone());
        if endorsed(&canonical) {
            continue;
        }
        let Some(fname) = leading_function_name(&e.scriptlet) else {
            dropped.push(DroppedResource {
                name: canonical,
                reason: "scriptlet is not a named function".into(),
            });
            continue;
        };
        let text = wrap(&canonical, &lib.version, e.scriptlet.trim(), fname);
        resources.push(Resource {
            name: format!("{AG_PREFIX}{canonical}.js"),
            aliases: vec![],
            kind: ResourceType::Mime(MimeType::ApplicationJavascript),
            content: base64::engine::general_purpose::STANDARD.encode(text),
            dependencies: vec![],
            permission: if canonical.starts_with("trusted-") {
                TRUSTED_PERMISSION
            } else {
                PermissionMask::default()
            },
        });
    }
    let v = validate_resources(resources);
    dropped.extend(v.dropped);
    Ok(AdguardConversion {
        snapshot: AdguardSnapshot {
            version: lib.version,
            commit: commit.to_string(),
            names,
            resources: v.resources,
        },
        dropped,
    })
}

/// JSON text of the snapshot, as written to `resources/adguard-scriptlets.json`.
pub fn adguard_snapshot_to_json(s: &AdguardSnapshot) -> Result<String, serde_json::Error> {
    serde_json::to_string(s)
}

/// The bundled snapshot (empty when the `bundled-ubo-resources` feature is off).
pub fn bundled_adguard_snapshot() -> &'static AdguardSnapshot {
    static S: OnceLock<AdguardSnapshot> = OnceLock::new();
    S.get_or_init(|| {
        let json = crate::bundled::BUNDLED_ADGUARD_JSON;
        if json.is_empty() {
            return AdguardSnapshot::default();
        }
        serde_json::from_str(json).expect("bundled adguard-scriptlets.json is valid")
    })
}

/// Every AdGuard scriptlet name (canonical or alias, as written) -> its canonical name.
pub(crate) fn adguard_canonical(name: &str) -> Option<&'static str> {
    static M: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    M.get_or_init(|| {
        let mut m = HashMap::new();
        for entry in &bundled_adguard_snapshot().names {
            if let Some(c) = entry.first() {
                for n in entry {
                    m.insert(n.as_str(), c.as_str());
                }
            }
        }
        m
    })
    .get(name)
    .copied()
}

/// Names and aliases of uBO's own scriptlets in the bundled snapshot (without `.js`).
pub(crate) fn is_native_ubo_name(bare: &str) -> bool {
    static S: OnceLock<std::collections::HashSet<String>> = OnceLock::new();
    S.get_or_init(|| {
        #[derive(Deserialize)]
        struct R {
            name: String,
            #[serde(default)]
            aliases: Vec<String>,
        }
        let json = crate::bundled::BUNDLED_RESOURCES_JSON;
        let rs: Vec<R> = if json.is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(json).unwrap_or_default()
        };
        rs.into_iter()
            .filter(|r| !r.name.ends_with(".fn"))
            .flat_map(|r| std::iter::once(r.name).chain(r.aliases))
            .map(|n| n.trim_end_matches(".js").to_string())
            .collect()
    })
    .contains(bare)
}

/// The bundled uBO redirect resources plus AdGuard's scriptlet resources: what fills the gaps of
/// any library fetched or cached at runtime. AdGuard's are pinned to the bundled version, so a
/// fetched copy never replaces them (see [`merge_with_bundled_extras`]).
pub fn bundled_extras_json() -> &'static str {
    static J: OnceLock<String> = OnceLock::new();
    J.get_or_init(|| {
        let ag = serde_json::to_string(&bundled_adguard_snapshot().resources).unwrap_or_default();
        crate::merge_resources_json(crate::bundled::BUNDLED_REDIRECTS_JSON, &ag)
            .unwrap_or_else(|_| crate::bundled::BUNDLED_REDIRECTS_JSON.to_string())
    })
}

/// `base` (a uBO library, fetched or cached) with the bundled extras added: gaps are filled from
/// the bundled redirects, and the `ag:` resources always come from the bundled snapshot (any
/// `ag:` entry in `base`, e.g. from an older cache, is dropped), so a refresh can neither lose
/// nor shadow them.
pub fn merge_with_bundled_extras(base: &str) -> Result<String, serde_json::Error> {
    let mut all: Vec<Resource> = serde_json::from_str(base)?;
    all.retain(|r| !r.name.starts_with(AG_PREFIX));
    merge_resources_value(all)
}

fn merge_resources_value(all: Vec<Resource>) -> Result<String, serde_json::Error> {
    let base = serde_json::to_string(&all)?;
    crate::merge_resources_json(&base, bundled_extras_json())
}
