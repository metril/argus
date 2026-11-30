//! uBlock Origin `$redirect` resource library -> adblock-rust [`Resource`]s.
//!
//! uBO ships neutered replacement resources as files under `src/web_accessible_resources/` and a
//! name map (`src/js/redirect-resources.js`: file name, aliases, `requiresTrust`). The map is
//! parsed with a real JavaScript parser (`oxc_parser`), never scanned as text. Every file named
//! by the map becomes a MIME resource (binary ones carry their raw bytes, base64 encoded) under
//! its name and aliases, plus the AdGuard redirect names uBO does not alias itself
//! ([`ADGUARD_REDIRECT_ALIASES`]).
//!
//! GPLv3 content (uBlock Origin): fetched at runtime, with a pinned bundled snapshot (see
//! `docs/LICENSING.md`).

use std::collections::{HashMap, HashSet};

use adblock::resources::{MimeType, PermissionMask, Resource, ResourceType};
use base64::Engine as _;
use oxc_allocator::Allocator;
use oxc_ast::ast::{Argument, Expression, ObjectPropertyKind, Statement};
use oxc_parser::Parser;
use oxc_span::SourceType;

use crate::scriptlet_resources::{validate_resources, DroppedResource, ScriptletConversion};

/// AdGuard redirect names that uBO does not alias itself: `(adguard name, uBO resource name)`.
/// Applied only when the target exists and the name is free.
pub const ADGUARD_REDIRECT_ALIASES: &[(&str, &str)] = &[
    ("1x1-transparent.gif", "1x1.gif"),
    ("2x2-transparent.png", "2x2.png"),
    ("3x2-transparent.png", "3x2.png"),
    ("32x32-transparent.png", "32x32.png"),
    ("amazon-apstag", "amazon_apstag.js"),
    ("chartbeat", "chartbeat.js"),
    ("fingerprintjs2", "fingerprint2.js"),
    ("fingerprintjs3", "fingerprint3.js"),
    ("google-analytics", "google-analytics_analytics.js"),
    ("google-analytics-ga", "google-analytics_ga.js"),
    ("google-ima3", "google-ima.js"),
    (
        "googlesyndication-adsbygoogle",
        "googlesyndication_adsbygoogle.js",
    ),
    ("googletagmanager-gtm", "google-analytics_analytics.js"),
    ("googletagservices-gpt", "googletagservices_gpt.js"),
    ("noeval", "noeval.js"),
    ("noopcss", "noop.css"),
    ("noopframe", "noop.html"),
    ("noopjs", "noop.js"),
    ("noopjson", "noop.json"),
    ("noopmp3-0.1s", "noop-0.1s.mp3"),
    ("noopmp4-1s", "noop-1s.mp4"),
    ("nooptext", "noop.txt"),
    ("noopvast-2.0", "noop-vast2.xml"),
    ("noopvast-3.0", "noop-vast3.xml"),
    ("noopvast-4.0", "noop-vast4.xml"),
    ("noopvmap-1.0", "noop-vmap1.xml"),
    ("prebid-ads", "prebid-ads.js"),
    ("prevent-bab", "nobab2.js"),
    ("prevent-bab2", "nobab2.js"),
    ("prevent-fab-3.2.0", "nofab.js"),
    ("prevent-popads-net", "popads.js"),
    ("scorecardresearch-beacon", "scorecardresearch_beacon.js"),
    ("set-popads-dummy", "popads-dummy.js"),
    ("silent-noeval", "noeval-silent.js"),
];

/// One entry of uBO's redirect map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectEntry {
    /// Resource name, also the file name under `web_accessible_resources/`.
    pub name: String,
    pub aliases: Vec<String>,
    /// uBO marks a few resources as usable by trusted lists only. adblock-rust never serves a
    /// non-default-permission resource as a `$redirect`, so the redirect body is registered with
    /// the default permission (a `$redirect` is not code injection into the page by a list).
    pub requires_trust: bool,
    /// `data: 'text'`: uBO loads the file's text and imports it as a scriptlet too, so `+js(name)`
    /// runs it.
    pub inject: bool,
}

fn str_of(e: &Expression) -> Option<String> {
    match e {
        Expression::StringLiteral(s) => Some(s.value.to_string()),
        _ => None,
    }
}

fn read_entry(e: &Expression) -> Option<RedirectEntry> {
    let Expression::ArrayExpression(pair) = e else {
        return None;
    };
    let name = pair.elements.first()?.as_expression().and_then(str_of)?;
    let Some(Expression::ObjectExpression(o)) = pair.elements.get(1)?.as_expression() else {
        return None;
    };
    let mut entry = RedirectEntry {
        name,
        aliases: vec![],
        requires_trust: false,
        inject: false,
    };
    for p in &o.properties {
        let ObjectPropertyKind::ObjectProperty(p) = p else {
            continue;
        };
        match p.key.static_name().as_deref() {
            Some("alias") => match &p.value {
                Expression::ArrayExpression(a) => entry.aliases.extend(
                    a.elements
                        .iter()
                        .filter_map(|e| e.as_expression().and_then(str_of)),
                ),
                v => entry.aliases.extend(str_of(v)),
            },
            Some("requiresTrust") => {
                if let Expression::BooleanLiteral(b) = &p.value {
                    entry.requires_trust = b.value;
                }
            }
            Some("data") => entry.inject = str_of(&p.value).as_deref() == Some("text"),
            _ => {}
        }
    }
    Some(entry)
}

/// Parse uBO's `redirect-resources.js` (`export default new Map([...])`).
pub fn parse_redirect_map(src: &str) -> Result<Vec<RedirectEntry>, String> {
    let alloc = Allocator::default();
    let ret = Parser::new(&alloc, src, SourceType::mjs()).parse();
    if ret.panicked || !ret.errors.is_empty() {
        let msg = ret.errors.first().map(|e| e.to_string());
        return Err(format!(
            "redirect map has a syntax error: {}",
            msg.unwrap_or_else(|| "parser gave up".into())
        ));
    }
    for st in &ret.program.body {
        let Statement::ExportDefaultDeclaration(d) = st else {
            continue;
        };
        let Some(Expression::NewExpression(n)) = d.declaration.as_expression() else {
            continue;
        };
        let Some(Argument::ArrayExpression(items)) = n.arguments.first() else {
            continue;
        };
        return Ok(items
            .elements
            .iter()
            .filter_map(|e| e.as_expression().and_then(read_entry))
            .collect());
    }
    Err("redirect map: no `export default new Map([...])` found".into())
}

/// MIME type of a resource file, from its extension (`empty` is plain text).
fn mime_of(name: &str) -> MimeType {
    match name.rsplit_once('.').map(|(_, e)| e) {
        Some("js") => MimeType::ApplicationJavascript,
        Some("html") => MimeType::TextHtml,
        Some("css") => MimeType::TextCss,
        Some("json") => MimeType::ApplicationJson,
        Some("xml") => MimeType::TextXml,
        Some("gif") => MimeType::ImageGif,
        Some("png") => MimeType::ImagePng,
        Some("mp3") => MimeType::AudioMp3,
        Some("mp4") => MimeType::VideoMp4,
        _ => MimeType::TextPlain,
    }
}

/// Check a resource file's content against its type: magic bytes for gif / png / mp3 / mp4,
/// well-formed XML for `.xml`, valid UTF-8 for text. (Scripts are parsed by
/// [`validate_resources`] afterwards.)
fn validate_file(name: &str, b: &[u8]) -> Result<(), String> {
    let ext = name.rsplit_once('.').map(|(_, e)| e);
    let ok = match ext {
        Some("gif") => b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a"),
        Some("png") => b.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]),
        Some("mp3") => {
            b.starts_with(b"ID3") || (b.len() > 2 && b[0] == 0xff && b[1] & 0xe0 == 0xe0)
        }
        Some("mp4") => b.len() > 8 && &b[4..8] == b"ftyp",
        Some("xml") => return xml_well_formed(b),
        _ => std::str::from_utf8(b).is_ok(),
    };
    if ok {
        Ok(())
    } else {
        Err("content does not match its file type".into())
    }
}

/// Minimal well-formedness check: tags nest and close, one root element, quoted attributes.
fn xml_well_formed(b: &[u8]) -> Result<(), String> {
    let s = std::str::from_utf8(b).map_err(|_| "XML is not UTF-8".to_string())?;
    let bad = |m: &str| Err(format!("XML not well-formed: {m}"));
    let (mut stack, mut roots, mut rest) = (Vec::<&str>::new(), 0, s);
    while let Some(i) = rest.find('<') {
        if !stack.is_empty() || roots == 0 {
            // text outside the root must be whitespace
            if stack.is_empty() && !rest[..i].trim().is_empty() {
                return bad("text outside the root element");
            }
        }
        rest = &rest[i..];
        if let Some(t) = rest.strip_prefix("<!--") {
            let Some(e) = t.find("-->") else {
                return bad("unterminated comment");
            };
            rest = &t[e + 3..];
            continue;
        }
        let end = if rest.starts_with("<?") {
            rest.find("?>").map(|e| e + 2)
        } else {
            // the first `>` outside quotes
            let mut q = None;
            rest.char_indices().find_map(|(i, c)| match (q, c) {
                (None, '"' | '\'') => {
                    q = Some(c);
                    None
                }
                (Some(x), c) if c == x => {
                    q = None;
                    None
                }
                (None, '>') => Some(i + 1),
                _ => None,
            })
        };
        let Some(end) = end else {
            return bad("unterminated tag");
        };
        let tag = &rest[..end];
        rest = &rest[end..];
        if tag.starts_with("<?") || tag.starts_with("<!") {
            continue;
        }
        let inner = tag[1..tag.len() - 1].trim_end_matches('/');
        let name = |t: &'_ str| t.split_whitespace().next().unwrap_or("").to_string();
        if let Some(close) = inner.strip_prefix('/') {
            match stack.pop() {
                Some(open) if open == name(close) => {}
                _ => return bad("mismatched closing tag"),
            }
        } else {
            let n = name(inner);
            if n.is_empty() {
                return bad("empty tag name");
            }
            if stack.is_empty() {
                roots += 1;
                if roots > 1 {
                    return bad("more than one root element");
                }
            }
            if !tag.ends_with("/>") {
                // leak-free: names live as long as `s`
                let start = s.len() - rest.len() - tag.len() + 1;
                let st = &s[start..start + n.len()];
                stack.push(st);
            }
        }
    }
    if !stack.is_empty() || roots != 1 || !rest.trim().is_empty() {
        return bad("unclosed or missing root element");
    }
    Ok(())
}

/// Convert uBO's redirect map plus the files (`name -> bytes`) it names into validated
/// resources. A listed file that is missing, or a script that does not parse, is dropped with a
/// reason; nothing aborts the conversion.
pub fn convert_ubo_redirects(
    map_js: &str,
    files: &HashMap<String, Vec<u8>>,
) -> Result<ScriptletConversion, String> {
    let entries = parse_redirect_map(map_js)?;
    let mut dropped: Vec<DroppedResource> = Vec::new();
    let mut resources: Vec<Resource> = Vec::new();
    let mut taken: HashSet<String> = HashSet::new();
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    for e in &entries {
        let Some(bytes) = files.get(&e.name) else {
            dropped.push(DroppedResource {
                name: e.name.clone(),
                reason: "resource file not found".into(),
            });
            continue;
        };
        if let Err(reason) = validate_file(&e.name, bytes) {
            dropped.push(DroppedResource {
                name: e.name.clone(),
                reason,
            });
            continue;
        }
        let ids: Vec<&String> = std::iter::once(&e.name).chain(&e.aliases).collect();
        if let Some(dup) = ids.iter().find(|i| taken.contains(i.as_str())) {
            dropped.push(DroppedResource {
                name: e.name.clone(),
                reason: format!("name `{dup}` already registered"),
            });
            continue;
        }
        taken.extend(ids.into_iter().cloned());
        by_name.insert(&e.name, resources.len());
        let mut aliases = e.aliases.clone();
        aliases.extend(flag_aliases(&e.name, e.inject, e.requires_trust));
        resources.push(Resource {
            name: e.name.clone(),
            aliases,
            kind: ResourceType::Mime(mime_of(&e.name)),
            content: base64::engine::general_purpose::STANDARD.encode(bytes),
            dependencies: vec![],
            permission: PermissionMask::default(),
        });
    }
    for (ag, target) in ADGUARD_REDIRECT_ALIASES {
        if let Some(&i) = by_name.get(target) {
            if taken.insert((*ag).to_string()) {
                resources[i].aliases.push((*ag).to_string());
            }
        }
    }
    add_abp_resource_aliases(&mut resources);
    let v = validate_resources(resources);
    dropped.extend(v.dropped);
    Ok(ScriptletConversion {
        resources: v.resources,
        dropped,
    })
}

/// One entry of AdGuard Scriptlets' `dist/redirects.json`.
#[derive(Debug, serde::Deserialize)]
struct AdguardEntry {
    title: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default, rename = "isBlocking")]
    is_blocking: bool,
    #[serde(rename = "contentType")]
    content_type: String,
    content: String,
}

/// File extension for a redirect's content type (`image/gif;base64` -> `gif`).
fn ext_of_content_type(ct: &str) -> &'static str {
    match ct.split(';').next().unwrap_or("").trim() {
        "image/gif" => "gif",
        "image/png" => "png",
        "audio/mp3" | "audio/mpeg" => "mp3",
        "video/mp4" => "mp4",
        "text/xml" | "application/xml" => "xml",
        "text/html" => "html",
        "text/css" => "css",
        "application/javascript" | "text/javascript" => "js",
        "application/json" => "json",
        _ => "txt",
    }
}

/// Convert AdGuard Scriptlets' `dist/redirects.json` into validated resources, for the names
/// uBO's library lacks. `taken` holds every name and alias already registered (uBO's resources
/// and AdGuard-name aliases): an entry whose title is taken is skipped (uBO's resource is used),
/// and only the free aliases of the others are registered. Content gets the same type and
/// script validation as uBO's files; blocking-page redirects (`isBlocking`) are not `$redirect`
/// bodies and are skipped.
pub fn convert_adguard_redirects(
    json: &str,
    taken: &HashSet<String>,
) -> Result<ScriptletConversion, String> {
    let entries: Vec<AdguardEntry> = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let mut taken = taken.clone();
    let (mut dropped, mut resources) = (Vec::new(), Vec::new());
    for e in entries {
        if e.is_blocking || taken.contains(&e.title) {
            continue;
        }
        let file = format!("{}.{}", e.title, ext_of_content_type(&e.content_type));
        let bytes = if e.content_type.contains(";base64") {
            match base64::engine::general_purpose::STANDARD.decode(e.content.trim()) {
                Ok(b) => b,
                Err(_) => {
                    dropped.push(DroppedResource {
                        name: e.title,
                        reason: "content is not valid base64".into(),
                    });
                    continue;
                }
            }
        } else {
            e.content.clone().into_bytes()
        };
        if let Err(reason) = validate_file(&file, &bytes) {
            dropped.push(DroppedResource {
                name: e.title,
                reason,
            });
            continue;
        }
        let aliases: Vec<String> = e
            .aliases
            .into_iter()
            .filter(|a| taken.insert(a.clone()))
            .collect();
        taken.insert(e.title.clone());
        resources.push(Resource {
            name: e.title,
            aliases,
            kind: ResourceType::Mime(mime_of(&file)),
            content: base64::engine::general_purpose::STANDARD.encode(&bytes),
            dependencies: vec![],
            permission: PermissionMask::default(),
        });
    }
    let v = validate_resources(resources);
    dropped.extend(v.dropped);
    Ok(ScriptletConversion {
        resources: v.resources,
        dropped,
    })
}

/// [`convert_adguard_redirects`] against a resources JSON array (`base`, e.g. the converted uBO
/// redirects): returns `base` extended with AdGuard's additional resources.
pub fn with_adguard_redirects(
    base: &str,
    adguard_json: &str,
) -> Result<(String, Vec<DroppedResource>), String> {
    let mut all: Vec<Resource> = serde_json::from_str(base).map_err(|e| e.to_string())?;
    let taken: HashSet<String> = all
        .iter()
        .flat_map(|r| std::iter::once(&r.name).chain(&r.aliases).cloned())
        .collect();
    let c = convert_adguard_redirects(adguard_json, &taken)?;
    all.extend(c.resources);
    let json = serde_json::to_string(&all).map_err(|e| e.to_string())?;
    Ok((json, c.dropped))
}

/// Names of the files a redirect map needs fetched.
pub fn redirect_file_names(map_js: &str) -> Result<Vec<String>, String> {
    Ok(parse_redirect_map(map_js)?
        .into_iter()
        .map(|e| e.name)
        .collect())
}

/// Convert to the JSON array [`crate::SharedEngine::set_resources_from_json`] expects.
pub fn ubo_redirects_to_json(
    map_js: &str,
    files: &HashMap<String, Vec<u8>>,
) -> Result<(String, Vec<DroppedResource>), String> {
    let c = convert_ubo_redirects(map_js, files)?;
    let json = serde_json::to_string(&c.resources).map_err(|e| e.to_string())?;
    Ok((json, c.dropped))
}

/// Append the resources of `extra` (a JSON array) that do not collide, by name or alias, with
/// one in `base`. The base wins; used to fill gaps with the bundled snapshot.
pub fn merge_resources_json(base: &str, extra: &str) -> Result<String, serde_json::Error> {
    let mut all: Vec<Resource> = serde_json::from_str(base)?;
    if extra.trim().is_empty() {
        add_abp_resource_aliases(&mut all);
        return serde_json::to_string(&all);
    }
    let more: Vec<Resource> = serde_json::from_str(extra)?;
    let mut taken: HashSet<String> = all
        .iter()
        .flat_map(|r| std::iter::once(&r.name).chain(&r.aliases).cloned())
        .collect();
    for r in more {
        let ids: Vec<&String> = std::iter::once(&r.name).chain(&r.aliases).collect();
        if ids.iter().any(|i| taken.contains(i.as_str())) {
            continue;
        }
        taken.extend(ids.into_iter().cloned());
        all.push(r);
    }
    add_abp_resource_aliases(&mut all);
    serde_json::to_string(&all)
}

/// Adblock Plus names a resource `abp-resource:<name>` (`$rewrite=abp-resource:blank-js`); uBO
/// lists those spellings as aliases of its own resources (`noop.js` is `abp-resource:blank-js`,
/// `noop-1s.mp4` is `abp-resource:blank-mp4`, ...). The list converters read `rewrite=` as
/// `redirect=` and drop the prefix (also `$rewrite` in extended rules), so the bare name must
/// resolve too: each free `<name>` of a `abp-resource:<name>` alias is registered next to it.
/// Derived from the library's own aliases, so a refreshed library keeps it. Idempotent.
pub(crate) fn add_abp_resource_aliases(all: &mut [Resource]) {
    let mut taken: HashSet<String> = all
        .iter()
        .flat_map(|r| std::iter::once(&r.name).chain(&r.aliases).cloned())
        .collect();
    for r in all.iter_mut() {
        let mut out = Vec::with_capacity(r.aliases.len());
        for a in std::mem::take(&mut r.aliases) {
            let bare = a.strip_prefix(ABP_RESOURCE_PREFIX).map(str::to_string);
            out.push(a);
            if let Some(b) = bare.filter(|b| !b.is_empty() && taken.insert(b.clone())) {
                out.push(b);
            }
        }
        r.aliases = out;
    }
}

/// Prefix of Adblock Plus resource names.
const ABP_RESOURCE_PREFIX: &str = "abp-resource:";

/// uBO's reserved redirect value: `$redirect=none` (or `redirect-rule=none`) names no resource;
/// with a priority it overrules the lower-priority redirects of other rules, and the request is
/// then blocked, or let through for `redirect-rule`, without a redirect. The engine resolves it
/// to "no resource" on its own, which is exactly that.
pub const REDIRECT_NONE: &str = "none";

/// Does this body look like a scriptlet (`function name(...) {...}`, the form adblock-rust
/// invokes with `+js(...)` arguments) rather than a redirect resource?
pub fn looks_like_scriptlet(body: &[u8]) -> bool {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^function\s+[^\(\)\{\}\s]+\s*\(").expect("static regex")
    });
    RE.is_match(&String::from_utf8_lossy(&body[..body.len().min(256)]))
}

/// Scriptlets (and their helpers) share the resource store with redirect resources, and a
/// `$redirect=` would resolve a scriptlet alias (e.g. `nobab.js`) to the scriptlet's source.
fn is_scriptlet(r: &Resource) -> bool {
    match &r.kind {
        ResourceType::Template | ResourceType::Mime(MimeType::FnJavascript) => true,
        ResourceType::Mime(MimeType::ApplicationJavascript) => {
            !r.dependencies.is_empty()
                || base64::engine::general_purpose::STANDARD
                    .decode(&r.content)
                    .is_ok_and(|b| looks_like_scriptlet(&b))
        }
        _ => false,
    }
}

/// Every name and alias a `$redirect=` can really be served from: the redirect resources of the
/// library plus the built-in set. Scriptlets and non-default-permission resources are not
/// redirects (adblock-rust refuses the latter).
pub fn known_redirect_names(resources: &[Resource]) -> HashSet<String> {
    let builtin = crate::redirect_resources::builtin_redirect_resources();
    resources
        .iter()
        .filter(|r| !is_scriptlet(r) && r.permission.to_bits() == 0)
        .chain(&builtin)
        .flat_map(|r| std::iter::once(r.name.clone()).chain(r.aliases.iter().cloned()))
        .filter(|n| !n.starts_with(FLAG_PREFIX))
        .chain(std::iter::once(REDIRECT_NONE.to_string()))
        .collect()
}

/// Marks on a library resource that the resource's own `Resource` fields cannot carry, written as
/// reserved aliases (`argus-flag:<kind>:<name>`, unique per resource so no merge sees a clash;
/// never a redirect or scriptlet name). They are read from uBO's redirect map when the library is
/// converted, so a refreshed library brings its own.
const FLAG_PREFIX: &str = "argus-flag:";
const FLAG_SCRIPTLET: &str = "argus-flag:scriptlet:";
const FLAG_TRUST: &str = "argus-flag:trust:";

fn flag_aliases(name: &str, inject: bool, trust: bool) -> Vec<String> {
    let mut v = Vec::new();
    if inject {
        v.push(format!("{FLAG_SCRIPTLET}{name}"));
    }
    if trust {
        v.push(format!("{FLAG_TRUST}{name}"));
    }
    v
}

fn has_flag(r: &Resource, prefix: &str) -> bool {
    r.aliases.iter().any(|a| a.starts_with(prefix))
}

/// A resource of the library with the reserved marks left off its aliases: what the engine is
/// given, so a mark is never a name `+js()` or `$redirect=` can resolve.
pub(crate) fn without_flags(resources: &[Resource]) -> Vec<Resource> {
    resources
        .iter()
        .map(|r| {
            let mut r = r.clone();
            r.aliases.retain(|a| !a.starts_with(FLAG_PREFIX));
            r
        })
        .collect()
}

fn bundled_library() -> Vec<Resource> {
    serde_json::from_str(crate::bundled::BUNDLED_REDIRECTS_JSON).unwrap_or_default()
}

/// Trust fails closed. Marks are inherited per resource and per kind: a resource that lacks a mark
/// the bundled uBO map holds for the same name gets it (a library converted before the marks
/// existed, a refreshed map or a custom `.json` that dropped some). So a library can never make a
/// resource the bundled map marks `requiresTrust` runnable from an untrusted list by leaving the
/// mark out.
pub(crate) fn inherit_flags(all: &mut [Resource]) {
    let bundled = bundled_library();
    for r in all.iter_mut() {
        // Whichever bundled resource shares a name or alias with this one marks it.
        let matches: Vec<&Resource> = bundled.iter().filter(|b| shares_id(b, r)).collect();
        for kind in [FLAG_SCRIPTLET, FLAG_TRUST] {
            if has_flag(r, kind) {
                continue;
            }
            let marks: Vec<String> = matches
                .iter()
                .flat_map(|b| b.aliases.iter())
                .filter(|a| a.starts_with(kind))
                .cloned()
                .collect();
            r.aliases.extend(marks);
        }
    }
}

/// Do `a` and `b` have a name or alias (not a mark) in common? A library can reach a resource under
/// any of its ids, so the bundled map's marks follow all of them.
fn shares_id(a: &Resource, b: &Resource) -> bool {
    let ids = |r: &Resource| -> HashSet<String> {
        std::iter::once(&r.name)
            .chain(&r.aliases)
            .filter(|i| !i.starts_with(FLAG_PREFIX))
            .cloned()
            .collect()
    };
    !ids(a).is_disjoint(&ids(b))
}

/// A library nobody converted from uBO's map (a ready `.json` the user points the resource source
/// at) is not an authority on which resources run as scriptlets: the scriptlet mark is kept only
/// where the bundled uBO map holds it for a resource sharing a name or alias, and is removed elsewhere (so it cannot
/// turn a JavaScript resource into an injectable scriptlet). The trust mark is never removed.
///
/// Authoritative sources: the bundled uBO snapshot (pinned, reviewed) and the library the
/// converter builds from the configured upstream's own map (the marks come from that map, not
/// from library text). This is for everything else.
pub fn restrict_library_flags(json: &str) -> Result<String, serde_json::Error> {
    let mut all: Vec<Resource> = serde_json::from_str(json)?;
    let bundled = bundled_library();
    for r in all.iter_mut() {
        let granted = bundled
            .iter()
            .any(|b| has_flag(b, FLAG_SCRIPTLET) && shares_id(b, r));
        if !granted {
            r.aliases.retain(|a| !a.starts_with(FLAG_SCRIPTLET));
        }
    }
    serde_json::to_string(&all)
}

/// What a `##+js(name)` rule can do, decided once for the build report and the rule itself (the
/// compiler drops what this refuses, so nothing else injects). It follows uBO: the function
/// scriptlets run, and so does each `$redirect` resource uBO imports as a scriptlet (its map's
/// `data: 'text'`: `+js(nofab)`, `+js(noeval)`, `+js(popads.net)`, `+js(fingerprint2)`,
/// `+js(google-ima)`); any other resource is not a scriptlet. Names that need `requiresTrust`
/// (the function scriptlets with the trust permission, and map entries with `requiresTrust`) run
/// from trusted lists only.
#[derive(Debug, Clone, Default)]
pub struct ScriptletPolicy {
    injectable: HashSet<String>,
    trusted_only: HashSet<String>,
}

/// The outcome of [`ScriptletPolicy::verdict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptletVerdict {
    Runs,
    /// The library has no such scriptlet, or uBO does not run that resource as one.
    Unsupported,
    /// Needs a trusted list, and the rule's list is not.
    NeedsTrust,
}

impl ScriptletPolicy {
    /// The policy of a library. A name is `<id>` without `.js` for each id (name or alias) ending in
    /// `.js`, as the engine resolves `+js(name)` by appending it.
    pub fn from_resources(resources: &[Resource]) -> Self {
        let mut p = Self::default();
        for r in resources {
            let function = is_scriptlet(r) && r.kind.supports_scriptlet_injection();
            let text =
                !function && r.kind.supports_scriptlet_injection() && has_flag(r, FLAG_SCRIPTLET);
            if !function && !text {
                continue;
            }
            let trust = r.permission.to_bits() != 0 || has_flag(r, FLAG_TRUST);
            // The marks are not names: `argus-flag:scriptlet:x.js` is never a scriptlet.
            for id in std::iter::once(&r.name)
                .chain(&r.aliases)
                .filter(|id| !id.starts_with(FLAG_PREFIX))
            {
                let Some(bare) = id.strip_suffix(".js") else {
                    continue;
                };
                p.injectable.insert(bare.to_string());
                if trust {
                    p.trusted_only.insert(bare.to_string());
                }
            }
        }
        p
    }

    /// Verdict for a rule naming `name` (with or without `.js`) in a list that is `trusted` or not.
    pub fn verdict(&self, name: &str, trusted: bool) -> ScriptletVerdict {
        let bare = name.trim_end_matches(".js");
        if !self.injectable.contains(bare) {
            ScriptletVerdict::Unsupported
        } else if !trusted && self.trusted_only.contains(bare) {
            ScriptletVerdict::NeedsTrust
        } else {
            ScriptletVerdict::Runs
        }
    }

    /// A fingerprint (SHA-256, so stable across Rust releases: it is part of the persisted engine key) of
    /// what the policy lets lists run and which names need trust: a list engine
    /// built under one policy is stale under another (the compiler drops what the policy refuses).
    pub fn digest(&self) -> u64 {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for set in [&self.injectable, &self.trusted_only] {
            let mut v: Vec<&String> = set.iter().collect();
            v.sort();
            for n in v {
                h.update(n.as_bytes());
                h.update([0]);
            }
            h.update([1]);
        }
        let d = h.finalize();
        u64::from_be_bytes(d[..8].try_into().expect("sha256 has 32 bytes"))
    }

    /// Every name the policy lets some list run.
    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.injectable.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_parses_names_aliases_and_trust() {
        let m = parse_redirect_map(
            "export default new Map([['a.js',{alias:['x','y'],data:'text'}],['b.gif',{alias:'z',requiresTrust:true}],['c',{}]]);",
        )
        .unwrap();
        assert_eq!(m.len(), 3);
        assert_eq!(m[0].aliases, ["x", "y"]);
        assert_eq!(m[1].aliases, ["z"]);
        assert!(m[1].requires_trust && !m[0].requires_trust);
        assert!(parse_redirect_map("export default 1;").is_err());
    }

    #[test]
    fn files_are_validated_against_their_type() {
        for (n, b, ok) in [
            ("a.gif", &b"GIF89a.."[..], true),
            ("a.gif", b"nope", false),
            ("a.png", b"\x89PNG\r\n\x1a\n", true),
            ("a.png", b"GIF89a", false),
            ("a.mp3", b"\xff\xfb\x90", true),
            ("a.mp3", b"text", false),
            ("a.mp4", b"\0\0\0\x18ftypmp42", true),
            ("a.mp4", b"abc", false),
            ("a.xml", b"<VAST version=\"2.0\"></VAST>", true),
            (
                "a.xml",
                b"<vmap:VMAP xmlns:vmap=\"u\" version=\"1.0\"/>",
                true,
            ),
            ("a.xml", b"<VAST><x></VAST>", false),
            ("a.xml", b"<a></a><b/>", false),
            ("a.xml", b"<a>", false),
            ("a.xml", b"", false),
        ] {
            assert_eq!(validate_file(n, b).is_ok(), ok, "{n} {b:?}");
        }
    }

    #[test]
    fn invalid_file_is_dropped_not_served() {
        let map = "export default new Map([['1x1.gif',{}],['noop.js',{}]]);";
        let files = HashMap::from([
            ("1x1.gif".to_string(), b"junk".to_vec()),
            ("noop.js".to_string(), b"(function(){".to_vec()),
        ]);
        let c = convert_ubo_redirects(map, &files).unwrap();
        assert!(c.resources.is_empty());
        assert_eq!(c.dropped.len(), 2);
    }

    #[test]
    fn trusted_redirects_use_the_default_permission_so_they_can_be_served() {
        let map = "export default new Map([['x.js',{requiresTrust:true}]]);";
        let files = HashMap::from([("x.js".to_string(), b"var a;".to_vec())]);
        let c = convert_ubo_redirects(map, &files).unwrap();
        assert!(c.resources[0].permission.to_bits() == 0);
        assert!(known_redirect_names(&c.resources).contains("x.js"));
    }

    #[test]
    fn scriptlets_are_not_redirects() {
        let sc = Resource {
            name: "prevent-bab.js".into(),
            aliases: vec!["nobab.js".into()],
            kind: ResourceType::Mime(MimeType::ApplicationJavascript),
            content: base64::engine::general_purpose::STANDARD.encode("function preventBab() {}"),
            dependencies: vec![],
            permission: PermissionMask::default(),
        };
        let k = known_redirect_names(&[sc]);
        assert!(!k.contains("nobab.js") && !k.contains("prevent-bab.js"));
        assert!(
            looks_like_scriptlet(b"function f(a) {}") && !looks_like_scriptlet(b"(function(){})()")
        );
    }

    #[test]
    fn missing_file_is_dropped_and_adguard_names_are_added() {
        let map = "export default new Map([['noop.js',{}],['gone.js',{}]]);";
        let files = HashMap::from([("noop.js".to_string(), b"(function(){})();".to_vec())]);
        let c = convert_ubo_redirects(map, &files).unwrap();
        assert_eq!(c.resources.len(), 1);
        assert_eq!(c.dropped.len(), 1);
        assert!(c.resources[0].aliases.contains(&"noopjs".to_string()));
    }

    #[test]
    fn adguard_only_names_are_added_with_the_same_validation() {
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let ag = serde_json::json!([
            {"title":"noopjs","aliases":["x"],"isBlocking":false,"contentType":"application/javascript;base64","content":b64("(function(){})()")},
            {"title":"metrika-yandex-tag","aliases":["ym","x"],"isBlocking":false,"contentType":"application/javascript;base64","content":b64("!function(s){window.ym=1}({},[])")},
            {"title":"broken","aliases":[],"isBlocking":false,"contentType":"application/javascript;base64","content":b64("(function(){")},
            {"title":"bad.gif","aliases":[],"isBlocking":false,"contentType":"image/gif;base64","content":b64("junk")},
            {"title":"page","aliases":[],"isBlocking":true,"contentType":"text/html;base64","content":b64("<p>")},
        ])
        .to_string();
        let taken = HashSet::from(["noopjs".to_string()]);
        let c = convert_adguard_redirects(&ag, &taken).unwrap();
        let names: Vec<_> = c.resources.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["metrika-yandex-tag"], "uBO's noopjs wins");
        assert_eq!(c.resources[0].aliases, ["ym", "x"]);
        let mut d: Vec<_> = c.dropped.iter().map(|d| d.name.as_str()).collect();
        d.sort();
        assert_eq!(d, ["bad.gif", "broken"]);
        assert!(known_redirect_names(&c.resources).contains("ym"));
        // A taken alias is not registered twice.
        let taken = HashSet::from(["x".to_string()]);
        let c = convert_adguard_redirects(&ag, &taken).unwrap();
        assert_eq!(c.resources[1].aliases, ["ym"]);
    }

    fn plain(n: &str, aliases: &[&str], mime: ResourceType, body: &str) -> Resource {
        Resource {
            name: n.into(),
            aliases: aliases.iter().map(|a| a.to_string()).collect(),
            kind: mime,
            content: base64::engine::general_purpose::STANDARD.encode(body),
            dependencies: vec![],
            permission: PermissionMask::default(),
        }
    }

    #[test]
    fn abp_resource_aliases_get_a_bare_twin_once_and_never_clobber() {
        let js = || ResourceType::Mime(MimeType::ApplicationJavascript);
        let mut all = vec![
            plain("noop.js", &["noopjs", "abp-resource:blank-js"], js(), "x"),
            plain(
                "other.js",
                &["abp-resource:blank-other", "taken"],
                js(),
                "x",
            ),
            plain("blank-other", &[], js(), "x"),
        ];
        add_abp_resource_aliases(&mut all);
        assert_eq!(
            all[0].aliases,
            ["noopjs", "abp-resource:blank-js", "blank-js"]
        );
        // `blank-other` is another resource's name: left alone.
        assert_eq!(all[1].aliases, ["abp-resource:blank-other", "taken"]);
        let once = serde_json::to_string(&all).unwrap();
        add_abp_resource_aliases(&mut all);
        assert_eq!(serde_json::to_string(&all).unwrap(), once, "idempotent");
        assert!(known_redirect_names(&all).contains("blank-js"));
    }

    #[test]
    fn conversion_and_merge_register_the_bare_abp_names() {
        let map =
            "export default new Map([['noop.js',{alias:['noopjs','abp-resource:blank-js']}]]);";
        let files = HashMap::from([("noop.js".to_string(), b"(function(){})();".to_vec())]);
        let c = convert_ubo_redirects(map, &files).unwrap();
        assert!(c.resources[0].aliases.contains(&"blank-js".to_string()));
        // A library converted before this existed gets them when it is merged.
        let old = r#"[{"name":"noop-1s.mp4","aliases":["abp-resource:blank-mp4"],"kind":{"mime":"video/mp4"},"content":""}]"#;
        let m: Vec<Resource> =
            serde_json::from_str(&merge_resources_json(old, "").unwrap()).unwrap();
        assert!(m[0].aliases.contains(&"blank-mp4".to_string()));
    }

    #[test]
    fn none_is_a_known_redirect_and_flags_are_not_names() {
        let map =
            "export default new Map([['nofab.js',{alias:'fuckadblock.js-3.2.0',data:'text'}]]);";
        let files = HashMap::from([("nofab.js".to_string(), b"window.F = 1;".to_vec())]);
        let c = convert_ubo_redirects(map, &files).unwrap();
        let k = known_redirect_names(&c.resources);
        assert!(k.contains("none") && k.contains("nofab.js"));
        assert!(!k.iter().any(|n| n.starts_with("argus-flag:")), "{k:?}");
    }

    #[test]
    fn the_map_decides_which_redirect_resources_are_scriptlets_and_which_need_trust() {
        let map = "export default new Map([\
            ['nofab.js',{data:'text'}],\
            ['plain.js',{}],\
            ['dai.js',{data:'text',requiresTrust:true}],\
            ['noop.css',{data:'text'}]]);";
        let b = |s: &str| s.as_bytes().to_vec();
        let files = HashMap::from([
            ("nofab.js".to_string(), b("window.F = 1;")),
            ("plain.js".to_string(), b("window.P = 1;")),
            ("dai.js".to_string(), b("window.D = 1;")),
            ("noop.css".to_string(), b("")),
        ]);
        let c = convert_ubo_redirects(map, &files).unwrap();
        let p = ScriptletPolicy::from_resources(&c.resources);
        use ScriptletVerdict::*;
        assert_eq!(p.verdict("nofab", false), Runs);
        assert_eq!(p.verdict("nofab.js", false), Runs);
        // uBO imports only `data: 'text'` resources as scriptlets.
        assert_eq!(p.verdict("plain", true), Unsupported);
        assert_eq!(p.verdict("no-such", true), Unsupported);
        assert_eq!(p.verdict("dai", false), NeedsTrust);
        assert_eq!(p.verdict("dai", true), Runs);
        // A stylesheet cannot be injected as a script.
        assert_eq!(p.verdict("noop", true), Unsupported);
        // The redirect use of the same resources is untouched.
        let k = known_redirect_names(&c.resources);
        assert!(k.contains("dai.js") && k.contains("plain.js") && k.contains("nofab.js"));
        assert_eq!(c.resources[2].permission.to_bits(), 0);
    }

    #[test]
    fn function_scriptlets_follow_their_permission_and_helpers_are_not_scriptlets() {
        let f = |n: &str, perm: PermissionMask, kind: ResourceType| Resource {
            permission: perm,
            ..plain(n, &[], kind, "function f() {}")
        };
        let js = || ResourceType::Mime(MimeType::ApplicationJavascript);
        let lib = [
            f("open.js", PermissionMask::default(), js()),
            f("trusted-x.js", crate::TRUSTED_PERMISSION, js()),
            f(
                "helper.js",
                PermissionMask::default(),
                ResourceType::Mime(MimeType::FnJavascript),
            ),
        ];
        let p = ScriptletPolicy::from_resources(&lib);
        use ScriptletVerdict::*;
        assert_eq!(p.verdict("open", false), Runs);
        assert_eq!(p.verdict("trusted-x", false), NeedsTrust);
        assert_eq!(p.verdict("trusted-x", true), Runs);
        assert_eq!(p.verdict("helper", true), Unsupported);
    }

    #[test]
    fn marks_are_inherited_per_resource_and_per_kind() {
        let old = r#"[{"name":"nofab.js","aliases":[],"kind":{"mime":"application/javascript"},"content":"d2luZG93LkY9MTs="},
            {"name":"amazon_apstag.js","aliases":[],"kind":{"mime":"application/javascript"},"content":"d2luZG93LkE9MTs="}]"#;
        let mut v: Vec<Resource> = serde_json::from_str(old).unwrap();
        inherit_flags(&mut v);
        let p = ScriptletPolicy::from_resources(&v);
        assert_eq!(p.verdict("nofab", false), ScriptletVerdict::Runs);
        assert_eq!(
            p.verdict("amazon_apstag", false),
            ScriptletVerdict::Unsupported
        );
        // A library with some marks is not "current": each resource still gets the marks the
        // bundled map holds for it and it lacks, and none it already has twice.
        let mut some: Vec<Resource> = serde_json::from_str(old).unwrap();
        some[0].aliases.push("argus-flag:scriptlet:nofab.js".into());
        inherit_flags(&mut some);
        assert_eq!(some[0].aliases, ["argus-flag:scriptlet:nofab.js"]);
        let mut ima = vec![plain(
            "google-ima-dai.js",
            &["argus-flag:scriptlet:google-ima-dai.js"],
            ResourceType::Mime(MimeType::ApplicationJavascript),
            "x",
        )];
        inherit_flags(&mut ima);
        let p = ScriptletPolicy::from_resources(&ima);
        assert_eq!(
            p.verdict("google-ima-dai", false),
            ScriptletVerdict::NeedsTrust
        );
    }

    #[test]
    fn reserved_marks_are_not_names() {
        let lib = vec![plain(
            "nofab.js",
            &["argus-flag:scriptlet:nofab.js", "argus-flag:trust:nofab.js"],
            ResourceType::Mime(MimeType::ApplicationJavascript),
            "x",
        )];
        let p = ScriptletPolicy::from_resources(&lib);
        let names: Vec<&String> = p.names().collect();
        assert_eq!(names, ["nofab"]);
        assert_eq!(
            p.verdict("argus-flag:scriptlet:nofab", true),
            ScriptletVerdict::Unsupported
        );
        let served = without_flags(&lib);
        assert!(served[0].aliases.is_empty());
        assert!(!known_redirect_names(&served)
            .iter()
            .any(|n| n.starts_with(FLAG_PREFIX)));
    }

    #[test]
    fn merge_keeps_base_and_skips_clashes() {
        let r = |n: &str, a: &str| {
            format!(
                r#"{{"name":"{n}","aliases":["{a}"],"kind":{{"mime":"text/plain"}},"content":""}}"#
            )
        };
        let base = format!("[{}]", r("a", "x"));
        let extra = format!("[{},{}]", r("b", "x"), r("c", "y"));
        let m: Vec<Resource> =
            serde_json::from_str(&merge_resources_json(&base, &extra).unwrap()).unwrap();
        let names: Vec<_> = m.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["a", "c"]);
    }
}
