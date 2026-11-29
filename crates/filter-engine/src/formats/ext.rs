//! Extended (AdGuard / uBO) rules that adblock-rust cannot express.
//!
//! These are not dropped: conversion and compilation divert them into a structured side list
//! ([`ExtRule`]) that a later phase (page rewriting, response-header rules, ...) implements.

use serde::{Deserialize, Serialize};

use super::abp;

/// What an unsupported rule asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExtKind {
    /// `$replace=/re/sub/` response body rewriting.
    Replace,
    /// `$jsonprune=` JSON response pruning.
    JsonPrune,
    /// `$xmlprune=` XML response pruning.
    XmlPrune,
    /// `$cookie` cookie removal / modification.
    Cookie,
    /// `$removeheader=` response header removal.
    RemoveHeader,
    /// `$hls=` HLS playlist pruning.
    Hls,
    /// `$permissions=` Permissions-Policy injection.
    Permissions,
    /// `$urltransform=` URL rewriting.
    UrlTransform,
    /// `$method=` request-method restricted rule.
    Method,
    /// `$popup` (needs window-opener context).
    Popup,
    /// `$popunder` (needs window-opener context).
    Popunder,
    /// `$header=` response-header match.
    Header,
    /// `$to=` with a non-trivial pattern.
    To,
    /// `$denyallow`: no exact native translation exists (an exception would also unblock the
    /// hosts for unrelated rules), so every such rule is handed off.
    DenyAllow,
    /// Cosmetic rule scoped by page location rather than a hostname list: `[$path=…]`, regex
    /// domains (`[$domain=/re/]`) and regex hostnames (`/re/##sel`).
    CosmeticLocation,
    /// HTML filters (`##^`, `$$`).
    HtmlFilter,
    /// AdGuard `#%#` JavaScript rules.
    JsInject,
    /// ABP snippets (`#$#name args`).
    Snippet,
    /// Scriptlet with no known uBO equivalent.
    Scriptlet,
    /// AdGuard extended CSS the engine rejected.
    ExtendedCss,
    /// A network modifier the engine does not know (`$network`, `$stealth`, `$referrerpolicy`, ...).
    UnsupportedOption,
    Other,
}

impl ExtKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::JsonPrune => "jsonprune",
            Self::XmlPrune => "xmlprune",
            Self::Cookie => "cookie",
            Self::RemoveHeader => "removeheader",
            Self::Hls => "hls",
            Self::Permissions => "permissions",
            Self::UrlTransform => "urltransform",
            Self::Method => "method",
            Self::Popup => "popup",
            Self::Popunder => "popunder",
            Self::Header => "header",
            Self::To => "to",
            Self::DenyAllow => "denyallow",
            Self::CosmeticLocation => "cosmetic-location",
            Self::HtmlFilter => "html-filter",
            Self::JsInject => "js-inject",
            Self::Snippet => "snippet",
            Self::Scriptlet => "scriptlet",
            Self::ExtendedCss => "extended-css",
            Self::UnsupportedOption => "unsupported-option",
            Self::Other => "other",
        }
    }
}

/// One rule handed off for later implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtRule {
    pub kind: ExtKind,
    /// The rule exactly as written (after allowlist conversion, if any).
    pub raw: String,
    /// Domains the rule is restricted to: cosmetic domain list, or `$domain=`/`$from=` values
    /// (a leading `~` marks a negated domain).
    pub domains: Vec<String>,
    /// Id of the list the rule came from (set by the build pipeline; empty when unknown).
    #[serde(default)]
    pub list: String,
    /// Whether the source list is trusted to run code in pages (`$replace`, `#%#`, ...). Set by
    /// the consumer; the build pipeline leaves it `false`.
    #[serde(default)]
    pub trusted: bool,
}

impl ExtRule {
    pub fn new(kind: ExtKind, raw: &str) -> Self {
        Self {
            kind,
            raw: raw.to_string(),
            domains: abp::rule_domains(raw),
            list: String::new(),
            trusted: false,
        }
    }
}

/// Classify a rule adblock-rust rejected. Returns `None` for plain garbage (counted as an error
/// by the caller rather than handed off).
pub fn classify_rejected(raw: &str) -> Option<ExtRule> {
    let raw = raw.trim();
    if let Some(c) = abp::split_cosmetic(raw) {
        let kind = if c.is_location() {
            ExtKind::CosmeticLocation
        } else if c.sep.contains('?') {
            ExtKind::ExtendedCss
        } else {
            ExtKind::Other
        };
        return Some(ExtRule::new(kind, raw));
    }
    let (_, opts) = abp::split_options(raw);
    opts.map(|_| ExtRule::new(ExtKind::UnsupportedOption, raw))
}

/// AdGuard scriptlet name -> uBO scriptlet name. Names equal in both are listed with themselves.
/// Every target must exist in the bundled uBO library (a test checks it); AdGuard names whose uBO
/// counterpart is gone (`log-eval`, `no-topics`, ...) run AdGuard's own code instead (`ag:`).
const ALIASES: &[(&str, &str)] = &[
    ("abort-current-inline-script", "abort-current-script"),
    ("abort-on-property-read", "abort-on-property-read"),
    ("abort-on-property-write", "abort-on-property-write"),
    ("abort-on-stack-trace", "abort-on-stack-trace"),
    ("adjust-setInterval", "nano-setInterval-booster"),
    ("adjust-setTimeout", "nano-setTimeout-booster"),
    ("call-nothrow", "call-nothrow"),
    ("close-window", "close-window"),
    ("disable-newtab-links", "disable-newtab-links"),
    ("evaldata-prune", "evaldata-prune"),
    ("href-sanitizer", "href-sanitizer"),
    ("json-prune", "json-prune"),
    ("json-prune-fetch-response", "json-prune-fetch-response"),
    ("json-prune-xhr-response", "json-prune-xhr-response"),
    ("m3u-prune", "m3u-prune"),
    ("nowebrtc", "nowebrtc"),
    ("prevent-addEventListener", "addEventListener-defuser"),
    ("prevent-bab", "prevent-bab"),
    ("prevent-canvas", "prevent-canvas"),
    ("prevent-clipboard-write", "prevent-clipboard-write"),
    ("prevent-eval-if", "noeval-if"),
    ("prevent-innerHTML", "prevent-innerHTML"),
    ("prevent-navigation", "prevent-navigation"),
    ("prevent-fetch", "no-fetch-if"),
    ("prevent-refresh", "refresh-defuser"),
    (
        "prevent-requestAnimationFrame",
        "no-requestAnimationFrame-if",
    ),
    ("prevent-setInterval", "no-setInterval-if"),
    ("prevent-setTimeout", "no-setTimeout-if"),
    ("prevent-window-open", "window.open-defuser"),
    ("prevent-xhr", "no-xhr-if"),
    ("remove-attr", "remove-attr"),
    ("remove-class", "remove-class"),
    ("remove-cookie", "cookie-remover"),
    ("remove-node-text", "remove-node-text"),
    ("set-attr", "set-attr"),
    ("set-constant", "set-constant"),
    ("set-cookie", "set-cookie"),
    ("set-cookie-reload", "set-cookie-reload"),
    ("set-local-storage-item", "set-local-storage-item"),
    ("set-session-storage-item", "set-session-storage-item"),
    ("spoof-css", "spoof-css"),
    ("trusted-click-element", "trusted-click-element"),
    ("trusted-json-edit", "trusted-json-edit"),
    (
        "trusted-json-edit-fetch-response",
        "trusted-json-edit-fetch-response",
    ),
    (
        "trusted-json-edit-xhr-response",
        "trusted-json-edit-xhr-response",
    ),
    (
        "trusted-prune-inbound-object",
        "trusted-prune-inbound-object",
    ),
    ("trusted-replace-argument", "trusted-replace-argument"),
    ("trusted-replace-node-text", "trusted-replace-node-text"),
    (
        "trusted-replace-outbound-text",
        "trusted-replace-outbound-text",
    ),
    (
        "trusted-replace-fetch-response",
        "trusted-replace-fetch-response",
    ),
    (
        "trusted-replace-xhr-response",
        "trusted-replace-xhr-response",
    ),
    ("trusted-set-attr", "trusted-set-attr"),
    ("trusted-set-constant", "trusted-set-constant"),
    ("trusted-set-cookie", "trusted-set-cookie"),
    ("trusted-set-cookie-reload", "trusted-set-cookie-reload"),
    (
        "trusted-set-local-storage-item",
        "trusted-set-local-storage-item",
    ),
    (
        "trusted-set-session-storage-item",
        "trusted-set-session-storage-item",
    ),
    (
        "trusted-suppress-native-method",
        "trusted-suppress-native-method",
    ),
    ("xml-prune", "xml-prune"),
];

/// The AdGuard -> uBO scriptlet alias table (also used by tests and diagnostics).
pub fn scriptlet_alias_table() -> &'static [(&'static str, &'static str)] {
    ALIASES
}

/// An argument the uBO scriptlet reads differently from AdGuard's, or does not read at all.
/// `canonical` is the AdGuard scriptlet name and `differs` gets the rule's arguments (after the
/// name); when it says `true` the rule runs AdGuard's own function (`ag:<canonical>`) instead of
/// the endorsed uBO one. Built by comparing, per pair, AdGuard's parameter list (wiki and the
/// function in `scriptlets.corelibs.json`) with the uBO scriptlet's parameters in the bundled
/// library; each predicate's comment says which parameter differs.
type Differs = fn(&[&str]) -> bool;

/// uBO's `validateConstantFn` (set-constant, trusted-set-constant, trusted-replace-argument)
/// accepts only these; anything else makes the scriptlet a no-op there, while AdGuard sets it.
fn ubo_constant(raw: &str, trusted: bool) -> bool {
    match raw {
        "undefined" | "false" | "true" | "null" | "" | "''" | "[]" | "emptyArr" | "{}"
        | "emptyObj" | "noopFunc" | "trueFunc" | "falseFunc" | "throwFunc" => true,
        _ if raw
            .strip_prefix('-')
            .unwrap_or(raw)
            .bytes()
            .all(|b| b.is_ascii_digit())
            && !raw.trim_start_matches('-').is_empty() =>
        {
            raw.parse::<i64>().is_ok_and(|n| n.abs() <= 0x7FFF)
        }
        _ => trusted && (raw.starts_with("json:") || (raw.starts_with('{') && raw.ends_with('}'))),
    }
}

/// AdGuard's `json-prune*` switch to JSONPath for `$...`, `[?...` and `.` expressions (uBO has none).
fn jsonpath(arg: Option<&&str>) -> bool {
    arg.is_some_and(|a| {
        let a = a.trim();
        a.starts_with('$') || a.starts_with("[?") || a.starts_with('.')
    })
}

/// Only `asap` and `stay` mean the same in both; AdGuard's default (`asap stay`) is not uBO's
/// (omitted: one lazy pass), and `complete` is AdGuard's own.
fn applying_same(a: &[&str]) -> bool {
    a.len() == 3
        && !a[2].trim().is_empty()
        && a[2].split_whitespace().all(|f| f == "asap" || f == "stay")
}

const ARG_SHAPES: &[(&str, Differs)] = &[
    // AdGuard `stack` (3rd) / `valueWrapper` (4th) / `setProxyTrap`: uBO reads 3rd+ as key/value
    // pairs (`as`, `runAt`); values uBO's validateConstantFn rejects (noopCallbackFunc,
    // noopPromiseResolve, noopPromiseReject, yes, no) make it a no-op there.
    ("set-constant", |a| {
        a.len() > 2 || a.get(1).is_some_and(|v| !ubo_constant(v, false))
    }),
    ("trusted-set-constant", |a| {
        a.len() > 2 || a.get(1).is_some_and(|v| !ubo_constant(v, true))
    }),
    // AdGuard: (propsToMatch, responseBody = emptyObj, responseConfig). uBO: (propsToMatch,
    // responseBody = '', responseType): its default and `''` body is an empty string, not `{}`,
    // and responseType takes fewer properties (status 403 only, no `redirected`/`opaqueredirect`).
    ("prevent-fetch", |a| {
        a.len() == 1 || a.len() > 2 || (a.len() == 2 && a[1].is_empty())
    }),
    // AdGuard: `stack` (3rd) of evaldata-prune; `transform` (3rd) of href-sanitizer; `verbose`
    // (3rd) of m3u-prune; `parentSelector` (3rd) of remove-node-text; `replacement` (3rd) of
    // prevent-innerHTML. uBO's have two parameters (remove-node-text: a pair of extra args).
    ("evaldata-prune", |a| a.len() > 2),
    ("href-sanitizer", |a| a.len() > 2),
    ("m3u-prune", |a| a.len() > 2),
    ("remove-node-text", |a| a.len() > 2),
    ("prevent-innerHTML", |a| a.len() > 2),
    // 4th `mode` (and JSONPath detection) of json-prune; 3rd `propsToMatch` and 4th `stack` of
    // the fetch/xhr variants, which uBO only takes as `propsToMatch=` / `stackToMatch=` options.
    ("json-prune", |a| a.len() > 3 || jsonpath(a.first())),
    ("json-prune-fetch-response", |a| {
        a.len() > 2 || jsonpath(a.first())
    }),
    ("json-prune-xhr-response", |a| {
        a.len() > 2 || jsonpath(a.first())
    }),
    // 3rd/4th are `elements` + selector in both; the 5th (`noProtect`) is AdGuard's.
    ("prevent-addEventListener", |a| {
        a.len() > 4 || (a.len() > 2 && a[2] != "elements")
    }),
    // AdGuard: `log` replacement, and the legacy `0`/`1` first argument; uBO's `decoy` is
    // `blank`/`obj`.
    ("prevent-window-open", |a| {
        a.len() > 3
            || a.first().is_some_and(|m| *m == "0" || *m == "1")
            || a.get(2).is_some_and(|r| *r != "obj")
    }),
    ("remove-attr", |a| !applying_same(a)),
    ("remove-class", |a| !applying_same(a)),
    // `domain` is the 4th (5th) argument for AdGuard, an option (`domain=`) for uBO.
    ("set-cookie", |a| a.len() > 3),
    ("set-cookie-reload", |a| a.len() > 3),
    ("trusted-set-cookie", |a| a.len() > 4),
    ("trusted-set-cookie-reload", |a| a.len() > 4),
    // AdGuard's `reload` and `observerTimeoutSec`.
    ("trusted-click-element", |a| a.len() > 3),
    // uBO's second parameter is `argPos` / `pattern` where AdGuard has `propsToRemove` /
    // `textMatch`: the arguments shift.
    ("trusted-prune-inbound-object", |a| a.len() > 1),
    ("trusted-replace-node-text", |a| a.len() > 1),
    // AdGuard: `pattern`, `stack`, `verbose` after the value, and `replace:/re/x/` where uBO
    // writes `repl:/re/x/`.
    ("trusted-replace-argument", |a| {
        a.len() > 3 || a.get(2).is_some_and(|v| !ubo_constant(v, true))
    }),
    // AdGuard's `decodeMethod`, `stack`, `logContent`; `verbose`.
    ("trusted-replace-outbound-text", |a| a.len() > 3),
    ("trusted-replace-fetch-response", |a| a.len() > 3),
    ("trusted-replace-xhr-response", |a| a.len() > 3),
    ("xml-prune", |a| a.len() > 3),
];

/// AdGuard scriptlets that have an endorsed uBO equivalent but also need their own function
/// resource (`ag:<name>`): some argument shapes only AdGuard's code reads as documented.
pub fn scriptlet_arg_shape_names() -> impl Iterator<Item = &'static str> {
    ARG_SHAPES.iter().map(|(n, _)| *n)
}

/// Does `args` (everything after the scriptlet name) use something the uBO scriptlet behind the
/// AdGuard scriptlet `canonical` does not do the way AdGuard documents?
pub fn scriptlet_needs_adguard_code(canonical: &str, args: &[&str]) -> bool {
    ARG_SHAPES
        .iter()
        .find(|(n, _)| *n == canonical)
        .is_some_and(|(_, differs)| differs(args))
}

/// The `+js()` name an AdGuard scriptlet name (`#%#//scriptlet('name', args...)`) is rewritten to,
/// in this order:
/// 1. the endorsed alias table (`ALIASES`: names AdGuard itself lists as equivalent to uBO's);
/// 2. a uBO scriptlet by its own spelling (`ubo-<name>[.js]`, `aopr.js`, ...) when the bundled uBO
///    library has it (never for AdGuard's canonical names: AdGuard's `noeval` is not uBO's);
/// 3. AdGuard's own function, `ag:<canonical name>` (resources from `adguard-scriptlets.json`),
///    for every other name AdGuard documents, including its `ubo-` / `abp-` / `.js` spellings of
///    scriptlets whose code differs from uBO's (`ubo-googletagservices_gpt.js` is AdGuard's stub).
///
/// A result of kind 1 or 2 is replaced by 3 when `args` use something uBO's scriptlet does not
/// read like AdGuard's (see `ARG_SHAPES`): the rule must behave as AdGuard documents.
///
/// `None` for a name nothing knows: the rule is handed off as an unsupported scriptlet.
pub(crate) fn scriptlet_target(adguard: &str, args: &[&str]) -> Option<String> {
    use crate::adguard_scriptlets::{
        adguard_canonical, has_adguard_resource, is_native_ubo_name, AG_PREFIX,
    };
    let n = adguard.trim();
    let bare = n.trim_end_matches(".js");
    let endorsed = |c: &str| {
        ALIASES
            .iter()
            .find(|(a, _)| *a == c)
            .map(|(_, u)| (*u).to_string())
    };
    let canonical = adguard_canonical(n).or_else(|| adguard_canonical(bare));
    let target = 'route: {
        if let Some(u) = endorsed(bare) {
            break 'route Some(u);
        }
        if canonical.is_none_or(|c| c != bare) {
            let own = bare
                .strip_prefix("ubo-")
                .filter(|u| !u.is_empty())
                .unwrap_or(bare);
            if is_native_ubo_name(own) {
                break 'route Some(own.to_string());
            }
        }
        match canonical {
            Some(c) => Some(endorsed(c).unwrap_or_else(|| format!("{AG_PREFIX}{c}"))),
            // Not in AdGuard's list (or the snapshot is not bundled): `ubo-` passes through.
            None => bare
                .strip_prefix("ubo-")
                .filter(|u| !u.is_empty())
                .map(str::to_string),
        }
    };
    match (&target, canonical) {
        (Some(t), Some(c))
            if !t.starts_with(AG_PREFIX)
                && scriptlet_needs_adguard_code(c, args)
                && has_adguard_resource(c) =>
        {
            Some(format!("{AG_PREFIX}{c}"))
        }
        _ => target,
    }
}

/// One call of an Adblock Plus snippet rule (`name arg1 arg2`), with its source text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnippetCall {
    /// The call as written, trimmed (what an unmapped call is handed off as).
    pub raw: String,
    pub name: String,
    pub args: Vec<String>,
}

/// Split the body of an Adblock Plus snippet rule (`#$#name arg...; name2 arg...`) into calls,
/// the way eyeo's snippet parser does:
/// - arguments are separated by whitespace;
/// - a single- or double-quoted run is one argument and may hold whitespace and `;`;
/// - `\` makes the next character literal (`\;`, `\ `, `\'`, `\\`), and `\uXXXX` is the
///   character with that hex code;
/// - `;` outside quotes ends a call, and an empty call is skipped;
/// - an unterminated quote or a trailing `\` makes the whole rule invalid.
pub fn parse_abp_snippets(body: &str) -> Result<Vec<SnippetCall>, &'static str> {
    let mut calls = Vec::new();
    let (mut words, mut word, mut started) = (Vec::<String>::new(), String::new(), false);
    let (mut quote, mut call_start) = (None::<char>, 0usize);
    let mut chars = body.char_indices();
    let mut finish = |words: &mut Vec<String>, end: usize, start: &mut usize| {
        if let Some((name, args)) = words.split_first() {
            calls.push(SnippetCall {
                raw: body[*start..end].trim().to_string(),
                name: name.clone(),
                args: args.to_vec(),
            });
        }
        words.clear();
        *start = end + 1;
    };
    while let Some((i, c)) = chars.next() {
        match (c, quote) {
            ('\\', _) => {
                let Some((_, n)) = chars.next() else {
                    return Err("snippet ends in a backslash");
                };
                started = true;
                if n == 'u' {
                    let hex: String = (0..4).filter_map(|_| chars.next().map(|x| x.1)).collect();
                    let unit = u32::from_str_radix(&hex, 16)
                        .ok()
                        .filter(|_| hex.len() == 4)
                        .and_then(char::from_u32)
                        .ok_or("bad \\u escape in snippet")?;
                    word.push(unit);
                } else {
                    word.push(n);
                }
            }
            (q, Some(open)) if q == open => quote = None,
            (_, Some(_)) => word.push(c),
            ('\'' | '"', None) => {
                quote = Some(c);
                started = true;
            }
            (c, None) if c.is_whitespace() || c == ';' => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
                if c == ';' {
                    finish(&mut words, i, &mut call_start);
                }
            }
            _ => {
                word.push(c);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err("unterminated quote in snippet");
    }
    if started {
        words.push(word);
    }
    finish(&mut words, body.len(), &mut call_start);
    Ok(calls)
}

/// The scriptlet an Adblock Plus snippet maps to, as a `+js()` name for the engine: ABP's name
/// `X` is AdGuard's `abp-X` (the compatibility aliases in the bundled name table), routed like
/// any AdGuard scriptlet. `None` when AdGuard has no `abp-X` (uBO has no snippets at all).
pub(crate) fn snippet_target(name: &str, args: &[String]) -> Option<String> {
    let abp = format!("abp-{name}");
    crate::adguard_scriptlets::adguard_canonical(&abp)?;
    let rest: Vec<&str> = args.iter().map(String::as_str).collect();
    scriptlet_target(&abp, &rest)
}

/// Is `name` an Adblock Plus snippet AdGuard has an `abp-` alias for?
pub fn is_mapped_abp_snippet(name: &str) -> bool {
    crate::adguard_scriptlets::adguard_canonical(&format!("abp-{name}")).is_some()
}

/// Is the body of a `#$#` rule AdGuard's CSS injection (`selector { declarations }`) rather than
/// an ABP snippet? It must end in a `}` after a `{` with a selector in front, and not start with
/// a snippet name (`override-property-read x {}` is the snippet).
pub fn is_css_injection(body: &str) -> bool {
    let b = body.trim();
    let first = b.split_whitespace().next().unwrap_or("");
    b.ends_with('}') && b.find('{').is_some_and(|i| i > 0) && !is_mapped_abp_snippet(first)
}

/// Every Adblock Plus snippet name that maps to a scriptlet: the `abp-` aliases of the bundled
/// AdGuard name table, without the prefix.
pub fn mapped_abp_snippet_names() -> Vec<String> {
    let mut v: Vec<String> = crate::adguard_scriptlets::bundled_adguard_snapshot()
        .names
        .iter()
        .flatten()
        .filter_map(|n| n.strip_prefix("abp-").map(str::to_string))
        .collect();
    v.sort();
    v
}
