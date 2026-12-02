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
    /// `$csp=` (and uBO's `$inline-script` / `$inline-font`): a `Content-Security-Policy` header
    /// on document and frame responses. The engine cannot judge them (it refuses `$csp` next to a
    /// request type, ignores `$important` and `$document` exceptions), so every one is handed off.
    Csp,
    /// `$referrerpolicy=` (AdGuard): the response's `Referrer-Policy` is replaced.
    ReferrerPolicy,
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
    /// AdGuard Home DNS rule (`$dnsrewrite`, `$dnstype`, `$client`, `$ctag`, a hostlike
    /// `$denyallow`): enforced on the host of a request (see [`crate::dnsrules`]).
    Dns,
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
            Self::Csp => "csp",
            Self::ReferrerPolicy => "referrerpolicy",
            Self::UrlTransform => "urltransform",
            Self::Method => "method",
            Self::Popup => "popup",
            Self::Popunder => "popunder",
            Self::Header => "header",
            Self::To => "to",
            Self::DenyAllow => "denyallow",
            Self::Dns => "dns",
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
    /// The source list is AdGuard's (an `adguard-` id or a forced AdGuard format): modifiers
    /// whose two dialects differ are read the AdGuard way (`$replace` without `g` is global).
    #[serde(default)]
    pub adguard: bool,
    /// The browser variants the rule applies to (see [`crate::variant`]); 0 is every one. Set for
    /// a rule written inside an `!#if env_firefox`-style branch.
    #[serde(default)]
    pub variants: u8,
}

impl ExtRule {
    pub fn new(kind: ExtKind, raw: &str) -> Self {
        Self {
            kind,
            raw: raw.to_string(),
            domains: abp::rule_domains(raw),
            list: String::new(),
            trusted: false,
            adguard: false,
            variants: 0,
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

/// JavaScript's `\s` / `String.prototype.trim` white space (WhiteSpace and LineTerminator).
fn js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// JavaScript `parseInt(s, 16)`: leading white space, an optional sign, an optional `0x`, then the
/// longest run of hex digits; `None` is `NaN`.
fn js_parse_int_hex(s: &str) -> Option<i64> {
    let t = s.trim_start_matches(js_space);
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let t = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    let digits: String = t.chars().take_while(char::is_ascii_hexdigit).collect();
    let v = i64::from_str_radix(&digits, 16).ok()?;
    Some(if neg { -v } else { v })
}

/// Split the body of an Adblock Plus snippet rule (`#$#name arg...; name2 arg...`) into calls:
/// a line-by-line port of eyeo's `parseScript` (adblockpluscore `lib/snippets.js`).
/// - the script is trimmed and a `;` appended; arguments are separated by white space;
/// - only `'` quotes (a `"` is an ordinary character); a quoted run may hold white space and `;`,
///   and a closed quote makes an empty argument count;
/// - `\n`, `\r`, `\t` are the control characters, any other escaped character is itself;
/// - `\u` takes the next four UTF-16 units and appends `parseInt(.., 16)` of them as a code
///   unit (nothing when that is `NaN`), so a surrogate pair joins into one character; a
///   negative value is a `RangeError` in `String.fromCodePoint` and invalidates the rule;
/// - `;` outside quotes ends a call, an empty call is skipped;
/// - an unterminated quote, escape or `\u` swallows the appended `;`: only the last call is lost.
pub fn parse_abp_snippets(body: &str) -> Result<Vec<SnippetCall>, &'static str> {
    let script = body.trim_matches(js_space);
    let mut tree: Vec<SnippetCall> = Vec::new();
    let (mut escape, mut within_quotes, mut quotes_closed) = (false, false, false);
    let mut unicode_escape: Option<String> = None;
    let mut call: Vec<String> = Vec::new();
    let mut argument: Vec<u16> = Vec::new();
    let mut call_start = 0usize;
    let mut buf = [0u16; 2];
    let positions = script
        .char_indices()
        .chain(std::iter::once((script.len(), ';')));
    for (i, character) in positions {
        let after_quotes_closed = quotes_closed;
        quotes_closed = false;
        if let Some(esc) = unicode_escape.as_mut() {
            esc.push(character);
            if esc.encode_utf16().count() == 4 {
                match js_parse_int_hex(esc) {
                    Some(n) if n < 0 => return Err("bad \\u escape in snippet"),
                    Some(n) => argument.push(n as u16),
                    None => {}
                }
                unicode_escape = None;
            }
        } else if escape {
            escape = false;
            match character {
                'u' => unicode_escape = Some(String::new()),
                'n' => argument.push(b'\n'.into()),
                'r' => argument.push(b'\r'.into()),
                't' => argument.push(b'\t'.into()),
                c => argument.extend_from_slice(c.encode_utf16(&mut buf)),
            }
        } else if character == '\\' {
            escape = true;
        } else if character == '\'' {
            within_quotes = !within_quotes;
            if !within_quotes {
                quotes_closed = true;
            }
        } else if within_quotes || (character != ';' && !js_space(character)) {
            argument.extend_from_slice(character.encode_utf16(&mut buf));
        } else {
            if !argument.is_empty() || after_quotes_closed {
                call.push(String::from_utf16_lossy(&argument));
                argument.clear();
            }
            if character == ';' {
                if let Some((name, args)) = call.split_first() {
                    tree.push(SnippetCall {
                        raw: script[call_start..i].trim_matches(js_space).to_string(),
                        name: name.clone(),
                        args: args.to_vec(),
                    });
                    call.clear();
                }
                call_start = i + 1;
            }
        }
    }
    Ok(tree)
}

/// One argument of a `+js(...)` call, written so that adblock-rust's `parse_scriptlet_args` reads
/// back exactly `arg`. Plain text stays plain (a comma becomes `\,`); an empty argument, one that
/// starts with a quote character or white space, ends in white space or a backslash, or has a
/// backslash next to a comma is wrapped in a quote character it does not contain (inside quotes
/// the parser takes the text as written). Control characters (including line and paragraph
/// separators) are refused, as is an argument no form can carry: one holding all three quote
/// characters where quoting is needed, or ending in an odd number of backslashes, which would
/// escape the separator or the closing quote (only a last argument may end that way, see
/// [`scriptlet_call_text`]).
pub fn scriptlet_arg_text(arg: &str) -> Result<String, &'static str> {
    arg_text(arg, false)
}

fn arg_text(arg: &str, last: bool) -> Result<String, &'static str> {
    if arg
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err("scriptlet argument contains a control character");
    }
    let is_quote = |c: char| matches!(c, '\'' | '"' | '`');
    let trailing = arg.chars().rev().take_while(|&c| c == '\\').count();
    let plain = !arg.is_empty()
        && !arg.starts_with(|c: char| is_quote(c) || c.is_whitespace())
        && !arg.ends_with(char::is_whitespace)
        && !arg.contains("\\,")
        // Nothing follows a last argument, so a trailing backslash escapes nothing; but the
        // reader drops it once it has had to unescape a comma.
        && (!arg.ends_with('\\') || (last && trailing % 2 == 1 && !arg.contains(',')));
    if plain {
        return Ok(arg.replace(',', "\\,"));
    }
    if trailing % 2 == 1 {
        return Err("scriptlet argument ends in a backslash that cannot be written");
    }
    ['\'', '"', '`']
        .into_iter()
        .find(|&q| !arg.contains(q))
        .map(|q| format!("{q}{arg}{q}"))
        .ok_or("scriptlet argument holds every quote character")
}

/// `name, arg, ...` for the inside of `+js(...)`, every part written by [`scriptlet_arg_text`]
/// (the last one may also end in a backslash). A single argument of the form `{...}` is refused
/// (adblock-rust rejects the object syntax).
pub fn scriptlet_call_text(name: &str, args: &[String]) -> Result<String, &'static str> {
    if let [only] = args {
        if only.starts_with('{') && only.ends_with('}') {
            return Err("scriptlet object argument syntax is not supported");
        }
    }
    let mut call = arg_text(name.trim(), args.is_empty())?;
    for (i, a) in args.iter().enumerate() {
        call.push_str(", ");
        call.push_str(&arg_text(a, i + 1 == args.len())?);
    }
    Ok(call)
}

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if ".*+?^${}()|[]\\/".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// ABP's `json-prune` stack argument is a list of needles separated by spaces, each a string or
/// `/regex/`; AdGuard takes one string or regular expression. Several needles become one
/// alternation; a regex needle with flags cannot be joined.
fn join_stack_needles(raw: &str) -> Result<String, &'static str> {
    let tokens: Vec<&str> = raw.split(' ').filter(|t| !t.is_empty()).collect();
    if tokens.len() <= 1 {
        return Ok(raw.to_string());
    }
    let mut parts = Vec::with_capacity(tokens.len());
    for t in tokens {
        match t.rfind('/').filter(|&e| t.starts_with('/') && e > 0) {
            Some(e) if e + 1 < t.len() => {
                return Err("json-prune: a stack needle with regex flags cannot be joined")
            }
            Some(e) => parts.push(t[1..e].to_string()),
            None => parts.push(regex_escape(t)),
        }
    }
    Ok(format!("/{}/", parts.join("|")))
}

/// ABP's `override-property-read` value keywords, as the `set-constant` value AdGuard has.
fn override_value(v: &str) -> Result<String, &'static str> {
    Ok(match v {
        "false" | "true" | "null" | "undefined" | "noopFunc" | "trueFunc" | "falseFunc"
        | "emptyObj" | "yes" | "no" => v.to_string(),
        "emptyArray" => "emptyArr".to_string(),
        "" => "''".to_string(),
        "falseStr" | "trueStr" => return Err(
            "override-property-read: the strings \"false\" and \"true\" have no set-constant form",
        ),
        d if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) => d
            .parse::<u64>()
            .ok()
            .filter(|n| *n <= 32767)
            .map(|n| n.to_string())
            .ok_or("override-property-read: a number above 32767 has no set-constant form")?,
        _ => return Err("override-property-read: a string value has no set-constant form"),
    })
}

/// The arguments of an Adblock Plus snippet call, rewritten for the AdGuard scriptlet it maps to
/// (`abp-<name>`), or why the call cannot be carried over faithfully. ABP ignores arguments
/// beyond a snippet's parameters, so those are dropped; a parameter AdGuard's scriptlet reads
/// at another position or with another meaning is rewritten; one it has no counterpart for
/// makes the call unsupported. A required argument ABP would throw on is an error here too.
pub fn translate_snippet_args(name: &str, args: &[String]) -> Result<Vec<String>, &'static str> {
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    let required = |i: usize, what: &'static str| {
        if arg(i).is_empty() {
            Err(what)
        } else {
            Ok(arg(i).to_string())
        }
    };
    match name {
        "abort-current-inline-script" => {
            let mut out = vec![required(0, "snippet needs an API path")?];
            if !arg(1).is_empty() {
                out.push(arg(1).to_string());
            }
            Ok(out)
        }
        "abort-on-property-read" | "abort-on-property-write" | "override-property-read"
            if arg(if name == "override-property-read" {
                2
            } else {
                1
            }) == "false" =>
        {
            Err("setConfigurable=false has no AdGuard counterpart")
        }
        "abort-on-property-read" | "abort-on-property-write" => {
            Ok(vec![required(0, "snippet needs a property")?])
        }
        "override-property-read" => {
            let prop = required(0, "snippet needs a property")?;
            if args.len() < 2 {
                return Err("override-property-read needs a value");
            }
            Ok(vec![prop, override_value(arg(1))?])
        }
        "abort-on-stack-trace" => {
            if args.len() > 2 {
                return Err("abort-on-stack-trace takes a property and one stack");
            }
            Ok(vec![
                required(0, "snippet needs a property")?,
                required(1, "snippet needs a stack")?,
            ])
        }
        "json-prune" => {
            let prune = required(0, "json-prune needs paths to prune")?;
            if prune.split(' ').any(|t| {
                t.starts_with("jsonpath(")
                    || ["[]", "{}", "[-]", "{-}"].iter().any(|p| t.contains(p))
            }) {
                return Err(
                    "json-prune: ABP's placeholder and jsonpath() paths have no AdGuard form",
                );
            }
            let stack = join_stack_needles(arg(2))?;
            let path_like = {
                let f = prune.trim();
                f.starts_with('$') || f.starts_with("[?") || f.starts_with('.')
            };
            let mut out = vec![prune, arg(1).to_string(), stack];
            if path_like {
                out.push("legacy".to_string());
            }
            while out.len() > 1 && out.last().is_some_and(String::is_empty) {
                out.pop();
            }
            Ok(out)
        }
        "log" => Ok(args.to_vec()),
        "prevent-listener" => {
            let mut out = vec![required(0, "snippet needs an event type")?];
            let (handler, selector) = (arg(1), arg(2));
            if !selector.is_empty() {
                if selector == "window" || selector == "document" {
                    return Err(
                        "prevent-listener: the selector would be read as AdGuard's keyword",
                    );
                }
                out.extend([
                    handler.to_string(),
                    "elements".to_string(),
                    selector.to_string(),
                ]);
            } else if !handler.is_empty() {
                out.push(handler.to_string());
            }
            Ok(out)
        }
        "cookie-remover" => {
            if !arg(1).is_empty() {
                return Err("cookie-remover: autoRemoveCookie (repeat every second) has no AdGuard counterpart");
            }
            Ok(vec![required(0, "snippet needs a cookie name")?])
        }
        "strip-fetch-query-parameter" => {
            let n = required(0, "snippet needs a parameter name")?;
            if n.contains(',') || n.starts_with('/') {
                return Err("strip-fetch-query-parameter: a name with a comma or leading slash would be a list or regex in AdGuard");
            }
            let mut out = vec![n];
            if !arg(1).is_empty() {
                out.push(arg(1).to_string());
            }
            Ok(out)
        }
        _ => Err("snippet is not mapped"),
    }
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
