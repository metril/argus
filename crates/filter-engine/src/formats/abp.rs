//! ABP / uBlock Origin / AdGuard filter syntax: preprocessor directives, header metadata,
//! translation of AdGuard-only constructs, and classification of rules the engine cannot run.
//!
//! Preprocessor environment (this is a proxy, not a browser extension), per list [`Origin`]:
//! uBO-origin lists (the default) see uBO's own flavour: `ext_ublock`, `cap_ipaddress`,
//! `env_chromium` and, as uBO maps them, `adguard_ext_chromium` / `adguard_ext_opera` are true;
//! `cap_html_filtering` is true for trusted lists only (they run HTML filtering and `$replace`; an
//! untrusted list keeps its `!#else` branch); every other token is false. As in uBO, an `!#if`
//! with a token uBO does not know (or an expression it cannot read) keeps both branches. Raw
//! AdGuard lists see AdGuard for Linux: `adguard` and `adguard_app_cli` are true, `cap_html_filtering`
//! follows trust the same way, unknown tokens are false, and `!+ PLATFORM(..)` / `!+ NOT_PLATFORM(..)`
//! hints (on the line right before a rule) are evaluated for platform `cli`.

use std::collections::HashMap;

use super::ext::{
    is_css_injection, parse_abp_snippets, scriptlet_target, snippet_target, ExtKind, ExtRule,
};
use super::{ConvertOptions, Converted, ListMeta, Out, VariantPart};

use crate::variant::ALL;

const MAX_INCLUDE_DEPTH: usize = 3;
const MAX_INCLUDES: usize = 64;

// ---- lexical helpers ---------------------------------------------------------------------------

pub struct Cosmetic<'a> {
    /// Domain list before the separator (may hold `/regex/` items).
    pub domains: &'a str,
    pub sep: &'a str,
    pub body: &'a str,
    /// Parsed AdGuard `[$…]` modifiers (`domain=a.com|b.com`, `path=/x`), without the brackets.
    pub modifiers: Vec<&'a str>,
    /// The raw `[$…]` prefix (empty when absent).
    pub prefix: &'a str,
}

impl Cosmetic<'_> {
    /// Hosts of a plain `[$domain=…]` modifier when it is the only modifier.
    fn plain_modifier_domains(&self) -> Option<String> {
        let [m] = self.modifiers.as_slice() else {
            return None;
        };
        if !self.domains.is_empty() {
            return None;
        }
        let v = m.strip_prefix("domain=")?;
        let hosts: Vec<&str> = Tokens::new(v, b'|').collect();
        (hosts
            .iter()
            .all(|h| !h.is_empty() && valid_domain_part(h) && !h.contains(',')))
        .then(|| hosts.join(","))
    }

    /// A `[$…]` prefix that is more than a plain host list.
    fn has_location_modifiers(&self) -> bool {
        !self.modifiers.is_empty() && self.plain_modifier_domains().is_none()
    }

    /// Rules that depend on the page location beyond a hostname list: `[$path]`, regex domains,
    /// regex hostnames, any other `[$…]` modifier.
    pub fn is_location(&self) -> bool {
        self.has_location_modifiers()
            || (self.domains.contains('/')
                && domain_items(self.domains)
                    .iter()
                    .any(|d| d.trim_start_matches('~').starts_with('/')))
    }
}

const COSMETIC_SEPS: &[&str] = &[
    "#@$?#", "#@?#", "#@$#", "#@%#", "#$?#", "#?#", "#$#", "#%#", "#@#", "##",
];

fn valid_domain_part(s: &str) -> bool {
    s.bytes()
        .all(|c| c.is_ascii_alphanumeric() || b".,~*_-".contains(&c))
}

/// Index of the unescaped `/` closing the regex that opens at `s[start]`, honouring `\` escapes
/// and `[...]` classes.
fn regex_end(s: &[u8], start: usize) -> Option<usize> {
    regex_end_stop(s, start, false)
}

/// Like [`regex_end`]; with `stop_at_bracket` an unescaped `]` outside a class ends the search
/// (a regex inside a `[$…]` prefix cannot run past the prefix).
fn regex_end_stop(s: &[u8], start: usize, stop_at_bracket: bool) -> Option<usize> {
    let (mut i, mut class) = (start + 1, false);
    while i < s.len() {
        match s[i] {
            b'\\' => i += 1,
            b'[' => class = true,
            b']' if !class && stop_at_bracket => return None,
            b']' => class = false,
            b'/' if !class => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Regex flags accepted after a closing `/`.
const REGEX_FLAGS: &[u8] = b"gimsuyd";

/// End of a `/regex/` that opens at `s[i]` and is followed by one of `terms` (or the end);
/// with `flags`, regex flags (`i`, `gi`, ...) may sit between the closing `/` and the terminator.
fn regex_unit(s: &[u8], i: usize, terms: &[u8], flags: bool) -> Option<usize> {
    regex_unit_stop(s, i, terms, flags, false)
}

fn regex_unit_stop(
    s: &[u8],
    i: usize,
    terms: &[u8],
    flags: bool,
    stop_at_bracket: bool,
) -> Option<usize> {
    let e = regex_end_stop(s, i, stop_at_bracket)?;
    let mut j = e + 1;
    if flags {
        // Only real regex flags: `/a|b/` followed by `Anunci…` must not read as flags.
        while s.get(j).is_some_and(|c| REGEX_FLAGS.contains(c)) {
            j += 1;
        }
    }
    s.get(j).is_none_or(|c| terms.contains(c)).then_some(e)
}

/// End (index of the last byte) of a `replace=/re/replacement/flags` style value opening at
/// `b[i]`, when the token starting at `start` is one of the substitution options and the value
/// ends the token. The three parts may hold `,` and `$`; `\` escapes and `[...]` classes (in the
/// regex part) are honoured.
fn substitution_end(b: &[u8], start: usize, i: usize, sep: u8) -> Option<usize> {
    if sep != b',' || i == start {
        return None;
    }
    let quoted = b[i - 1] == b'\'';
    let name_end = if quoted { i - 2 } else { i - 1 };
    let name = std::str::from_utf8(b.get(start..name_end)?).ok()?;
    if !["replace", "urltransform", "uritransform"]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
    {
        return None;
    }
    if quoted {
        // `replace='/re/sub/flags'`: the closing quote ends the token; it follows the closing
        // `/` or its flags and is followed by `,` or the end (a `'` inside the code is not one).
        return (i + 1..b.len()).find(|&q| {
            if b[q] != b'\'' || b.get(q + 1).is_some_and(|&c| c != b',') {
                return false;
            }
            let mut k = q;
            while k > i && b[k - 1].is_ascii_alphabetic() {
                k -= 1;
            }
            k > i + 1 && b[k - 1] == b'/'
        });
    }
    let e1 = regex_end(b, i)?;
    let mut e2 = e1 + 1;
    while e2 < b.len() {
        match b[e2] {
            b'\\' => e2 += 1,
            b'/' => break,
            _ => {}
        }
        e2 += 1;
    }
    if e2 >= b.len() {
        return None;
    }
    let mut j = e2 + 1;
    while b.get(j).is_some_and(|c| REGEX_FLAGS.contains(c)) {
        j += 1;
    }
    b.get(j).is_none_or(|&c| c == b',').then_some(j - 1)
}

/// Iterator over `s` split on `sep` (`,` or `|`), keeping `/regex/flags` values whole. A regex
/// value starts at the beginning of a token or after `=`, `:` or `|`.
struct Tokens<'a> {
    s: &'a str,
    sep: u8,
    pos: usize,
    done: bool,
}

impl<'a> Tokens<'a> {
    fn new(s: &'a str, sep: u8) -> Self {
        Self {
            s,
            sep,
            pos: 0,
            done: false,
        }
    }
}

impl<'a> Iterator for Tokens<'a> {
    type Item = &'a str;
    fn next(&mut self) -> Option<&'a str> {
        if self.done {
            return None;
        }
        let b = self.s.as_bytes();
        let start = self.pos;
        let mut i = start;
        while i < b.len() {
            match b[i] {
                b'\\' => i += 1,
                b'/' if i == start
                    || matches!(b[i - 1], b'=' | b':' | b'|')
                    || (b[i - 1] == b'\'' && i >= 2 && b[i - 2] == b'=') =>
                {
                    if let Some(e) = substitution_end(b, start, i, self.sep) {
                        i = e;
                    } else if let Some(e) = regex_unit(b, i, b",| ", true) {
                        i = e;
                    }
                }
                c if c == self.sep => {
                    self.pos = i + 1;
                    return Some(&self.s[start..i]);
                }
                _ => {}
            }
            i += 1;
        }
        self.done = true;
        Some(&self.s[start..])
    }
}

/// Split a network rule's option string on `,`, keeping `/regex/flags` values (which may hold `,`)
/// whole.
pub fn split_option_tokens(opts: &str) -> Vec<&str> {
    Tokens::new(opts, b',').collect()
}

/// Split a `|`-separated value (`domain=`), keeping `/regex/flags` items (which may hold `|`) whole.
pub fn split_pipe_tokens(v: &str) -> Vec<&str> {
    Tokens::new(v, b'|').collect()
}

/// Domain-list items of a cosmetic rule (`a.com,/re/,~b.com`); regex items stay whole.
fn domain_items(list: &str) -> Vec<&str> {
    let b = list.as_bytes();
    let (mut out, mut start, mut i) = (Vec::new(), 0, 0);
    while i <= b.len() {
        if i == start {
            let s = if b.get(i) == Some(&b'~') { i + 1 } else { i };
            if b.get(s) == Some(&b'/') {
                if let Some(e) = regex_end(b, s) {
                    i = e + 1;
                }
            }
        }
        if i >= b.len() || b[i] == b',' {
            out.push(&list[start..i.min(b.len())]);
            start = i + 1;
        }
        i += 1;
    }
    out
}

/// Index of the `#` that ends the domain list at the start of `line`.
fn domain_list_end(line: &str) -> Option<usize> {
    let b = line.as_bytes();
    let mut i = 0;
    loop {
        let s = if b.get(i) == Some(&b'~') { i + 1 } else { i };
        if b.get(s) == Some(&b'/') {
            let e = regex_unit(b, s, b",#", false)?;
            i = e + 1;
        } else {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b".~*_-".contains(&b[i])) {
                i += 1;
            }
        }
        match b.get(i) {
            Some(b',') => i += 1,
            Some(b'#') => return Some(i),
            _ => return None,
        }
    }
}

/// Parse a leading AdGuard `[$…]` prefix: `(modifiers, end index after ']')`.
fn bracket_prefix(line: &str) -> Option<(Vec<&str>, usize)> {
    if !line.starts_with("[$") {
        return None;
    }
    let b = line.as_bytes();
    let (mut i, mut start, mut mods) = (2, 2, Vec::new());
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'/' if matches!(b[i - 1], b'=' | b'|') => {
                if let Some(e) = regex_unit_stop(b, i, b",]|", true, true) {
                    i = e;
                }
            }
            b',' => {
                mods.push(&line[start..i]);
                start = i + 1;
            }
            b']' => {
                mods.push(&line[start..i]);
                return Some((mods, i + 1));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Split a cosmetic / HTML-filter rule into `(domains, separator, body)` plus `[$…]` modifiers.
pub fn split_cosmetic(line: &str) -> Option<Cosmetic<'_>> {
    if let Some((modifiers, end)) = bracket_prefix(line) {
        let rest = &line[end..];
        // AdGuard also writes `[$path=/x]example.com##sel`.
        let p = domain_list_end(rest)?;
        let sep = COSMETIC_SEPS.iter().find(|s| rest[p..].starts_with(**s))?;
        return Some(Cosmetic {
            domains: &rest[..p],
            sep,
            body: &rest[p + sep.len()..],
            modifiers,
            prefix: &line[..end],
        });
    }
    if let Some(p) = line.find("$@$").or_else(|| line.find("$$")) {
        if valid_domain_part(&line[..p]) && !line.starts_with("||") && !line.starts_with("@@") {
            let sep_len = if line[p..].starts_with("$@$") { 3 } else { 2 };
            return Some(Cosmetic {
                domains: &line[..p],
                sep: "$$",
                body: &line[p + sep_len..],
                modifiers: Vec::new(),
                prefix: "",
            });
        }
    }
    let p = domain_list_end(line)?;
    COSMETIC_SEPS
        .iter()
        .find(|s| line[p..].starts_with(**s))
        .map(|sep| Cosmetic {
            domains: &line[..p],
            sep,
            body: &line[p + sep.len()..],
            modifiers: Vec::new(),
            prefix: "",
        })
}

fn plain_name(t: &str) -> bool {
    let name = t
        .split('=')
        .next()
        .unwrap_or("")
        .trim()
        .trim_start_matches('~');
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// Split `pattern$options`. A `$` inside a `/…/` regex (a pure-regex pattern or an option value)
/// is not a separator. Pure-regex rules (`/.../`) without options return no options.
pub fn split_options(line: &str) -> (&str, Option<&str>) {
    let b = line.as_bytes();
    if !b.contains(&b'$') {
        return (line, None);
    }
    let pat0 = if line.starts_with("@@") { 2 } else { 0 };
    // A leading regex pattern (its closing `/` is followed by `$` or ends the rule): any `$`
    // before that `/` belongs to the regex.
    let regex_close = (b.get(pat0) == Some(&b'/'))
        .then(|| regex_unit(b, pat0, b"$", false))
        .flatten();
    if regex_close.is_some_and(|e| e + 1 == b.len()) {
        return (line, None);
    }
    let min = regex_close.map_or(0, |e| e + 1);
    // Unescaped `$` candidates, rightmost first (`\$` appears in `$jsonprune`).
    let cands = (min..b.len())
        .rev()
        .filter(|&i| b[i] == b'$' && (i == 0 || b[i - 1] != b'\\'));
    let first_ok = |p: usize| plain_name(line[p + 1..].split(',').next().unwrap_or(""));
    // Prefer a split whose every token is a plain option (regex values skipped as a unit), then
    // fall back to the legacy rule: the rightmost `$` whose first option is plain.
    let pick = cands
        .clone()
        .find(|&p| first_ok(p) && Tokens::new(&line[p + 1..], b',').all(plain_name))
        .or_else(|| cands.clone().find(|&p| first_ok(p)));
    match pick {
        Some(p) => (&line[..p], Some(&line[p + 1..])),
        None => (line, None),
    }
}

/// Domains a rule is restricted to.
pub(crate) fn rule_domains(raw: &str) -> Vec<String> {
    let raw = raw.trim();
    if let Some(c) = split_cosmetic(raw) {
        if let Some(m) = c.modifiers.iter().find_map(|m| m.strip_prefix("domain=")) {
            return split_pipe_tokens(m)
                .into_iter()
                .filter(|d| !d.is_empty())
                .map(String::from)
                .collect();
        }
        return domain_items(c.domains)
            .into_iter()
            .filter(|d| !d.is_empty())
            .map(String::from)
            .collect();
    }
    if let (_, Some(opts)) = split_options(raw) {
        for tok in split_option_tokens(opts) {
            if let Some(v) = tok
                .strip_prefix("domain=")
                .or_else(|| tok.strip_prefix("from="))
            {
                return split_pipe_tokens(v)
                    .into_iter()
                    .filter(|d| !d.is_empty())
                    .map(String::from)
                    .collect();
            }
        }
    }
    Vec::new()
}

/// `tok` is the option `name` (any `~` prefix and `=value` ignored, case-insensitive).
fn opt_is(tok: &str, name: &str) -> bool {
    tok.trim_start_matches('~')
        .split('=')
        .next()
        .is_some_and(|n| n.eq_ignore_ascii_case(name))
}

/// The canonical spelling of a network option written under a synonym, keeping `~` and the
/// value. The sources are uBO's option table (`static-filtering-parser.js`, `netOptionTokenDescriptors`,
/// its "synonym" rows) and AdGuard's KB; `None` for a token that needs no change. Options that
/// the engine or the extended parser already read under both names are not listed.
fn canonical_option(tok: &str) -> Option<String> {
    let (neg, body) = match tok.strip_prefix('~') {
        Some(b) => ("~", b),
        None => ("", tok),
    };
    let (name, val) = match body.split_once('=') {
        Some((n, v)) => (n, Some(v)),
        None => (body, None),
    };
    let to = match name.to_ascii_lowercase().as_str() {
        "strict-first-party" => "strict1p",
        "strict-third-party" => "strict3p",
        "queryprune" => "removeparam",
        "responseheader" => "header",
        // uBO: `rewrite` is `redirect`; ABP's `abp-resource:` prefix names the same resources.
        "rewrite" => {
            let v = val?.strip_prefix("abp-resource:").unwrap_or(val?);
            return Some(format!("{neg}redirect={v}"));
        }
        _ => return None,
    };
    Some(match val {
        Some(v) => format!("{neg}{to}={v}"),
        None => format!("{neg}{to}"),
    })
}

/// uBO's per-option checks (`validateNet` in `static-filtering-parser.js`) for the options this
/// converter accepts under several names: `strict1p`/`strict3p` (`realBad = isNegated ||
/// hasValue`), `responseheader`/`header` (`isNegated || hasValue === false`), `removeparam`/
/// `queryprune` (`isNegated ||` another modifier) and `ping`/`beacon` (`hasValue`). `name` is
/// lower case; `None` when the option is fine.
pub fn ubo_option_misuse(name: &str, negated: bool, has_value: bool) -> Option<&'static str> {
    match name {
        "strict1p" | "strict3p" | "strict-first-party" | "strict-third-party"
            if negated || has_value =>
        {
            Some("`$strict-*` takes no `~` and no value")
        }
        "responseheader" | "header" if negated => Some("`$responseheader` cannot be negated"),
        "responseheader" if !has_value => Some("`$responseheader` needs a value"),
        "removeparam" | "queryprune" if negated => Some("`$removeparam` cannot be negated"),
        "ping" | "beacon" if has_value => Some("`$beacon` takes no value"),
        _ => None,
    }
}

/// uBO's check for `$mp4` (`validateNet`): it takes no `~` or value (not tested here) and no other
/// modifier (`modifierType !== 0`: redirect, redirect-rule, empty, removeparam, csp, permissions,
/// replace, urlskip, urltransform, cname, inline-*) in either order, no request type, document type,
/// pop-up or element-hiding option (`requestTypeCount`, `docTypeCount`, `abstractTypeCount`,
/// `behaviorTypeCount`, negated or not, `media` included), and `all` only before it.
pub fn mp4_conflict(tokens: &[&str]) -> Option<&'static str> {
    const OTHER: &[&str] = &[
        "redirect",
        "redirect-rule",
        "rewrite",
        "empty",
        "removeparam",
        "queryprune",
        "csp",
        "permissions",
        "replace",
        "urlskip",
        "urltransform",
        "uritransform",
        "cname",
        "inline-font",
        "inline-script",
        "css",
        "stylesheet",
        "font",
        "image",
        "media",
        "other",
        "script",
        "xhr",
        "xmlhttprequest",
        "ping",
        "beacon",
        "websocket",
        "doc",
        "document",
        "frame",
        "subdocument",
        "object",
        "object-subrequest",
        "popup",
        "popunder",
        "ehide",
        "elemhide",
        "ghide",
        "generichide",
        "shide",
        "specifichide",
    ];
    let mut seen = false;
    let mut has_other = false;
    for t in tokens {
        let n = opt_name(t);
        match n.as_str() {
            "mp4" if seen => return Some("`$mp4` twice"),
            "mp4" => seen = true,
            "all" if seen => return Some("`$mp4` before `$all`"),
            n if OTHER.contains(&n) => has_other = true,
            _ => {}
        }
    }
    (seen && has_other).then_some("`$mp4` with another modifier or request type")
}

fn opt_name(tok: &str) -> String {
    tok.trim_start_matches('~')
        .split('=')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

// ---- detection helpers -------------------------------------------------------------------------

pub(crate) fn looks_like_snitch(s: &str) -> bool {
    let head = &s[..s.len().min(8192)];
    head.contains("denied-remote-domains")
        || head.contains("denied-remote-hosts")
        || (head.contains("\"rules\"") && head.contains("\"action\""))
}

const KNOWN_OPTS: &[&str] = &[
    "third-party",
    "3p",
    "first-party",
    "1p",
    "script",
    "image",
    "stylesheet",
    "css",
    "xhr",
    "xmlhttprequest",
    "subdocument",
    "frame",
    "document",
    "doc",
    "all",
    "domain",
    "important",
    "popup",
    "popunder",
    "media",
    "font",
    "object",
    "ping",
    "websocket",
    "other",
    "redirect",
    "redirect-rule",
    "removeparam",
    "csp",
    "badfilter",
    "match-case",
    "denyallow",
    "from",
    "to",
    "method",
    "replace",
    "cookie",
    "removeheader",
    "jsonprune",
    "inline-script",
    "inline-font",
    "strict-first-party",
    "strict-third-party",
    "strict1p",
    "strict3p",
    "queryprune",
    "beacon",
    "mp4",
    "rewrite",
    "responseheader",
    "header",
    "requestheader",
    "top",
    "network",
    "object-subrequest",
    "empty",
];

pub(crate) fn is_abp_like(line: &str) -> bool {
    if line.starts_with("||")
        || line.starts_with("@@")
        || line.starts_with("##")
        || line.starts_with("#@#")
        || line.starts_with("#?#")
        || split_cosmetic(line).is_some()
        || (line.starts_with('/') && line.ends_with('/') && line.len() > 2)
    {
        return true;
    }
    if let (_, Some(opts)) = split_options(line) {
        return opts
            .split(',')
            .next()
            .is_some_and(|t| KNOWN_OPTS.contains(&opt_name(t).as_str()));
    }
    line.starts_with('|') || line.ends_with('^') || line.starts_with("/")
}

pub(crate) fn is_adguard_only(line: &str) -> bool {
    ["#%#", "#@%#", "#$#", "#@$#", "#$?#", "#?#", "$$", "$@$"]
        .iter()
        .any(|m| line.contains(m))
        || [
            "denyallow=",
            "$app=",
            "$stealth",
            "$network",
            "$urlblock",
            ",to=",
        ]
        .iter()
        .any(|m| line.contains(m))
}

pub(crate) fn is_agh_dns_only(line: &str) -> bool {
    split_options(line).1.is_some_and(|o| {
        o.split(',').any(|t| {
            matches!(
                opt_name(t).as_str(),
                "dnstype" | "dnsrewrite" | "client" | "ctag"
            )
        })
    })
}

// ---- metadata ----------------------------------------------------------------------------------

fn parse_expires(v: &str) -> Option<u64> {
    let v = v.trim();
    let digits: String = v.chars().take_while(char::is_ascii_digit).collect();
    let n: u64 = digits.parse().ok()?;
    let unit = v[digits.len()..].trim_start().to_ascii_lowercase();
    let secs = if unit.starts_with('h') {
        n * 3600
    } else if unit.starts_with('d') || unit.is_empty() {
        n * 86_400
    } else {
        return None;
    };
    Some(secs.clamp(3600, 14 * 86_400))
}

/// Parse `! Title:`-style header comments (also `# Title:` as used by hosts files).
pub(crate) fn scan_meta(content: &str) -> ListMeta {
    let mut m = ListMeta::default();
    for line in content.lines().take(200) {
        let l = line.trim();
        let Some(rest) = l.strip_prefix('!').or_else(|| l.strip_prefix('#')) else {
            continue;
        };
        let Some((k, v)) = rest.split_once(':') else {
            continue;
        };
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        match k.trim().to_ascii_lowercase().as_str() {
            "title" if m.title.is_none() => m.title = Some(v.to_string()),
            "homepage" if m.homepage.is_none() => m.homepage = Some(v.to_string()),
            "version" if m.version.is_none() => m.version = Some(v.to_string()),
            "expires" if m.expires_secs.is_none() => m.expires_secs = parse_expires(v),
            "redirect" if m.redirect.is_none() => m.redirect = Some(v.to_string()),
            _ => {}
        }
    }
    m
}

// ---- preprocessor ------------------------------------------------------------------------------

/// Where a list comes from, which decides the preprocessor tokens (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Origin {
    /// uBO flavour (every list that is not a raw AdGuard source, compiled AdGuard builds
    /// included: AdGuard's compiler already resolved their conditions and hints).
    #[default]
    Ubo,
    /// A raw AdGuard source: tokens and `!+` hints are those of AdGuard for Linux.
    AdguardRaw,
}

impl Origin {
    /// The origin of a list fetched from `url`. Raw AdGuard sources are the AdguardTeam
    /// repositories (`raw.githubusercontent.com`, `github.com` and `cdn.jsdelivr.net/gh/`),
    /// `adguardteam.github.io` and `adguard.com` / `adguard.org` hosts; everything else, notably
    /// the per-product builds on `filters.adtidy.org`, is [`Origin::Ubo`]. The host comes from
    /// the WHATWG URL parser, so userinfo, backslash and query tricks cannot pose as AdGuard.
    pub fn of_url(url: &str) -> Origin {
        let Ok(u) = url::Url::parse(url.trim()) else {
            return Origin::Ubo;
        };
        let Some(host) = u.host_str() else {
            return Origin::Ubo;
        };
        let host = host.trim_end_matches('.');
        let mut seg = u.path_segments().into_iter().flatten();
        let team = |s: Option<&str>| s.is_some_and(|o| o.eq_ignore_ascii_case("adguardteam"));
        let domain = |d: &str| host == d || host.ends_with(&format!(".{d}"));
        let raw = matches!(u.scheme(), "http" | "https")
            && match host {
                "raw.githubusercontent.com" | "github.com" => team(seg.next()),
                "cdn.jsdelivr.net" => seg.next() == Some("gh") && team(seg.next()),
                "adguardteam.github.io" => true,
                _ => domain("adguard.com") || domain("adguard.org"),
            };
        if raw {
            Origin::AdguardRaw
        } else {
            Origin::Ubo
        }
    }
}

/// Is the list at `url` written in AdGuard syntax (so its `##` / `#@#` rules carry AdGuard's
/// meaning for `:matches-css` and a target-less `:xpath`, see [`ConvertOptions::adguard_syntax`])?
/// True for a raw AdGuard source ([`Origin::AdguardRaw`]) and for the `filters.adtidy.org` builds
/// made for AdGuard's own products (`/extension/{chromium,firefox,edge,opera,safari}/`,
/// `/windows/`, `/mac/`, `/android/`, `/ios/`, `/linux/`, `/cli/`). `/extension/ublock/` builds are
/// AdGuard's translation to uBO syntax (extended `#?#` rules come out as `##`, `#$?#{remove}` as
/// `:remove()`, argument text untouched) and read as uBO's. Anything else is uBO syntax.
pub fn url_is_adguard_syntax(url: &str) -> bool {
    if Origin::of_url(url) == Origin::AdguardRaw {
        return true;
    }
    let Ok(u) = url::Url::parse(url.trim()) else {
        return false;
    };
    if !matches!(u.scheme(), "http" | "https")
        || u.host_str().map(|h| h.trim_end_matches('.')) != Some("filters.adtidy.org")
    {
        return false;
    }
    let mut seg = u.path_segments().into_iter().flatten();
    match seg.next() {
        Some("extension") => matches!(
            seg.next(),
            Some("chromium" | "firefox" | "edge" | "opera" | "safari")
        ),
        Some("windows" | "mac" | "android" | "ios" | "linux" | "cli") => true,
        _ => false,
    }
}

/// The preprocessor environment of one list.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PreTokens {
    pub origin: Origin,
    /// The list is trusted (uBO origin: `cap_html_filtering`).
    pub trusted: bool,
    /// The one browser variant (a single bit, see [`crate::variant`]) the `env_*` and
    /// `adguard_ext_*` tokens are evaluated for; [`PreTokens::mask_of`] runs every variant.
    pub variant: u8,
}

impl PreTokens {
    pub(crate) fn new(origin: Origin, trusted: bool) -> Self {
        PreTokens {
            origin,
            trusted,
            variant: crate::variant::DEFAULT,
        }
    }

    /// The condition `expr` of an `!#if` as the mask of the variants it holds for; `None` when
    /// it is unknown (uBO origin: a token uBO does not know, an expression it cannot read).
    fn mask_of(self, expr: &str) -> Option<u8> {
        let mut mask = 0u8;
        for bit in 0..8 {
            let v = 1u8 << bit;
            // Unknown is the same for every variant: no token's knownness depends on it.
            if eval_cond(expr, PreTokens { variant: v, ..self })? {
                mask |= v;
            }
        }
        Some(mask)
    }

    /// uBO's preparser environment (`preparserTokens` in static-filtering-parser.js against the
    /// flavour soup of vapi-common.js: `ublock` and `ipaddress` always, `chromium` here): the
    /// value of one token, `None` for a token uBO does not know (a `cap_*` token it does not
    /// know is known-false).
    fn ubo_token(&self, name: &str) -> Option<bool> {
        Some(match name {
            "ext_ublock" | "cap_ipaddress" => true,
            n if crate::variant::token_mask(n).is_some() => {
                crate::variant::token_mask(n).is_some_and(|m| m & self.variant != 0)
            }
            "cap_html_filtering" => self.trusted,
            "ext_ubol"
            | "ext_devbuild"
            | "env_brave"
            | "env_legacy"
            | "env_mv3"
            | "false"
            | "ext_abp"
            | "adguard"
            | "adguard_app_android"
            | "adguard_app_cli"
            | "adguard_app_ios"
            | "adguard_app_mac"
            | "adguard_app_windows"
            | "adguard_ext_android_cb"
            | "adguard_ext_chromium_mv3" => false,
            n if n.starts_with("cap_") => false,
            _ => return None,
        })
    }

    /// AdGuard for Linux's constants; any other token is false (FiltersDownloader
    /// `resolveConditionConstant`).
    fn ag_value(&self, name: &[u8]) -> bool {
        match name {
            b"adguard" | b"adguard_app_cli" => true,
            b"cap_html_filtering" => self.trusted,
            // AdGuard's extension flavours follow the browser, as uBO maps them.
            n if n.starts_with(b"adguard_ext_") => std::str::from_utf8(n)
                .ok()
                .and_then(crate::variant::token_mask)
                .is_some_and(|m| m & self.variant != 0),
            _ => false,
        }
    }

    /// Whether `!+ PLATFORM(..)` hints apply.
    fn hints(&self) -> bool {
        self.origin == Origin::AdguardRaw
    }
}

/// Platform AdGuard calls this product (AdGuard for Linux, the CoreLibs CLI).
const HINT_PLATFORM: &str = "cli";

/// Whether the line right after the `!+` hint line `t` is kept (FiltersCompiler `isPlatformSupported`): every `PLATFORM(..)` must list the
/// platform and every `NOT_PLATFORM(..)` must not (`corelibs` stands for windows, mac, cli, android).
fn hint_keeps_rule(t: &str) -> bool {
    let list_has = |args: &str| {
        args.split(',')
            .map(str::trim)
            .any(|p| p.eq_ignore_ascii_case(HINT_PLATFORM) || p.eq_ignore_ascii_case("corelibs"))
    };
    let (mut listed, mut any_listed, mut excluded) = (false, false, false);
    let mut rest = t.trim_start_matches("!+");
    while let Some(at) = rest.find("PLATFORM(") {
        let negated = rest[..at].ends_with("NOT_");
        let args = &rest[at + "PLATFORM(".len()..];
        let (list, after) = args.split_once(')').unwrap_or((args, ""));
        if negated {
            excluded |= list_has(list);
        } else {
            any_listed = true;
            listed |= list_has(list);
        }
        rest = after;
    }
    (!any_listed || listed) && !excluded
}

struct Cond<'a> {
    s: &'a [u8],
    i: usize,
    tokens: PreTokens,
}

impl Cond<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn or(&mut self) -> bool {
        let mut v = self.and();
        loop {
            self.ws();
            if self.s[self.i..].starts_with(b"||") {
                self.i += 2;
                let r = self.and();
                v = v || r;
            } else {
                return v;
            }
        }
    }
    fn and(&mut self) -> bool {
        let mut v = self.not();
        loop {
            self.ws();
            if self.s[self.i..].starts_with(b"&&") {
                self.i += 2;
                let r = self.not();
                v = v && r;
            } else {
                return v;
            }
        }
    }
    fn not(&mut self) -> bool {
        self.ws();
        if self.s.get(self.i) == Some(&b'!') {
            self.i += 1;
            return !self.not();
        }
        if self.s.get(self.i) == Some(&b'(') {
            self.i += 1;
            let v = self.or();
            self.ws();
            if self.s.get(self.i) == Some(&b')') {
                self.i += 1;
            }
            return v;
        }
        let st = self.i;
        while self.i < self.s.len()
            && (self.s[self.i].is_ascii_alphanumeric() || self.s[self.i] == b'_')
        {
            self.i += 1;
        }
        if st == self.i {
            self.i = (self.i + 1).min(self.s.len()); // garbage: consume to guarantee progress
            return false;
        }
        self.tokens.ag_value(&self.s[st..self.i])
    }
}

/// uBO's `preparser.evaluateExpr`: `token (&& token | || token)*`, one optional pair of outer
/// parentheses, evaluated left to right. `None` is "unknown" (a token uBO does not know, or an
/// expression it cannot read): uBO then keeps both branches of the block.
fn ubo_eval(expr: &str, tokens: PreTokens) -> Option<bool> {
    let token = |t: &str| -> Option<bool> {
        let (not, name) = t.strip_prefix('!').map_or((false, t), |r| (true, r));
        tokens.ubo_token(name).map(|v| v != not)
    };
    let mut expr = expr.trim();
    if expr.starts_with('(') && expr.ends_with(')') {
        expr = &expr[1..expr.len() - 1];
    }
    // Split like /(?:(?:&&|\|\|)\s+)?\S+/g.
    let mut parts: Vec<(Option<&str>, &str)> = Vec::new();
    let mut rest = expr.trim_start();
    while !rest.is_empty() {
        let op = ["&&", "||"].into_iter().find(|o| {
            rest.strip_prefix(o)
                .is_some_and(|r| r.starts_with(char::is_whitespace) && !r.trim_start().is_empty())
        });
        let (op, body) = match op {
            Some(o) => (Some(o), rest[o.len()..].trim_start()),
            None => (None, rest),
        };
        let end = body.find(char::is_whitespace).unwrap_or(body.len());
        parts.push((op, &body[..end]));
        rest = body[end..].trim_start();
    }
    let (first_op, first) = *parts.first()?;
    if first_op.is_some() || first.starts_with(['|', '&']) {
        return None;
    }
    let mut result = token(first);
    for &(op, t) in &parts[1..] {
        let state = token(t)?;
        result = match op? {
            "||" => Some(result == Some(true) || state),
            _ => result.map(|r| r && state),
        };
    }
    result
}

/// `Some(value)` of an `!#if` expression; `None` when the list's origin leaves it unknown.
fn eval_cond(expr: &str, tokens: PreTokens) -> Option<bool> {
    match tokens.origin {
        Origin::Ubo => ubo_eval(expr, tokens),
        Origin::AdguardRaw => Some(
            Cond {
                s: expr.as_bytes(),
                i: 0,
                tokens,
            }
            .or(),
        ),
    }
}

/// Names of `!#include` targets in `content`.
pub fn find_includes(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|l| l.trim().strip_prefix("!#include"))
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// What the preprocessor made of one source line (see [`preprocess_trace`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pre {
    /// Handed to rule conversion (an included rule carries its `!#include` line's number).
    Active,
    /// Inside a branch whose `!#if` is false.
    Inactive,
    /// Handed to rule conversion, but only for the browser variants of the mask (see
    /// [`crate::variant`]).
    Variant(u8),
    /// `!#if`, `!#else`, `!#endif` or `!#include`.
    Directive,
}

#[allow(clippy::too_many_arguments)]
fn preprocess_into<'a>(
    content: &'a str,
    includes: &'a HashMap<String, String>,
    depth: usize,
    budget: &mut usize,
    base_line: Option<usize>,
    tokens: PreTokens,
    keep_next: &mut bool,
    out: &mut Vec<(usize, &'a str, u8)>,
    mut trace: Option<&mut Vec<(usize, &'a str, Pre)>>,
) {
    // Stack of (variants this branch is active for, variants a branch was taken for, variants the
    // parent is active for, condition known). An unknown condition (uBO origin) keeps both
    // branches, like uBO's `splitter`.
    type Frame = (u8, u8, u8, bool);
    let mut stack: Vec<Frame> = Vec::new();
    let mask = |s: &Vec<Frame>| s.last().map_or(ALL, |t| t.0);
    let active = |s: &Vec<Frame>| mask(s) != 0;
    for (n, line) in content.lines().enumerate() {
        let t = line.trim();
        if base_line.is_none() {
            // Directives and inactive lines of the list itself (not of an include) are traced.
            if let Some(tr) = trace.as_deref_mut() {
                let directive = t.starts_with("!#if")
                    || t.starts_with("!#else")
                    || t.starts_with("!#endif")
                    || t.starts_with("!#include");
                if directive {
                    tr.push((n + 1, line, Pre::Directive));
                } else if !active(&stack) {
                    tr.push((n + 1, line, Pre::Inactive));
                }
            }
        }
        if let Some(rest) = t.strip_prefix("!#if") {
            let parent = mask(&stack);
            match tokens.mask_of(rest) {
                Some(v) => stack.push((parent & v, parent & v, parent, true)),
                None => stack.push((parent, parent, parent, false)),
            }
        } else if t.starts_with("!#else") {
            if let Some(top) = stack.last_mut() {
                if top.3 {
                    let v = top.2 & !top.1;
                    *top = (v, top.1 | v, top.2, true);
                }
            }
        } else if t.starts_with("!#endif") {
            stack.pop();
        } else if let Some(path) = t.strip_prefix("!#include") {
            if active(&stack) && depth < MAX_INCLUDE_DEPTH && *budget > 0 {
                if let Some(inc) = includes.get(path.trim()) {
                    *budget -= 1;
                    preprocess_into(
                        inc,
                        includes,
                        depth + 1,
                        budget,
                        Some(base_line.unwrap_or(n + 1)),
                        tokens,
                        keep_next,
                        out,
                        trace.as_deref_mut(),
                    );
                }
            }
        } else if active(&stack) && tokens.hints() && t.starts_with("!+") {
            // FiltersCompiler reads the hint of the line right before a rule, after conditions
            // and includes are resolved: only the last of stacked hints counts, and a comment or
            // blank line in between cancels it. Directives and inactive lines are transparent.
            *keep_next = hint_keeps_rule(t);
        } else if active(&stack) {
            let keep = std::mem::replace(keep_next, true);
            if !keep && !t.is_empty() && !t.starts_with('!') {
                if base_line.is_none() {
                    if let Some(tr) = trace.as_deref_mut() {
                        tr.push((n + 1, line, Pre::Inactive));
                    }
                }
                continue;
            }
            let at = base_line.unwrap_or(n + 1);
            let m = mask(&stack);
            out.push((at, line, m));
            if let Some(tr) = trace.as_deref_mut() {
                tr.push((
                    at,
                    line,
                    if m == ALL {
                        Pre::Active
                    } else {
                        Pre::Variant(m)
                    },
                ));
            }
        }
    }
}

/// The preprocessor's decision for every line of `content`, in source order: directives and
/// inactive lines of the list itself, and every active line (included rules carry the number of
/// their `!#include` line). Same evaluation as [`convert`](super::convert).
pub(crate) fn preprocess_trace<'a>(
    content: &'a str,
    includes: &'a HashMap<String, String>,
    tokens: PreTokens,
) -> Vec<(usize, &'a str, Pre)> {
    let mut out = Vec::new();
    let mut trace = Vec::new();
    preprocess_into(
        content,
        includes,
        0,
        &mut { MAX_INCLUDES },
        None,
        tokens,
        &mut true,
        &mut out,
        Some(&mut trace),
    );
    trace
}

/// Evaluate `!#if` / `!#else` / `!#endif`, splice `!#include`s from `includes`, and parse header
/// metadata, for an untrusted list. Returns the resulting text.
pub fn preprocess_and_meta(
    content: &str,
    includes: &HashMap<String, String>,
) -> (String, ListMeta) {
    preprocess_and_meta_for(content, includes, false, Origin::Ubo)
}

/// Like [`preprocess_and_meta`] for a list of `origin`; `trusted` lists see `cap_html_filtering`
/// as true (uBO origin).
pub fn preprocess_and_meta_for(
    content: &str,
    includes: &HashMap<String, String>,
    trusted: bool,
    origin: Origin,
) -> (String, ListMeta) {
    let mut lines = Vec::new();
    preprocess_into(
        content,
        includes,
        0,
        &mut { MAX_INCLUDES },
        None,
        PreTokens::new(origin, trusted),
        &mut true,
        &mut lines,
        None,
    );
    // The text the default browser sees; the other variants' lines are built apart (see
    // [`convert_abp`]).
    let text: String = lines
        .iter()
        .filter(|(_, _, m)| m & crate::variant::DEFAULT != 0)
        .flat_map(|(_, l, _)| [*l, "\n"])
        .collect();
    (text, scan_meta(content))
}

// ---- rule processing ---------------------------------------------------------------------------

pub(crate) enum Rule {
    /// Rules to emit; `true` if rewritten from the input.
    Emit(Vec<String>, bool),
    Ext(ExtRule),
    /// Part of the line is emitted, the rest handed off (an ABP snippet rule with several calls,
    /// only some of which map to a scriptlet).
    Split(Vec<String>, ExtRule),
    Error(&'static str),
}

fn network_rule(t: &str) -> Rule {
    // AdGuard Home's DNS modifiers: enforced on the host of a request (see `crate::dnsrules`).
    if crate::dnsrules::is_dns_line(t) {
        return match crate::dnsrules::DnsRule::parse(t) {
            Ok(_) => Rule::Ext(ExtRule::new(ExtKind::Dns, t)),
            Err(_) => Rule::Error("invalid DNS rule"),
        };
    }
    let (pattern, Some(opts)) = split_options(t) else {
        // A rule with no pattern (`||`, `@@`) would match every request.
        if t.trim_matches(['|', '^', '*', '@']).is_empty() {
            return Rule::Error("empty pattern");
        }
        // The engine's own option splitter takes the `$` of a closing `$/` for an option
        // separator ("unrecognised option"); `\z` is the same end-of-text anchor.
        let at = if t.starts_with("@@") { "@@" } else { "" };
        let body = &t[at.len()..];
        // An odd run of backslashes escapes the `$`; an even one leaves it an anchor.
        let slashes = body
            .bytes()
            .rev()
            .skip(2)
            .take_while(|&b| b == b'\\')
            .count();
        if body.len() > 3 && body.starts_with('/') && body.ends_with("$/") && slashes % 2 == 0 {
            return Rule::Emit(vec![format!("{at}{}\\z/", &body[..body.len() - 2])], true);
        }
        return Rule::Emit(vec![t.to_string()], false);
    };
    let (exception, bare) = match pattern.strip_prefix("@@") {
        Some(p) => (true, p),
        None => (false, pattern),
    };
    let mut toks: Vec<String> = split_option_tokens(opts)
        .into_iter()
        .map(|s| s.trim().to_string())
        .collect();
    // Normalisation: `reason=` is metadata, `uritransform` is AdGuard's `urltransform`, and
    // `rewrite=abp-resource:x` is `redirect=x`.
    let mut changed = false;
    let before = toks.len();
    toks.retain(|t| !opt_is(t, "reason"));
    changed |= toks.len() != before;
    // `mp4` is `media,redirect=noopmp4-1s` (uBO's parser; AdGuard's KB says the same). Block-only.
    if let Some(i) = toks.iter().position(|t| opt_is(t, "mp4")) {
        if exception || toks[i].starts_with('~') || toks[i].contains('=') {
            return Rule::Error("`$mp4` only works on a blocking rule, without `~` or a value");
        }
        let refs: Vec<&str> = toks.iter().map(String::as_str).collect();
        if let Some(why) = mp4_conflict(&refs) {
            return Rule::Error(why);
        }
        toks.splice(
            i..=i,
            ["media".to_string(), "redirect=noopmp4-1s".to_string()],
        );
        changed = true;
    }
    for t in &toks {
        let (neg, body) = t
            .strip_prefix('~')
            .map_or((false, t.as_str()), |b| (true, b));
        let (name, val) = body
            .split_once('=')
            .map_or((body, false), |(n, _)| (n, true));
        if let Some(why) = ubo_option_misuse(&name.to_ascii_lowercase(), neg, val) {
            return Rule::Error(why);
        }
    }
    for t in toks.iter_mut() {
        if let Some(c) = canonical_option(t) {
            *t = c;
            changed = true;
        } else if let Some(v) = t.strip_prefix("uritransform=") {
            *t = format!("urltransform={v}");
            changed = true;
        } else if t == "uritransform" {
            *t = "urltransform".into();
            changed = true;
        } else if t == "empty" {
            // AdGuard's deprecated `$empty` is `$redirect=nooptext`.
            *t = "redirect=nooptext".into();
            changed = true;
        }
    }
    let has = |toks: &[String], n: &str| toks.iter().any(|t| opt_is(t, n) && !t.starts_with('~'));
    let norm = if changed {
        format!(
            "{pattern}{}",
            if toks.is_empty() {
                String::new()
            } else {
                format!("${}", toks.join(","))
            }
        )
    } else {
        t.to_string()
    };
    let ext = |k: ExtKind| Rule::Ext(ExtRule::new(k, &norm));
    // uBO's `$inline-script` / `$inline-font` are request types of their own: a rule may name
    // other types too (`*$1p,inline-script,script,domain=x`), which then block as usual. The
    // blocking half stays with the engine, the inline half goes to the extended index with the
    // options that judge a document (party, `domain`, ...) and no request type.
    if toks
        .iter()
        .any(|t| matches!(opt_name(t).as_str(), "inline-script" | "inline-font"))
    {
        const TYPES: &[&str] = &[
            "script",
            "image",
            "stylesheet",
            "css",
            "font",
            "media",
            "object",
            "object-subrequest",
            "xhr",
            "xmlhttprequest",
            "ping",
            "beacon",
            "websocket",
            "other",
            "subdocument",
            "frame",
            "document",
            "doc",
            "all",
        ];
        let is_type = |t: &String| TYPES.contains(&opt_name(t).as_str());
        let is_inline =
            |t: &String| matches!(opt_name(t).as_str(), "inline-script" | "inline-font");
        let at = if exception { "@@" } else { "" };
        let rule = |toks: Vec<&String>| {
            let o: Vec<&str> = toks.iter().map(|t| t.as_str()).collect();
            format!("{at}{bare}${}", o.join(","))
        };
        let inline = ExtRule::new(
            ExtKind::Csp,
            &rule(toks.iter().filter(|t| !is_type(t)).collect()),
        );
        if toks.iter().any(|t| is_type(t) && !t.starts_with('~')) {
            let engine = rule(toks.iter().filter(|t| !is_inline(t)).collect());
            return Rule::Split(vec![engine], inline);
        }
        return Rule::Ext(inline);
    }
    for tok in &toks {
        let kind = match opt_name(tok).as_str() {
            "replace" => ExtKind::Replace,
            "jsonprune" => ExtKind::JsonPrune,
            "xmlprune" => ExtKind::XmlPrune,
            "cookie" => ExtKind::Cookie,
            "removeheader" => ExtKind::RemoveHeader,
            "hls" => ExtKind::Hls,
            "permissions" => ExtKind::Permissions,
            "csp" | "inline-script" | "inline-font" => ExtKind::Csp,
            "referrerpolicy" => ExtKind::ReferrerPolicy,
            "urltransform" => ExtKind::UrlTransform,
            "method" => ExtKind::Method,
            "header" | "requestheader" => ExtKind::Header,
            _ => continue,
        };
        return ext(kind);
    }
    if has(&toks, "popunder") {
        return ext(ExtKind::Popunder);
    }
    if has(&toks, "popup") {
        if has(&toks, "document") || has(&toks, "doc") || has(&toks, "all") {
            toks.retain(|t| !opt_is(t, "popup"));
            changed = true;
        } else {
            return ext(ExtKind::Popup);
        }
    }
    let join_opts = |toks: &[String]| {
        if toks.is_empty() {
            String::new()
        } else {
            format!("${}", toks.join(","))
        }
    };
    let neg_or_empty =
        |v: &str| v.is_empty() || v.split('|').any(|d| d.starts_with('~') || d.is_empty());

    // $denyallow=a|b: "the rule applies except to requests for those hosts". Not expressible
    // exactly with native syntax: an `@@||a^` exception would also unblock `a` for every *other*
    // rule in the same scope, silently changing decisions. So it is handed off, never approximated.
    if toks.iter().any(|t| opt_is(t, "denyallow")) {
        return ext(ExtKind::DenyAllow);
    }
    // $to=a|b with a match-all pattern: block those hosts under the remaining options.
    if let Some(i) = toks.iter().position(|t| opt_is(t, "to")) {
        let val = toks[i]
            .split_once('=')
            .map(|x| x.1)
            .unwrap_or("")
            .to_string();
        if !matches!(bare, "" | "*" | "|" | "||") || neg_or_empty(&val) {
            return ext(ExtKind::To);
        }
        toks.remove(i);
        let rules = val
            .split('|')
            .map(|d| {
                format!(
                    "{}||{d}^{}",
                    if exception { "@@" } else { "" },
                    join_opts(&toks)
                )
            })
            .collect();
        return Rule::Emit(rules, true);
    }
    if changed {
        if toks.is_empty() && bare.trim_matches(['|', '^', '*']).is_empty() {
            return Rule::Error("empty pattern");
        }
        let at = if exception { "@@" } else { "" };
        return Rule::Emit(vec![format!("{at}{bare}{}", join_opts(&toks))], true);
    }
    Rule::Emit(vec![t.to_string()], false)
}

/// Split quote-aware, comma-separated scriptlet arguments (empty ones keep their position).
fn split_args(s: &str) -> Vec<String> {
    let (mut args, mut cur, mut quote) = (Vec::new(), String::new(), None::<char>);
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quote) {
            ('\\', _) => {
                cur.push(c);
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            ('\'' | '"', None) => quote = Some(c),
            (q, Some(open)) if q == open => quote = None,
            (',', None) => args.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
    }
    args.push(cur.trim().to_string());
    // Empty arguments in the middle hold a position (`'x', '', 'url'` leaves the second
    // parameter at its default); only trailing ones carry nothing.
    while args.last().is_some_and(String::is_empty) {
        args.pop();
    }
    args
}

/// `remove: true` (any spacing, case, trailing `;`): AdGuard's "remove the element" declaration.
fn is_remove_decl(style: &str) -> bool {
    let n: String = style
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ';')
        .collect();
    n.eq_ignore_ascii_case("remove:true")
}

/// The selector of `sel:style(remove: true)`, or `None` for any other body.
fn remove_form(body: &str) -> Option<&str> {
    let b = body.trim_end();
    let i = b.rfind(":style(")?;
    let inner = b[i + 7..].strip_suffix(')')?;
    (is_remove_decl(inner) && !b[..i].trim().is_empty()).then(|| b[..i].trim_end())
}

/// AdGuard's backward-compatible attribute form of extended selectors, rewritten to the pseudo-class
/// form: `div[-ext-has=".ad"]` is `div:has(.ad)`, `[-ext-contains="x"]` is `:has-text(x)`,
/// `[-ext-matches-css="…"]` (and `-before` / `-after`) is `:matches-css(…)`. Only a bracket that
/// starts with `-ext-` and names one of those is touched, so a class like `.x-ext-has` or an attribute
/// like `[class*="-ext-has"]` stays as written, as does anything inside quotes.
/// `None` when nothing changed.
pub fn legacy_ext_to_pseudo(sel: &str) -> Option<String> {
    if !sel.contains("[-ext-") {
        return None;
    }
    let b = sel.as_bytes();
    let mut out = String::with_capacity(sel.len());
    let (mut i, mut last, mut changed) = (0, 0, false);
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            b'[' => {
                let end = bracket_end(b, i);
                if let Some(p) = end.and_then(|e| legacy_bracket(&sel[i + 1..e - 1])) {
                    out.push_str(&sel[last..i]);
                    out.push_str(&p);
                    last = end.unwrap_or(i);
                    changed = true;
                }
                i = end.unwrap_or(i + 1);
            }
            _ => i += 1,
        }
    }
    if !changed {
        return None;
    }
    out.push_str(&sel[last.min(sel.len())..]);
    Some(out)
}

/// Index just past the `]` closing the bracket opened at `open` (quotes and escapes honoured).
fn bracket_end(b: &[u8], open: usize) -> Option<usize> {
    let mut i = open + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b']' => return Some(i + 1),
            _ => {}
        }
        i += 1;
    }
    None
}

/// `-ext-has="x"` (the inside of a bracket) as `:has(x)`.
fn legacy_bracket(inner: &str) -> Option<String> {
    let rest = inner.trim().strip_prefix("-ext-")?;
    let (name, val) = rest.split_once('=')?;
    let pseudo = match name.trim() {
        "has" => "has",
        "contains" | "has-text" => "has-text",
        "matches-css" => "matches-css",
        "matches-css-before" => "matches-css-before",
        "matches-css-after" => "matches-css-after",
        _ => return None,
    };
    let val = val.trim();
    let q = val.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let body = val.strip_prefix(q)?.strip_suffix(q)?;
    // The quote that wraps the value is the only escape the old syntax has.
    let esc = format!("\\{q}");
    let mut arg = body.replace(&esc, &q.to_string());
    if !balanced_parens(&arg) {
        if pseudo != "has-text" || arg.starts_with('/') {
            return None;
        }
        // Plain text with a stray parenthesis: a regex that matches the same text.
        arg = format!("/{}/", regex_escape(&arg));
    }
    Some(format!(":{pseudo}({arg})"))
}

/// What AdGuard's extended-CSS syntax (`#?#`, `#$?#` and their exceptions) means where uBO's `##`
/// differs, written into the rule itself so every later stage (the engine, the extended index, the
/// in-page evaluator) sees one meaning: a rule that starts with `:xpath(` is evaluated from `body`
/// (uBO: from the document), and a `:matches-css` value that is not a `/regex/` is a
/// case-insensitive whole-value pattern (uBO: case-sensitive), written as `/^...$/i`.
/// `None` when nothing changed.
pub fn ag_semantics(body: &str) -> Option<String> {
    let mut out = body.to_string();
    let mut changed = false;
    if out.trim_start().starts_with(":xpath(") {
        out = format!("body{}", out.trim_start());
        changed = true;
    }
    let mut from = 0;
    while let Some(rel) = out[from..].find(":matches-css") {
        let at = from + rel;
        let mut i = at + ":matches-css".len();
        for suffix in ["-before", "-after"] {
            if out[i..].starts_with(suffix) {
                i += suffix.len();
                break;
            }
        }
        if !out[i..].starts_with('(') {
            from = i;
            continue;
        }
        let Some(close) = matching_paren(&out, i) else {
            break;
        };
        if let Some(arg) = css_arg_case_insensitive(&out[i + 1..close]) {
            out.replace_range(i + 1..close, &arg);
            changed = true;
            from = i + 1 + arg.len();
        } else {
            from = close;
        }
    }
    changed.then_some(out)
}

/// Index of the `)` closing the `(` at `open` (escapes and quotes honoured).
fn matching_paren(s: &str, open: usize) -> Option<usize> {
    let b = s.as_bytes();
    let (mut depth, mut i) = (0i32, open);
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// `[pseudo,] name: value` with a literal or `*` wildcard value as `[pseudo,] name: /^re$/i`.
fn css_arg_case_insensitive(arg: &str) -> Option<String> {
    let mut a = arg.trim();
    let quoted = a
        .chars()
        .next()
        .filter(|c| (*c == '"' || *c == '\'') && a.len() > 1 && a.ends_with(*c));
    let unescaped;
    if let Some(q) = quoted {
        unescaped = a[1..a.len() - 1].replace(&format!("\\{q}"), &q.to_string());
        a = &unescaped;
    }
    let mut pseudo = "";
    let mut d = a;
    if let Some((head, rest)) = a.split_once(',') {
        let h = head.trim().trim_start_matches(':');
        if !h.is_empty()
            && h.bytes().all(|c| c.is_ascii_alphabetic() || c == b'-')
            && rest.contains(':')
        {
            pseudo = head.trim();
            d = rest;
        }
    }
    let (name, value) = d.split_once(':')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut v = value.trim();
    let vq = v
        .chars()
        .next()
        .filter(|c| (*c == '"' || *c == '\'') && v.len() > 1 && v.ends_with(*c));
    let vu;
    if let Some(q) = vq {
        vu = v[1..v.len() - 1].replace(&format!("\\{q}"), &q.to_string());
        v = &vu;
    }
    // Already a `/regex/flags`: nothing to translate.
    if let Some(rest) = v.strip_prefix('/') {
        if let Some(end) = rest.rfind('/') {
            if end > 0
                && rest[end + 1..]
                    .bytes()
                    .all(|c| matches!(c, b'i' | b'm' | b'u'))
            {
                return None;
            }
        }
    }
    let mut re = String::from("^");
    for c in v.chars() {
        match c {
            '*' => re.push_str(".*"),
            '.' | '+' | '?' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\' => {
                re.push('\\');
                re.push(c);
            }
            _ => re.push(c),
        }
    }
    re.push('$');
    let head = if pseudo.is_empty() {
        String::new()
    } else {
        format!("{pseudo}, ")
    };
    Some(format!("{head}{name}: /{re}/i"))
}

fn balanced_parens(s: &str) -> bool {
    let (mut depth, mut it) = (0i32, s.chars());
    while let Some(c) = it.next() {
        match c {
            '\\' => {
                it.next();
            }
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        if "\\.*+?()|[]{}^$/".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `ag`: the list is AdGuard's (see [`ConvertOptions::adguard_syntax`]).
fn cosmetic_rule(t: &str, c: &Cosmetic<'_>, ag: bool) -> Rule {
    if c.has_location_modifiers() {
        return Rule::Ext(ExtRule::new(ExtKind::CosmeticLocation, t));
    }
    // adblock-rust drops regex hostnames silently (the rest of the list is then applied too
    // widely or narrowly), so such a rule never goes to the engine.
    if c.is_location() {
        return Rule::Ext(ExtRule::new(ExtKind::CosmeticLocation, t));
    }
    cosmetic_rule_inner(t, c, ag, false)
}

/// `raw_form`: the body is already in the form to emit (no AdGuard rewrite).
fn cosmetic_rule_inner(t: &str, c: &Cosmetic<'_>, ag: bool, raw_form: bool) -> Rule {
    let exception = c.sep.starts_with("#@");
    // AdGuard's old attribute form (`[-ext-has="x"]`) becomes `:has(x)` before anything else looks at the rule.
    if matches!(
        c.sep,
        "##" | "#@#" | "#?#" | "#@?#" | "#$#" | "#@$#" | "#$?#" | "#@$?#"
    ) && !c.body.starts_with('^')
    {
        if let Some(body) = legacy_ext_to_pseudo(c.body) {
            let t2 = format!("{}{}{}{body}", c.prefix, c.domains, c.sep);
            let c2 = Cosmetic {
                domains: c.domains,
                sep: c.sep,
                body: &body,
                modifiers: c.modifiers.clone(),
                prefix: c.prefix,
            };
            return match cosmetic_rule_inner(&t2, &c2, ag, raw_form) {
                Rule::Emit(r, _) => Rule::Emit(r, true),
                o => o,
            };
        }
    }
    // AdGuard's `:xpath` and `:matches-css` mean something else than uBO's. The rewrite is written
    // into the rule so every later stage sees one meaning. It applies to the extended-CSS
    // separators (`#?#` family: AdGuard syntax by itself) and, in an AdGuard list, to `##` too
    // (AdGuard lists write most extended rules that way). An exception names a rule by its text,
    // and the rule it cancels may stand in either form (AdGuard's rewritten, uBO's as written, or
    // in a user's list typed against the original), so an exception is emitted in both.
    let ext_sep = matches!(c.sep, "#?#" | "#@?#" | "#$?#" | "#@$?#");
    if !raw_form && !c.body.starts_with('^') && (ext_sep || ag || exception) {
        if let Some(body) = ag_semantics(c.body) {
            let t2 = format!("{}{}{}{body}", c.prefix, c.domains, c.sep);
            let c2 = Cosmetic {
                domains: c.domains,
                sep: c.sep,
                body: &body,
                modifiers: c.modifiers.clone(),
                prefix: c.prefix,
            };
            let rewritten = cosmetic_rule_inner(&t2, &c2, ag, true);
            if !exception {
                return match rewritten {
                    Rule::Emit(r, _) => Rule::Emit(r, true),
                    o => o,
                };
            }
            return match (rewritten, cosmetic_rule_inner(t, c, ag, true)) {
                (Rule::Emit(mut a, _), Rule::Emit(b, _)) => {
                    a.extend(b);
                    Rule::Emit(a, true)
                }
                (r, _) => r,
            };
        }
    }
    if let Some(hosts) = c.plain_modifier_domains() {
        // `[$domain=a.com|b.com]##sel` is `a.com,b.com##sel`.
        let t2 = format!("{hosts}{}{}", c.sep, c.body);
        let c2 = Cosmetic {
            domains: &hosts,
            sep: c.sep,
            body: c.body,
            modifiers: Vec::new(),
            prefix: "",
        };
        return match cosmetic_rule(&t2, &c2, ag) {
            Rule::Emit(r, _) => Rule::Emit(r, true),
            o => o,
        };
    }
    let ext = |k: ExtKind| Rule::Ext(ExtRule::new(k, t));
    match c.sep {
        "$$" => ext(ExtKind::HtmlFilter),
        "##" | "#@#" if c.body.starts_with('^') => ext(ExtKind::HtmlFilter),
        "##" | "#@#" | "#?#" | "#@?#" => match remove_form(c.body) {
            // `sel:style(remove: true)` is the remove action, not a style declaration.
            Some(sel) => Rule::Emit(vec![format!("{}{}{sel}:remove()", c.domains, c.sep)], true),
            None => Rule::Emit(vec![t.to_string()], false),
        },
        "#$#" | "#@$#" | "#$?#" | "#@$?#" => {
            let body = c.body.trim();
            // `#$#` is AdGuard's CSS injection (`sel { style }`) or an ABP snippet (`name args`).
            let css = c.sep.contains('?') || is_css_injection(body);
            match (body.find('{'), body.ends_with('}')) {
                // The engine's `:style()` cannot carry an at-rule: a media-query block goes to
                // the extended rules, which apply the style under the query in the page.
                (Some(_), true)
                    if css
                        && body
                            .get(..6)
                            .is_some_and(|h| h.eq_ignore_ascii_case("@media")) =>
                {
                    ext(ExtKind::ExtendedCss)
                }
                (Some(open), true) if css => {
                    let sel = body[..open].trim();
                    let style = body[open + 1..body.len() - 1].trim().trim_end_matches(';');
                    let sep = if exception { "#@#" } else { "##" };
                    let action = if is_remove_decl(style) {
                        ":remove()".to_string()
                    } else {
                        format!(":style({style})")
                    };
                    Rule::Emit(vec![format!("{}{sep}{sel}{action}", c.domains)], true)
                }
                _ if c.sep.contains('?') => ext(ExtKind::Snippet),
                _ => snippet_rule(t, c, exception),
            }
        }
        "#%#" | "#@%#" => {
            let Some(inner) = c
                .body
                .trim()
                .strip_prefix("//scriptlet(")
                .and_then(|b| b.strip_suffix(')'))
            else {
                return ext(ExtKind::JsInject);
            };
            let args = split_args(inner);
            let rest: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
            let Some(target) = args.first().and_then(|n| scriptlet_target(n, &rest)) else {
                return ext(ExtKind::Scriptlet);
            };
            let call = match crate::formats::scriptlet_call_text(&target, &args[1..]) {
                Ok(c) => c,
                Err(e) => return Rule::Error(e),
            };
            let sep = if exception { "#@#" } else { "##" };
            Rule::Emit(vec![format!("{}{sep}+js({call})", c.domains)], true)
        }
        _ => Rule::Emit(vec![t.to_string()], false),
    }
}

/// An Adblock Plus snippet rule (`domain#$#name arg...; name2 arg...`): every call that maps to a
/// scriptlet (`snippet_target`) becomes its own `+js()` rule, which then follows that scriptlet's
/// own trust requirement; the calls nothing implements are handed off as an ABP snippet rule.
fn snippet_rule(t: &str, c: &Cosmetic<'_>, exception: bool) -> Rule {
    let calls = match parse_abp_snippets(c.body) {
        Ok(v) if v.is_empty() => return Rule::Error("empty snippet"),
        Ok(v) => v,
        Err(e) => return Rule::Error(e),
    };
    let sep = if exception { "#@#" } else { "##" };
    let (mut emit, mut left) = (Vec::new(), Vec::new());
    for call in &calls {
        let translated = crate::formats::translate_snippet_args(&call.name, &call.args)
            .ok()
            .and_then(|args| snippet_target(&call.name, &args).map(|t| (t, args)));
        match translated {
            Some((target, args)) => match crate::formats::scriptlet_call_text(&target, &args) {
                Ok(text) => emit.push(format!("{}{sep}+js({text})", c.domains)),
                Err(e) => return Rule::Error(e),
            },
            None => left.push(call.raw.as_str()),
        }
    }
    if emit.is_empty() {
        return Rule::Ext(ExtRule::new(ExtKind::Snippet, t));
    }
    if left.is_empty() {
        return Rule::Emit(emit, true);
    }
    let rest = format!("{}{}{}", c.domains, c.sep, left.join("; "));
    Rule::Split(emit, ExtRule::new(ExtKind::Snippet, &rest))
}

/// `rule` as an exception (`@@...` / `#@#`).
fn to_exception(rule: &str) -> String {
    if rule.starts_with("@@") {
        return rule.to_string();
    }
    if let Some(c) = split_cosmetic(rule) {
        let sep = match c.sep {
            "##" => "#@#",
            "#?#" => "#@?#",
            "#$#" => "#@$#",
            "#%#" => "#@%#",
            other => other,
        };
        return format!("{}{}{sep}{}", c.prefix, c.domains, c.body);
    }
    format!("@@{rule}")
}

/// Convert one preprocessed line. `None` for blanks, comments and headers.
#[cfg(test)]
pub(crate) fn convert_line(raw: &str, allowlist: bool) -> Option<Rule> {
    convert_line_with(raw, allowlist, false)
}

/// [`convert_line`] for a list of AdGuard syntax (`ag`, see [`ConvertOptions::adguard_syntax`]).
pub(crate) fn convert_line_with(raw: &str, allowlist: bool, ag: bool) -> Option<Rule> {
    let t = raw.trim();
    if t.is_empty() || t.starts_with('!') {
        return None;
    }
    let cosmetic = split_cosmetic(t);
    if t.starts_with('[') && t.ends_with(']') && cosmetic.is_none() {
        return None; // `[Adblock Plus 2.0]`
    }
    if t.starts_with('#') && t[1..].chars().next().is_none_or(char::is_whitespace) {
        return None; // `# comment`
    }
    let rule = match cosmetic {
        Some(c) => cosmetic_rule(t, &c, ag),
        None => network_rule(t),
    };
    Some(match rule {
        Rule::Emit(rules, translated) if allowlist => {
            Rule::Emit(rules.iter().map(|r| to_exception(r)).collect(), translated)
        }
        Rule::Ext(mut e) if allowlist => {
            e.raw = to_exception(&e.raw);
            Rule::Ext(e)
        }
        Rule::Split(rules, mut e) if allowlist => {
            e.raw = to_exception(&e.raw);
            Rule::Split(rules.iter().map(|r| to_exception(r)).collect(), e)
        }
        r => r,
    })
}

/// Rules shorter than 4 characters are incorrect and ignored (AdGuard KB, "Basic rules": "Rules
/// shorter than 4 characters are considered incorrect and will be ignored"). It sits in the
/// section on network rules, so cosmetic rules are not held to it; it is AdGuard's, so only
/// raw AdGuard lists are.
pub(crate) const MIN_ADGUARD_RULE_LEN: usize = 4;

/// tsurlfilter's `NetworkRule.isTooGeneral`: no modifiers and a pattern (the rule without `@@` and
/// `$options`) shorter than 4 JavaScript characters, that is UTF-16 code units.
fn is_too_general(rule: &str) -> bool {
    let (pattern, modifiers) = split_options(rule);
    let pattern = pattern.strip_prefix("@@").unwrap_or(pattern);
    modifiers.is_none() && pattern.encode_utf16().count() < MIN_ADGUARD_RULE_LEN
}

/// [`convert_line_with`] under the rules of the list's origin (`ag`: see
/// [`ConvertOptions::adguard_syntax`]).
pub(crate) fn convert_line_in(
    raw: &str,
    allowlist: bool,
    origin: Origin,
    ag: bool,
) -> Option<Rule> {
    let t = raw.trim();
    if origin == Origin::AdguardRaw
        && !t.is_empty()
        && !t.starts_with('!')
        && !t.starts_with('#')
        && !t.starts_with('[')
        && split_cosmetic(t).is_none()
        && is_too_general(t)
    {
        return Some(Rule::Error("rule shorter than 4 characters"));
    }
    convert_line_with(raw, allowlist, ag)
}

#[cfg(test)]
pub(crate) fn convert_line_for(raw: &str, allowlist: bool, origin: Origin) -> Option<Rule> {
    convert_line_in(raw, allowlist, origin, false)
}

pub(crate) fn convert_abp(content: &str, opts: &ConvertOptions) -> Converted {
    let mut out = Out::new(content, opts);
    let mut lines = Vec::new();
    preprocess_into(
        content,
        &opts.includes,
        0,
        &mut { MAX_INCLUDES },
        None,
        PreTokens::new(opts.origin, opts.trusted),
        &mut true,
        &mut lines,
        None,
    );
    // Rules of an `!#if env_*` branch that does not hold for every browser variant go to the
    // overlay of their variant mask, never to the rules every variant gets.
    let mut parts: Vec<VariantPart> = Vec::new();
    for (line_no, raw, mask) in lines {
        let Some(rule) = convert_line_in(raw, opts.allowlist, opts.origin, opts.adguard_syntax)
        else {
            continue;
        };
        let mut part_buf = String::new();
        let mut part_ext: Vec<ExtRule> = Vec::new();
        let (buf, exts) = if mask == ALL {
            (&mut out.buf, &mut out.ext)
        } else {
            (&mut part_buf, &mut part_ext)
        };
        match rule {
            Rule::Split(rules, mut e) => {
                out.stats.translated += 1;
                for r in rules {
                    buf.push_str(&r);
                    buf.push('\n');
                    out.stats.converted += 1;
                }
                out.stats.ext(e.kind);
                if mask != ALL {
                    e.variants = mask;
                }
                exts.push(e);
            }
            Rule::Emit(rules, translated) => {
                if translated {
                    out.stats.translated += 1;
                }
                for r in rules {
                    buf.push_str(&r);
                    buf.push('\n');
                    out.stats.converted += 1;
                }
            }
            Rule::Ext(mut e) => {
                out.stats.ext(e.kind);
                if mask != ALL {
                    e.variants = mask;
                }
                exts.push(e);
            }
            Rule::Error(reason) => {
                out.stats.error(line_no, reason);
                if out.stats.error_texts.len() < super::MAX_ERRORS {
                    out.stats.error_texts.push(raw.trim().to_string());
                }
            }
        }
        if mask != ALL && (!part_buf.is_empty() || !part_ext.is_empty()) {
            let at = match parts.iter().position(|p| p.mask == mask) {
                Some(i) => i,
                None => {
                    parts.push(VariantPart {
                        mask,
                        ..Default::default()
                    });
                    parts.len() - 1
                }
            };
            parts[at].rules.push_str(&part_buf);
            parts[at].ext.extend(part_ext);
        }
    }
    let mut c = out.finish(scan_meta(content));
    c.variants = parts;
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routed(line: &str) -> String {
        match convert_line(line, false) {
            None => "skip".into(),
            Some(Rule::Emit(r, _)) => format!("emit:{}", r.join("\n")),
            Some(Rule::Ext(e)) => format!("ext:{}", e.kind.as_str()),
            Some(Rule::Split(r, e)) => format!("split:{}|{}", r.join("\n"), e.raw),
            Some(Rule::Error(e)) => format!("err:{e}"),
        }
    }

    #[test]
    fn old_ext_has_attr() {
        // Every legacy name becomes its pseudo-class; rule and exception alike.
        let cases = [
            (r#"a.com##div[-ext-has=".ad"]"#, "a.com##div:has(.ad)"),
            (
                r#"a.com#?#div[-ext-has='a[href="x"]']"#,
                r#"a.com#?#div:has(a[href="x"])"#,
            ),
            (
                r#"a.com#?#p[-ext-contains="Sponsored"]"#,
                "a.com#?#p:has-text(Sponsored)",
            ),
            (
                r#"a.com#?#p[-ext-contains="/ad\d+/"]"#,
                r"a.com#?#p:has-text(/ad\d+/)",
            ),
            (r#"a.com#?#p[-ext-has-text="x"]"#, "a.com#?#p:has-text(x)"),
            (
                r#"a.com#?#div[-ext-matches-css="background-image: url(data:*)"]"#,
                r"a.com#?#div:matches-css(background-image: /^url\(data:.*\)$/i)",
            ),
            (
                r#"a.com#?#div[-ext-matches-css-before="content: x"]"#,
                "a.com#?#div:matches-css-before(content: /^x$/i)",
            ),
            (
                r#"a.com#?#div[-ext-matches-css-after="content: x"]"#,
                "a.com#?#div:matches-css-after(content: /^x$/i)",
            ),
            // Several in a row, with CSS between.
            (
                r#"a.com#?#div[-ext-has=".a"] > span[-ext-contains="b"]"#,
                "a.com#?#div:has(.a) > span:has-text(b)",
            ),
            (r#"a.com#@#div[-ext-has=".ad"]"#, "a.com#@#div:has(.ad)"),
            (r#"a.com#@?#div[-ext-has=".ad"]"#, "a.com#@?#div:has(.ad)"),
            // A stray parenthesis in plain text becomes a regex that matches the same text.
            (
                r#"a.com#?#p[-ext-contains="a(b"]"#,
                r"a.com#?#p:has-text(/a\(b/)",
            ),
            // An escaped quote of the wrapping kind.
            (
                r#"a.com#?#p[-ext-contains="say \"hi\""]"#,
                r#"a.com#?#p:has-text(say "hi")"#,
            ),
        ];
        for (raw, want) in cases {
            let got = routed(raw);
            let got = got.strip_prefix("emit:").unwrap_or(&got);
            assert_eq!(got, want, "{raw}");
        }
        // The rewritten rule still counts as translated.
        assert!(matches!(
            convert_line(r#"a.com##div[-ext-has=".ad"]"#, false),
            Some(Rule::Emit(_, true))
        ));
    }

    #[test]
    fn adguard_syntax_keeps_adguard_semantics() {
        let cases = [
            // AdGuard: wildcard values are case-insensitive, no target is the body.
            (
                "a.com#?#div:matches-css(content: *AD*)",
                "a.com#?#div:matches-css(content: /^.*AD.*$/i)",
            ),
            (
                r#"a.com#?#div:matches-css(before, content: "x*")"#,
                "a.com#?#div:matches-css(before, content: /^x.*$/i)",
            ),
            (
                "a.com#?#div:matches-css(content: /^AD$/)",
                "a.com#?#div:matches-css(content: /^AD$/)",
            ),
            ("a.com#?#:xpath(//div)", "a.com#?#body:xpath(//div)"),
            // An exception is emitted in both forms: the rule it cancels may stand in either.
            (
                "a.com#@?#:xpath(//div)",
                "a.com#@?#body:xpath(//div)\na.com#@?#:xpath(//div)",
            ),
            ("a.com#?#div:xpath(//a)", "a.com#?#div:xpath(//a)"),
            (
                "a.com#$?#:xpath(//div) { remove: true }",
                "a.com##body:xpath(//div):remove()",
            ),
            // uBO syntax is untouched.
            (
                "a.com##div:matches-css(content: *AD*)",
                "a.com##div:matches-css(content: *AD*)",
            ),
            ("a.com##:xpath(//div)", "a.com##:xpath(//div)"),
        ];
        for (raw, want) in cases {
            let got = routed(raw);
            let got = got.strip_prefix("emit:").unwrap_or(&got);
            assert_eq!(got, want, "{raw}");
        }
    }

    /// In an AdGuard list `##` rules read as AdGuard writes them; elsewhere they keep uBO's meaning.
    /// Exceptions of either separator match the rule in both forms, whatever list they are in.
    #[test]
    fn adguard_lists_and_exceptions_in_both_forms() {
        let emit = |raw: &str, ag: bool| match convert_line_with(raw, false, ag) {
            Some(Rule::Emit(r, _)) => r.join("\n"),
            _ => panic!("{raw}: not an emitted rule"),
        };
        let raw = "a.com##div:matches-css(content: *AD*)";
        let rewritten = "a.com##div:matches-css(content: /^.*AD.*$/i)";
        assert_eq!(emit(raw, false), raw, "uBO list: as written");
        assert_eq!(
            emit(raw, true),
            rewritten,
            "AdGuard list: AdGuard's meaning"
        );
        assert_eq!(
            emit("a.com##:xpath(//div)", true),
            "a.com##body:xpath(//div)"
        );
        assert_eq!(emit("a.com##:xpath(//div)", false), "a.com##:xpath(//div)");
        // `#@#` and `#@?#`, in any list: the rewritten and the written form.
        for sep in ["#@#", "#@?#"] {
            for ag in [false, true] {
                let ex = format!("a.com{sep}div:matches-css(content: *AD*)");
                assert_eq!(
                    emit(&ex, ag),
                    format!("a.com{sep}div:matches-css(content: /^.*AD.*$/i)\n{ex}"),
                    "{sep} ag={ag}"
                );
            }
        }
        // Nothing to rewrite: one line, as before.
        assert_eq!(emit("a.com#@#.ad", true), "a.com#@#.ad");
        assert_eq!(emit("a.com##.ad", true), "a.com##.ad");
    }

    #[test]
    fn ext_class_name_untouched() {
        for sel in [
            "div.x-ext-has",
            ".-ext-has",
            "div.foo-ext-contains > a",
            r#"div[class*="-ext-has"]"#,
            r#"div[data-x="[-ext-has='a']"]"#,
            "div[-ext-unknown=\"x\"]",
            "div[-ext-has]",
            r#"a:has-text("[-ext-has='x']")"#,
        ] {
            assert_eq!(legacy_ext_to_pseudo(sel), None, "{sel}");
            let raw = format!("a.com##{sel}");
            assert!(!routed(&raw).contains(":has("), "{raw} -> {}", routed(&raw));
        }
    }

    #[test]
    fn split_options_table() {
        let cases: &[(&str, &str, Option<&str>)] = &[
            // Bug A: `$` inside a regex.
            (r"/^88\.208\.22\.[1234]$/", r"/^88\.208\.22\.[1234]$/", None),
            (
                r"@@/^88\.208\.22\.[1234]$/",
                r"@@/^88\.208\.22\.[1234]$/",
                None,
            ),
            (
                r"/^88\.208\.22\.[1234]$/$script",
                r"/^88\.208\.22\.[1234]$/",
                Some("script"),
            ),
            (
                r"@@/ads\/[a-z$]+/$script,1p",
                r"@@/ads\/[a-z$]+/",
                Some("script,1p"),
            ),
            (r"/a$b,c/", r"/a$b,c/", None),
            (
                r"$removeparam=/^x-\d{6}$/",
                "",
                Some(r"removeparam=/^x-\d{6}$/"),
            ),
            (
                r"||a.com^$removeparam=/^x$/,xhr",
                "||a.com^",
                Some("removeparam=/^x$/,xhr"),
            ),
            (
                r"||a.com^$removeparam=/^x{1,2}$/",
                "||a.com^",
                Some("removeparam=/^x{1,2}$/"),
            ),
            (
                r"*$ipaddress=/^1\.2\.3\.\d+$/,third-party",
                "*",
                Some(r"ipaddress=/^1\.2\.3\.\d+$/,third-party"),
            ),
            (
                r"||a.com^$script,domain=/example\.(com|org)$/",
                "||a.com^",
                Some(r"script,domain=/example\.(com|org)$/"),
            ),
            (
                r"||a.com^$domain=/re$/|b.com",
                "||a.com^",
                Some("domain=/re$/|b.com"),
            ),
            (
                r"||a.com^$header=via:/1\.1 g$/",
                "||a.com^",
                Some(r"header=via:/1\.1 g$/"),
            ),
            (
                r"||a.com^$header=via:/x$/,script",
                "||a.com^",
                Some("header=via:/x$/,script"),
            ),
            // Ordinary rules.
            (
                "||a.com^$script,domain=b.com",
                "||a.com^",
                Some("script,domain=b.com"),
            ),
            (
                "$removeparam=utm_source",
                "",
                Some("removeparam=utm_source"),
            ),
            ("||a.com^", "||a.com^", None),
            (r"||a.com/x\$y$script", r"||a.com/x\$y", Some("script")),
            ("/ads/banner$script", "/ads/banner", Some("script")),
            (
                "/ads/$script,domain=a.com",
                "/ads/",
                Some("script,domain=a.com"),
            ),
            ("/a/b/", "/a/b/", None),
            ("/banner/", "/banner/", None),
            ("||a.com^$~third-party", "||a.com^", Some("~third-party")),
            // A leading `/` is a regex only when its closing `/` ends the pattern.
            (
                "/search$removeparam=/^utm_/",
                "/search",
                Some("removeparam=/^utm_/"),
            ),
            (
                "/ads$csp=script-src https://x.com",
                "/ads",
                Some("csp=script-src https://x.com"),
            ),
            ("/x$domain=/re/", "/x", Some("domain=/re/")),
            ("/x$header=name:/re/", "/x", Some("header=name:/re/")),
            ("/ads$/", "/ads$/", None),
            ("/ads/$script", "/ads/", Some("script")),
            ("||a.com/ads/$script", "||a.com/ads/", Some("script")),
        ];
        for (line, pat, opts) in cases {
            assert_eq!(split_options(line), (*pat, *opts), "{line}");
        }
    }

    #[test]
    fn regex_flags_and_pipes_stay_inside_values() {
        assert_eq!(
            split_option_tokens(r"removeparam=/a{1,2}$/i,xhr"),
            vec![r"removeparam=/a{1,2}$/i", "xhr"]
        );
        assert_eq!(
            split_options(r"||a^$removeparam=/a{1,2}$/i,xhr"),
            ("||a^", Some(r"removeparam=/a{1,2}$/i,xhr"))
        );
        assert_eq!(
            rule_domains(r"||a^$script,domain=/(a|b)\.com/|c.com"),
            vec![r"/(a|b)\.com/", "c.com"]
        );
        assert_eq!(
            rule_domains(r"[$domain=/(a|b)\.com/|c.com]##x"),
            vec![r"/(a|b)\.com/", "c.com"]
        );
        assert_eq!(
            split_pipe_tokens("a.com|/x|y/|b.com"),
            vec!["a.com", "/x|y/", "b.com"]
        );
        assert!(split_cosmetic(r"[$domain=/(a|b)\.com/]##x").is_some_and(|c| c.is_location()));
    }

    #[test]
    fn location_rule_body_may_contain_slashes() {
        assert_eq!(
            routed(r#"[$path=/x]##a[href="/ads/x"]"#),
            "ext:cosmetic-location"
        );
        assert_eq!(
            routed(r#"[$domain=a.com]##a[href^="/ads/"]"#),
            r#"emit:a.com##a[href^="/ads/"]"#
        );
    }

    #[test]
    fn option_tokens_keep_regex_whole() {
        assert_eq!(
            split_option_tokens(r"removeparam=/^x{1,2}$/,xhr,domain=a.com|/b,c/"),
            vec![r"removeparam=/^x{1,2}$/", "xhr", "domain=a.com|/b,c/"]
        );
    }

    #[test]
    fn substitution_values_stay_one_token() {
        let rows: &[(&str, &[&str])] = &[
            // Quantifier comma, then another option.
            (
                r"replace=/a{9,11}/x/gi,script",
                &[r"replace=/a{9,11}/x/gi", "script"],
            ),
            // Replacement part with `,` and `$`.
            (
                r"replace=/(a)/$1,b$2/,important",
                &[r"replace=/(a)/$1,b$2/", "important"],
            ),
            // Escaped `/` in each part.
            (
                r"replace=/a\/b{1,2}/c\/d,e/s,domain=x.com",
                &[r"replace=/a\/b{1,2}/c\/d,e/s", "domain=x.com"],
            ),
            // `/` inside a class of the regex part.
            (
                r"replace=/[/,]{2,3}/-/,xhr",
                &[r"replace=/[/,]{2,3}/-/", "xhr"],
            ),
            (
                r"urltransform=/\/p{1,3}/\/q/,1p",
                &[r"urltransform=/\/p{1,3}/\/q/", "1p"],
            ),
            // uBO quotes values that hold commas; `'` inside the code is not the closing quote.
            (
                r"script,replace='/^/<script>f({a:1,b:'x','y'})</script>/',xhr",
                &[
                    "script",
                    r"replace='/^/<script>f({a:1,b:'x','y'})</script>/'",
                    "xhr",
                ],
            ),
            // A regex followed by more steps (`urlskip=/re/ -base64`) is one value.
            (
                r"urlskip=/\/p{0,2}\/([^/?#]+)/ -uricomponent +https,doc",
                &[r"urlskip=/\/p{0,2}\/([^/?#]+)/ -uricomponent +https", "doc"],
            ),
            // Not a substitution: plain split.
            ("replace,script", &["replace", "script"]),
            // Following option after the flags, and a trailing one.
            (r"script,replace=/x/y/i", &["script", r"replace=/x/y/i"]),
        ];
        for (inp, want) in rows {
            assert_eq!(&split_option_tokens(inp), want, "{inp}");
        }
        // `$` in the replacement does not move the option separator.
        let (pat, opts) = split_options(r"||a.com^$replace=/x{1,2}/$1y/,script");
        assert_eq!(
            (pat, opts),
            ("||a.com^", Some(r"replace=/x{1,2}/$1y/,script"))
        );
    }

    #[test]
    fn real_startpage_rules_are_cosmetic() {
        let l = r#"[$path=/search]startpage.com#?##main > div[class^="css-"]:has(> div[class^="css-"] > p[class^="css-"]:contains(/Annoncer|Anzeigen|Ads|Anuncios|Publicités|Advertenties|Annonser|Reklamy|Anúncios/))"#;
        let c = split_cosmetic(l).unwrap();
        assert_eq!(
            (c.sep, c.domains, c.prefix),
            ("#?#", "startpage.com", "[$path=/search]")
        );
        assert!(c.body.starts_with("#main > div"));
    }

    #[test]
    fn prefix_regex_never_runs_past_the_bracket() {
        // The selector's own `/i|y/` must not be taken for the end of the path regex.
        let c = split_cosmetic("[$path=/x]a.com##div:has-text(/i|y/)").unwrap();
        assert_eq!(
            (c.sep, c.domains, c.body, c.modifiers.clone()),
            ("##", "a.com", "div:has-text(/i|y/)", vec!["path=/x"])
        );
        let c = split_cosmetic("[$path=/y]a.com##div:has-text(/i,y/)").unwrap();
        assert_eq!(c.body, "div:has-text(/i,y/)");
        // A `]` inside a character class of the path regex is fine.
        let c = split_cosmetic("[$path=/[a-z]+/]x.com##y").unwrap();
        assert_eq!(
            (c.modifiers.clone(), c.domains, c.body),
            (vec!["path=/[a-z]+/"], "x.com", "y")
        );
        let c = split_cosmetic(r"[$path=/[\]/]+/,domain=a.com]##y");
        assert!(c.is_some());
    }

    #[test]
    fn every_cosmetic_separator_after_a_prefix() {
        let bodies = [
            ("##", ".ad"),
            ("#@#", ".ad"),
            ("#?#", "#main > div:has(> p:contains(/Ads|Anzeigen/))"),
            ("#@?#", "div:has-text(/a|b/)"),
            ("#$#", "body { display: block !important; }"),
            ("#@$#", "body { display: block !important; }"),
            ("#$?#", "div:has(a) { display: none !important; }"),
            ("#%#", "//scriptlet('abort-on-property-read', 'x')"),
            ("#@%#", "//scriptlet('abort-on-property-read', 'x')"),
            ("##", "^script:has-text(/a|b/)"),
            ("##", "+js(set, a/b, c)"),
        ];
        let prefixes = [
            "[$path=/search]",
            "[$path=/a/b/,domain=/x\\d+\\.com$/]",
            "[$domain=a.com|b.com]",
            "[$path]",
        ];
        let domains = ["", "startpage.com", "a.com,~b.a.com", r"/^w\.x\.com$/"];
        for pre in prefixes {
            for d in domains {
                for (sep, body) in bodies {
                    let line = format!("{pre}{d}{sep}{body}");
                    let c = split_cosmetic(&line).unwrap_or_else(|| panic!("{line}"));
                    assert_eq!(
                        (c.sep, c.body, c.domains, c.prefix),
                        (sep, body, d, pre),
                        "{line}"
                    );
                }
            }
        }
    }

    #[test]
    fn cosmetic_prefix_and_regex_hosts() {
        let c = split_cosmetic("[$domain=a.com|b.com]##.ad").unwrap();
        assert_eq!((c.sep, c.body, c.domains), ("##", ".ad", ""));
        assert_eq!(c.modifiers, vec!["domain=a.com|b.com"]);
        let c = split_cosmetic("[$path=/x/,domain=/a$/]#$#body { x: y }").unwrap();
        assert_eq!((c.sep, c.body), ("#$#", "body { x: y }"));
        assert_eq!(c.modifiers, vec!["path=/x/", "domain=/a$/"]);
        let c = split_cosmetic(r"/^www\d{1,2}\.example\.com$/,b.com##.ad").unwrap();
        assert_eq!(c.domains, r"/^www\d{1,2}\.example\.com$/,b.com");
        assert!(c.is_location());
        assert!(split_cosmetic("a.com,~b.com##.ad").is_some_and(|c| !c.is_location()));
        // Not cosmetic.
        assert!(split_cosmetic("/foo##bar/").is_none());
        assert!(split_cosmetic("||a.com^$script").is_none());
        assert!(split_cosmetic("[$path=/x").is_none());
        assert!(split_cosmetic("[$path=/x]").is_none());
    }

    #[test]
    fn routing_table() {
        let cases: &[(&str, &str)] = &[
            // Bug B and D: AdGuard `[$…]` prefixes.
            ("[$domain=a.com|b.com]##sel", "emit:a.com,b.com##sel"),
            ("[$domain=~a.com]##sel", "emit:~a.com##sel"),
            ("[$domain=a.com]#@#sel", "emit:a.com#@#sel"),
            (
                "[$domain=a.com]#$#body { margin: 0 }",
                "emit:a.com##body:style(margin: 0)",
            ),
            (
                "[$domain=a.com]#%#//scriptlet('abort-on-property-read', 'x')",
                "emit:a.com##+js(abort-on-property-read, x)",
            ),
            ("[$path=/foo]##.ad", "ext:cosmetic-location"),
            (r"[$path=/^\/a\/[0-9]+$/]##.ad", "ext:cosmetic-location"),
            ("[$path=/foo]#$#body { x: y }", "ext:cosmetic-location"),
            (
                "[$path=/foo]#%#//scriptlet('abort-on-property-read', 'x')",
                "ext:cosmetic-location",
            ),
            ("[$path=/foo]#?#div:has(a)", "ext:cosmetic-location"),
            ("[$domain=/re$/]##sel", "ext:cosmetic-location"),
            (
                "[$domain=/re$/|b.com,path=/x]##sel",
                "ext:cosmetic-location",
            ),
            ("[$domain=a.com,path=/x]##sel", "ext:cosmetic-location"),
            ("[$domain=a.com]##a[href]", "emit:a.com##a[href]"),
            // Bug C and E: regex hostnames.
            // The engine takes plain regex-hostname cosmetics natively; they pass through.
            (r"/^www\d\.example\.com$/##.ad", "ext:cosmetic-location"),
            (r"/^x\.(com|org)$/,b.com#@#.ad", "ext:cosmetic-location"),
            ("[$path=/x]example.com,b.com##.ad", "ext:cosmetic-location"),
            (
                "[$path]f95zone.to##.node:not(.node--forum)",
                "ext:cosmetic-location",
            ),
            ("[$domain=a.com]b.com##.ad", "ext:cosmetic-location"),
            (
                r"/^x\.com$/##^script:has-text(foo)",
                "ext:cosmetic-location",
            ),
            // Headers and comments are still skipped.
            ("[Adblock Plus 2.0]", "skip"),
            ("! comment", "skip"),
            ("# comment", "skip"),
            // Regression: `$` in non-regex positions.
            (
                "||a.com^$script,domain=b.com",
                "emit:||a.com^$script,domain=b.com",
            ),
            (
                "example.com#$#body { x: y }",
                "emit:example.com##body:style(x: y)",
            ),
            ("$removeparam=utm_source", "emit:$removeparam=utm_source"),
            // Bug A in network rules.
            (
                r"$removeparam=/^x-\d{6}$/",
                r"emit:$removeparam=/^x-\d{6}$/",
            ),
            // The engine mistakes a closing `$/` for an option separator: `\z` is the same anchor.
            (r"/^88\.208\.22\.[1234]$/", r"emit:/^88\.208\.22\.[1234]\z/"),
            (r"@@/^a\.b$/", r"emit:@@/^a\.b\z/"),
            (r"/^a\.b\$/", r"emit:/^a\.b\$/"),
            (
                r"*$ipaddress=/^1\.2\.3\.\d+$/",
                r"emit:*$ipaddress=/^1\.2\.3\.\d+$/",
            ),
            // Normalisation.
            ("||a.com^$script,reason=Ad server", "emit:||a.com^$script"),
            ("||a.com^$uritransform=/a/b/", "ext:urltransform"),
            (
                "||a.com^$rewrite=abp-resource:blank-js",
                "emit:||a.com^$redirect=blank-js",
            ),
            (
                "||a.com^$script,rewrite=abp-resource:blank-js",
                "emit:||a.com^$script,redirect=blank-js",
            ),
        ];
        for (line, want) in cases {
            assert_eq!(routed(line), *want, "{line}");
        }
    }

    /// Real rules from the production lists, grouped by how their class changed with P1.
    #[test]
    fn real_list_rules() {
        let cases: &[(&str, &str)] = &[
            // rejected -> ext:cosmetic-location (`[$…]` prefixes)
            (r##"[$domain=/7tv\d+\.com$/]##.a-d-block"##, "ext:cosmetic-location"),
            (r##"[$domain=/7tv\d+\.com$/]##.player_tv_pop"##, "ext:cosmetic-location"),
            (r##"[$domain=/anime\d+\.site/]##a[rel="nofollow sponsored"]"##, "ext:cosmetic-location"),
            (r##"[$domain=/cosmic\d+\.co/]###floatcenter"##, "ext:cosmetic-location"),
            (r##"[$domain=/tigoals\d+\.com/]##.banner"##, "ext:cosmetic-location"),
            (r##"[$domain=/^kiryuu0\d+\.com/]##div[class*=" ads-"] > a > img"##, "ext:cosmetic-location"),
            (r##"[$domain=/^kiryuu0\d+\.com/]#%#//scriptlet('prevent-window-open')"##, "ext:cosmetic-location"),
            (r##"[$domain=/mi?\d?xdrop\d{0,2}\.(net|com)/]#%#//scriptlet("abort-current-inline-script", "document.createElement", "dtnoppu")"##, "ext:cosmetic-location"),
            (r##"[$path=/jobs]linkedin.com###ember33"##, "ext:cosmetic-location"),
            (r##"[$path=/vp]video4k.cc##.video-view-ads-control"##, "ext:cosmetic-location"),
            (r##"[$path]f95zone.to##.node:not(.node--forum):has(a[data-xf-init])"##, "ext:cosmetic-location"),
            (r##"[$path=/^\/$/]cinejosh.com##.container-fluid + br + .container-fluid"##, "ext:cosmetic-location"),
            (r##"[$domain=facebook.com,path=/gaming]#$#body > .AdBox.Ad.advert { display: block !important; }"##, "ext:cosmetic-location"),
            (r##"[$path=/marketplace/item]facebook.com,facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion##a[href*="ads/about"]"##, "ext:cosmetic-location"),
            // regex hostnames the engine takes natively pass through unchanged
            (r##"/(\d{0,1})?tamilprint(\d{1,2})?\.[a-z]{3,7}/##+js(nano-stb, countdown)"##, "ext:cosmetic-location"),
            (r##"/(\d{0,1})?tamilprint(\d{1,2})?\.[a-z]{3,7}/##+js(no-fetch-if, googlesyndication)"##, "ext:cosmetic-location"),
            (r##"/betivotv\d+\.com/##.nk-post-share > div"##, "ext:cosmetic-location"),
            (r##"/^www\.selcuksportshd[a-z0-9-]+\.xyz$/##.footer"##, "ext:cosmetic-location"),
            (r##"/rezka/##.b-wrapper:has(> div.vk-group)"##, "ext:cosmetic-location"),
            // HTML filter on a regex hostname
            (r##"/^x\.com$/##^script:has-text(foo)"##, "ext:cosmetic-location"),
            // rejected -> network: pure regex ending in `$/`
            (r##"/^anon1.gt\d{6}.com$/"##, r##"emit:/^anon1.gt\d{6}.com\z/"##),
            (r##"/^88\.208\.22\.[1234]$/"##, r##"emit:/^88\.208\.22\.[1234]\z/"##),
            (r##"/^(a|c)\.[0-9a-f]{56}\.com$/"##, r##"emit:/^(a|c)\.[0-9a-f]{56}\.com\z/"##),
            (r##"/^23\.109\.170\.(18[7-9]|19[0-2])$/"##, r##"emit:/^23\.109\.170\.(18[7-9]|19[0-2])\z/"##),
            (r##"/^https:\/\/(a|c)\.[0-9a-f]{56}\.com$/"##, r##"emit:/^https:\/\/(a|c)\.[0-9a-f]{56}\.com\z/"##),
            // ext:unsupported-option -> network: `reason=` and `rewrite=abp-resource:`
            ("||prf.hn^$doc,reason=tracker", "emit:||prf.hn^$doc"),
            ("||adjust.com^$doc,reason=tracker", "emit:||adjust.com^$doc"),
            ("||beroniw.com^$all,reason=malicious", "emit:||beroniw.com^$all"),
            ("||guildpass.one^$doc,reason=malicious", "emit:||guildpass.one^$doc"),
            (
                "||googlevideo.com/videoplayback?$rewrite=abp-resource:blank-mp4,domain=laurelberninteriors.com|safeframe.googlesyndication.com",
                "emit:||googlevideo.com/videoplayback?$redirect=blank-mp4,domain=laurelberninteriors.com|safeframe.googlesyndication.com",
            ),
            // ext:unsupported-option / rejected -> ext:urltransform
            (r##"||onual.com/*^link_t=$doc,uritransform=/#[^\/?]+//"##, "ext:urltransform"),
            (r##"||upera.shop/ref/$doc,uritransform=/^\/ref\/[^\/]+//"##, "ext:urltransform"),
            (r##"||amazon.com/s/ref=$doc,uritransform=/\/ref=[^\/?#]+//"##, "ext:urltransform"),
            ("||sulasokvids.net/watch.php?$doc,uritransform=/watch\\.php/video.php/", "ext:urltransform"),
            (r##"$uritransform=/#Echobox=[\d]{10}$//,to=iltalehti.fi|hs.fi"##, "ext:urltransform"),
            // rejected -> ext (regex `$` inside option values and patterns)
            (r##"/_static/delivery.js?nonce=$script,1p,header=server:/^openresty\//"##, "ext:header"),
            (r##"/https?:\/\/[a-z]{10,15}\.com\/[0-9a-zA-Z]{5,20}\/[0-9]{1,10}$/$script,match-case,header=set-cookie:/^GL_UI4=/"##, "ext:header"),
            (r##"/^https:\/\/d[0-9a-z]{12,13}\.cloudfront\.net\/loader\.min\.js$/$script,3p,match-case,header=etag:/^W\/"[0-9a-f]{32}"$/"##, "ext:header"),
            (r##"/^https?:\/\/[^\/]+\/_fd$/$xhr,1p,strict1p,header=X-Request-Id:/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/"##, "ext:header"),
            (r##"/^https?:\/\/[a-z]{8,15}\.com\/$/$xhr,3p,to=com,method=head,header=access-control-expose-headers:/X-DirectionPartner-Id/"##, "ext:method"),
            (r##"/^https?:\/\/[a-z]{8,15}\.net\/$/$xhr,3p,to=net,method=head,header=access-control-expose-headers:/X-DirectionPartner-Id/"##, "ext:method"),
            (r##"/^https:\/\/[-a-z]{8,}\.com\/[f-j][-0-9A-Z_a-z]{2,}\/[0-9A-Za-z][-\/0-9A-Z_a-z]{115,132}$/$script,xhr,3p,match-case,to=com,method=get,header=X-Request-ID:/^[0-9a-f]{32}$/"##, "ext:method"),
            (r##"/theme/002/js/application.js?2.0|$script,1p,replace=/video\.maxPop/0/"##, "ext:replace"),
            (r##"/^https:\/\/[a-z]{5,}-[a-z]{5,}\.space\/[a-z0-9]{6,8}\.js$/$script,3p,to=space,replace=/^function a0_0x.+//"##, "ext:replace"),
            (r##"$removeparam=/^weekend-reading-link-\d{6}$/"##, r##"emit:$removeparam=/^weekend-reading-link-\d{6}$/"##),
            (r##"||link.theplatform.com/s/*/media*=rotten_tomatoes_video$xhr,removeparam=/^((?!SMIL|formats).)*$/"##, r##"emit:||link.theplatform.com/s/*/media*=rotten_tomatoes_video$xhr,removeparam=/^((?!SMIL|formats).)*$/"##),
            (r##"||bing.com/ck/a*u=a1$doc,urlskip=?u /^a1(.*)$/ -safebase64"##, r##"emit:||bing.com/ck/a*u=a1$doc,urlskip=?u /^a1(.*)$/ -safebase64"##),
            (r##"||click.convertkit-mail4.com/$doc,urlskip=/([^/]+$)/ -base64"##, r##"emit:||click.convertkit-mail4.com/$doc,urlskip=/([^/]+$)/ -base64"##),
            (r##"@@/stream/*.m3u8$stealth=referrer,domain=/betanotv\d+\.site$/"##, r##"emit:@@/stream/*.m3u8$stealth=referrer,domain=/betanotv\d+\.site$/"##),
            (r##"||blogger.googleusercontent.com/img/$domain=/^main\.uxsyplayer[a-z0-9-]+\.click$/"##, r##"emit:||blogger.googleusercontent.com/img/$domain=/^main\.uxsyplayer[a-z0-9-]+\.click$/"##),
        ];
        for (line, want) in cases {
            assert_eq!(routed(line), *want, "{line}");
        }
    }

    #[test]
    fn real_list_rules_split() {
        let cases: &[(&str, &str, &str)] = &[
            (r##"/_static/delivery.js?nonce=$script,1p,header=server:/^openresty\//"##, "/_static/delivery.js?nonce=", r##"script,1p,header=server:/^openresty\//"##),
            (r##"/\/_static\/[a-z0-9]{12}\.js\?nonce=\d+$/$script,1p,match-case,header=server:/openresty\//"##, r##"/\/_static\/[a-z0-9]{12}\.js\?nonce=\d+$/"##, r##"script,1p,match-case,header=server:/openresty\//"##),
            (r##"$removeparam=/^weekend-reading-link-\d{6}$/"##, "", r##"removeparam=/^weekend-reading-link-\d{6}$/"##),
            (r##"||bing.com/ck/a*u=a1$doc,urlskip=?u /^a1(.*)$/ -safebase64"##, "||bing.com/ck/a*u=a1", "doc,urlskip=?u /^a1(.*)$/ -safebase64"),
            (r##"@@/stream/*.m3u8$stealth=referrer,domain=/betanotv\d+\.site$/"##, "@@/stream/*.m3u8", r##"stealth=referrer,domain=/betanotv\d+\.site$/"##),
            (r##"||blogger.googleusercontent.com/img/$domain=/^main\.uxsyplayer[a-z0-9-]+\.click$/"##, "||blogger.googleusercontent.com/img/", r##"domain=/^main\.uxsyplayer[a-z0-9-]+\.click$/"##),
            (r##"||link.theplatform.com/s/*/media*=rotten_tomatoes_video$xhr,removeparam=/^((?!SMIL|formats).)*$/"##, "||link.theplatform.com/s/*/media*=rotten_tomatoes_video", r##"xhr,removeparam=/^((?!SMIL|formats).)*$/"##),
            (r##"/^https:\/\/d[0-9a-z]{12,13}\.cloudfront\.net\/loader\.min\.js$/$script,3p,match-case,header=etag:/^W\/"[0-9a-f]{32}"$/"##, r##"/^https:\/\/d[0-9a-z]{12,13}\.cloudfront\.net\/loader\.min\.js$/"##, r##"script,3p,match-case,header=etag:/^W\/"[0-9a-f]{32}"$/"##),
            (r##"/^https?:\/\/[a-z]{8,15}\.com\/$/$xhr,3p,to=com,method=head,header=access-control-expose-headers:/X-DirectionPartner-Id/"##, r##"/^https?:\/\/[a-z]{8,15}\.com\/$/"##, "xhr,3p,to=com,method=head,header=access-control-expose-headers:/X-DirectionPartner-Id/"),
            (r##"/theme/002/js/application.js?2.0|$script,1p,replace=/video\.maxPop/0/"##, "/theme/002/js/application.js?2.0|", r##"script,1p,replace=/video\.maxPop/0/"##),
            (r##"*$script,third-party,denyallow=tvableon.me|mega.co.nz"##, "*", "script,third-party,denyallow=tvableon.me|mega.co.nz"),
        ];
        for (line, pat, opts) in cases {
            assert_eq!(split_options(line), (*pat, Some(*opts)), "{line}");
        }
    }

    #[test]
    fn real_regex_hostnames_rejected_by_the_engine_are_cosmetic_location() {
        for l in [
            r##"/rezka/##.b-wrapper:has(> div.vk-group)"##,
            r##"/apl.*\.me/##[onclick="adr();"]:upward(3)"##,
            r##"/cimcime\d+\.(com|live)/##.telegram-follow-button"##,
            r##"/betivotv\d+\.com/##.nk-post-share > div"##,
            r##"/^www\.selcuksportshd[a-z0-9-]+\.xyz$/##.footer"##,
        ] {
            let e = crate::formats::classify_rejected(l).unwrap();
            assert_eq!(e.kind, ExtKind::CosmeticLocation, "{l}");
        }
    }

    #[test]
    fn any_regex_host_or_modifier_is_never_handed_to_the_engine() {
        for l in [
            r"/re/,b.com##x",
            r"b.com,~/^m\.b\.com$/##x",
            r"/re/##+js(set, a, b)",
            r"/re/#@#x",
            r"/re/#$#body { x: y }",
            r"/re/#%#//scriptlet('abort-on-property-read', 'x')",
            r"/re/##^script:has-text(a)",
            r"[$path=/x]##+js(set, a, b)",
            r"[$path=/x]#@#x",
        ] {
            assert_eq!(routed(l), "ext:cosmetic-location", "{l}");
        }
    }

    #[test]
    fn cap_html_filtering_follows_trust() {
        let list = "!#if cap_html_filtering\nyes\n!#else\nno\n!#endif\n\
                    !#if !cap_html_filtering\nno2\n!#else\nyes2\n!#endif\n";
        let rules = |trusted: bool| {
            let c = convert_abp(
                list,
                &ConvertOptions {
                    trusted,
                    ..Default::default()
                },
            );
            c.rules
        };
        assert_eq!(rules(true), "yes\nyes2\n");
        assert_eq!(rules(false), "no\nno2\n");
        // Other conditions do not depend on trust.
        let c = |trusted| {
            convert_abp(
                "!#if ext_ublock\na\n!#endif\n!#if adguard\nb\n!#endif\n",
                &ConvertOptions {
                    trusted,
                    ..Default::default()
                },
            )
            .rules
        };
        assert_eq!(c(true), c(false));
    }

    /// Active lines of `list` for a list of `origin`.
    fn active(list: &str, origin: Origin, trusted: bool) -> Vec<String> {
        preprocess_and_meta_for(list, &HashMap::new(), trusted, origin)
            .0
            .lines()
            .map(str::to_string)
            .collect()
    }

    // Real text from uBO's filters.min.txt.
    const IPADDRESS: &str = "!#if cap_ipaddress\n\
        *$strict3p,ipaddress=0.0.0.0,domain=~0.0.0.0|~127.0.0.1|~[::1]|~[::]|~local|~localhost\n\
        !#endif\n";
    const CHROMIUM: &str =
        "||vidtech.cbsinteractive.com^*/tracking/$script,redirect=noop.js,important\n\
        !#if env_chromium\n\
        ||carsensor.net/usedcar/modules/clicklog_$xhr,1p,important,redirect=noop.txt\n\
        !#endif\n\
        /analytics/analytics.$~xmlhttprequest,3p\n";
    const FIREFOX: &str = "!#if env_firefox\n\
        forum.blu-ray.com##a[href][onclick*=\"this.href\"]:remove-attr(/^on(?:click|contextmenu|mouseover)$/)\n\
        !#else\n\
        forum.blu-ray.com##+js(ra, onclick|oncontextmenu|onmouseover, a[href][onclick*=\"this.href\"], stay)\n\
        !#endif\n";
    // Real text from AdGuard's base filter (hints kept in the raw source).
    const AG_HINTS: &str = "!+ NOT_PLATFORM(windows, mac, android, cli)\n\
        kinopoisk.ru##.block_social\n\
        !+ NOT_PLATFORM(windows, mac, android, cli)\n\
        !+ PLATFORM(ext_ublock)\n\
        @@||rpc.meituan.com/api/foodorder$removeparam,xhr,domain=awp.meituan.com\n\
        !+ NOT_OPTIMIZED PLATFORM(ext_ff, ext_opera, ios, ext_android_cb, ext_ublock)\n\
        popsugar.com,popsugar.com.au,popsugar.co.uk#@##_evidon_banner\n\
        !+ PLATFORM(windows, mac, android, cli, ext_chromium, ext_ff, ext_opera)\n\
        ||pagead2.googlesyndication.com/pagead/js/adsbygoogle.js$script,redirect=noopjs,important,domain=radiotunes.com\n\
        ||plain.example^\n";

    #[test]
    fn ubo_cap_ipaddress_on() {
        assert_eq!(active(IPADDRESS, Origin::Ubo, false).len(), 1);
        assert!(active(IPADDRESS, Origin::AdguardRaw, false).is_empty());
    }

    #[test]
    fn env_chromium_block_active() {
        let got = active(CHROMIUM, Origin::Ubo, false);
        assert_eq!(got.len(), 3, "{got:?}");
        assert!(got[1].starts_with("||carsensor.net"));
        assert_eq!(active(CHROMIUM, Origin::AdguardRaw, false).len(), 2);
    }

    #[test]
    fn firefox_else_branch_applies_to_chromium() {
        let got = active(FIREFOX, Origin::Ubo, false);
        assert_eq!(got.len(), 1);
        assert!(got[0].contains("+js(ra,"), "{got:?}");
        // uBO maps AdGuard's browser tokens to the flavour: chromium and opera are true here.
        let ag = "!#if adguard_ext_chromium\na\n!#endif\n!#if adguard_ext_opera\nb\n!#endif\n\
                  !#if adguard_ext_firefox\nc\n!#endif\n!#if adguard\nd\n!#endif\n\
                  !#if env_mobile || env_mv3 || ext_ubol || env_safari\ne\n!#endif\n";
        assert_eq!(active(ag, Origin::Ubo, false), ["a", "b"]);
    }

    #[test]
    fn raw_ag_list_sees_adguard_app_cli() {
        let list = "!#if adguard_app_cli\ncli\n!#endif\n!#if adguard\nag\n!#endif\n\
                    !#if ext_ublock\nubo\n!#endif\n!#if adguard_app_windows\nwin\n!#endif\n\
                    !#if adguard && !adguard_ext_chromium\nnot_ext\n!#endif\n\
                    !#if cap_html_filtering\nhtml\n!#endif\n!#if env_chromium\nchrome\n!#endif\n";
        // The text the default (Chromium) browser sees: AdGuard's `adguard_ext_chromium` follows
        // the browser, so `not_ext` is for the other browsers (a variant overlay).
        assert_eq!(
            active(list, Origin::AdguardRaw, true),
            ["cli", "ag", "html"]
        );
        let c = crate::formats::convert(
            list,
            &crate::formats::ConvertOptions {
                origin: Origin::AdguardRaw,
                trusted: true,
                ..Default::default()
            },
        );
        let part = c
            .variants
            .iter()
            .find(|p| p.rules.contains("not_ext"))
            .unwrap();
        assert_eq!(part.mask & crate::variant::FIREFOX, crate::variant::FIREFOX);
        assert_eq!(part.mask & crate::variant::CHROMIUM, 0);
        assert!(!active(list, Origin::AdguardRaw, false).contains(&"html".to_string()));
    }

    #[test]
    fn raw_ag_platform_hint() {
        let got = active(AG_HINTS, Origin::AdguardRaw, false);
        // Dropped: NOT_PLATFORM(.. cli), the stacked NOT_PLATFORM + PLATFORM(ext_ublock), and
        // PLATFORM(ext_ff, .., ext_ublock). Kept: PLATFORM(.. cli ..) and the unhinted rule
        // (a hint covers the next rule line only).
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[0].starts_with("||pagead2"));
        assert_eq!(got[1], "||plain.example^");
        // `corelibs` stands for windows, mac, cli, android.
        assert_eq!(
            active(
                "!+ PLATFORM(corelibs)\na\n!+ NOT_PLATFORM(corelibs)\nb\n",
                Origin::AdguardRaw,
                false
            ),
            ["a"]
        );
    }

    #[test]
    fn compiled_build_hints_ignored() {
        let compiled = Origin::of_url(
            "https://filters.adtidy.org/extension/ublock/filters/2_without_easylist.txt",
        );
        assert_eq!(compiled, Origin::Ubo);
        let rules = |o, trusted| {
            let all = active(AG_HINTS, o, trusted);
            all.into_iter().filter(|l| !l.starts_with('!')).count()
        };
        assert_eq!(rules(compiled, false), 5);
        // Same for a uBO-origin list that happens to carry a hint.
        assert_eq!(rules(Origin::Ubo, true), 5);
        assert_eq!(rules(Origin::AdguardRaw, false), 2);
    }

    const HTML_BLOCK: &str = "!#if cap_html_filtering\n\
        farmersjournal.ie##^script:has-text(/detect|FingerprintJS/)\n\
        !#else\n\
        farmersjournal.ie##+js(rmnt, script, /detect|FingerprintJS/)\n\
        !#endif\n";

    #[test]
    fn raw_ag_cap_html_follows_trust() {
        for origin in [Origin::Ubo, Origin::AdguardRaw] {
            let trusted = active(HTML_BLOCK, origin, true);
            assert!(trusted[0].contains("##^script"), "{origin:?} {trusted:?}");
            assert_eq!(trusted.len(), 1);
            let untrusted = active(HTML_BLOCK, origin, false);
            assert!(
                untrusted[0].contains("+js(rmnt"),
                "{origin:?} {untrusted:?}"
            );
            assert_eq!(untrusted.len(), 1);
        }
    }

    fn rules_of(lines: Vec<String>) -> Vec<String> {
        lines
            .into_iter()
            .filter(|l| !l.is_empty() && !l.starts_with('!'))
            .collect()
    }

    #[test]
    fn hint_applies_to_the_line_right_after_it_only() {
        let ag = |t: &str| rules_of(active(t, Origin::AdguardRaw, false));
        // A comment or blank line between hint and rule cancels it (FiltersCompiler reads
        // `rules[i - 1]`), and a hint covers one line.
        assert_eq!(ag("!+ NOT_PLATFORM(cli)\n! note\na\n"), ["a"]);
        assert_eq!(ag("!+ NOT_PLATFORM(cli)\n\na\n"), ["a"]);
        assert_eq!(ag("!+ NOT_PLATFORM(cli)\na\nb\n"), ["b"]);
        // Only the last of stacked hints counts.
        assert_eq!(ag("!+ NOT_PLATFORM(cli)\n!+ PLATFORM(cli)\na\n"), ["a"]);
        assert!(ag("!+ PLATFORM(cli)\n!+ NOT_PLATFORM(cli)\na\n").is_empty());
        // Several PLATFORM lists on one hint are a union.
        assert_eq!(ag("!+ PLATFORM(ios) PLATFORM(cli)\na\n"), ["a"]);
    }

    #[test]
    fn hint_skips_directives_and_inactive_lines_like_the_compiler() {
        let ag = |t: &str| rules_of(active(t, Origin::AdguardRaw, false));
        // Conditions are resolved first: a hint before a resolved `!#if` meets the rule inside.
        assert!(ag("!+ NOT_PLATFORM(cli)\n!#if adguard\na\n!#endif\nb\n") == ["b"]);
        // The inactive rule is gone, so the hint reaches the next active one.
        assert_eq!(
            ag("!+ NOT_PLATFORM(cli)\n!#if ext_ublock\nx\n!#endif\na\nb\n"),
            ["b"]
        );
        // A hint inside an inactive branch is discarded with it and never leaks past `!#endif`.
        assert_eq!(
            ag("!#if ext_ublock\n!+ NOT_PLATFORM(cli)\nx\n!#endif\na\n"),
            ["a"]
        );
    }

    #[test]
    fn hint_before_include_reaches_the_included_first_rule() {
        let inc = HashMap::from([("inc.txt".to_string(), "i1\ni2\n".to_string())]);
        let run = |t: &str| {
            let (text, _) = preprocess_and_meta_for(t, &inc, false, Origin::AdguardRaw);
            text.lines().map(str::to_string).collect::<Vec<_>>()
        };
        // The compiler splices the include first, so the hint sits right before `i1`.
        assert_eq!(
            rules_of(run("!+ NOT_PLATFORM(cli)\n!#include inc.txt\nafter\n")),
            ["i2", "after"]
        );
    }

    #[test]
    fn ubo_unknown_token_keeps_both_branches() {
        // uBO `splitter`: an unknown expression is neither discarded nor taken.
        let both = "!#if env_newthing\nyes\n!#else\nelse\n!#endif\nafter\n";
        assert_eq!(active(both, Origin::Ubo, false), ["yes", "else", "after"]);
        // Also nested in a branch that is itself inactive.
        let nested = "!#if env_firefox\n!#if env_newthing\nn\n!#endif\n!#endif\n";
        assert!(active(nested, Origin::Ubo, false).is_empty());
        // Unknown `cap_*` is known-false; `!` of an unknown stays unknown.
        assert_eq!(
            active(
                "!#if cap_future\na\n!#else\nb\n!#endif\n",
                Origin::Ubo,
                false
            ),
            ["b"]
        );
        assert_eq!(
            active(
                "!#if !env_newthing\na\n!#else\nb\n!#endif\n",
                Origin::Ubo,
                false
            ),
            ["a", "b"]
        );
        // uBO evaluates left to right and only an unknown first token can be absorbed.
        let case = |e: &str| {
            active(
                &format!("!#if {e}\na\n!#else\nb\n!#endif\n"),
                Origin::Ubo,
                false,
            )
        };
        assert_eq!(case("env_newthing || ext_ublock"), ["a"]);
        assert_eq!(case("env_newthing || env_firefox"), ["b"]);
        assert_eq!(case("ext_ublock || env_newthing"), ["a", "b"]);
        assert_eq!(case("(ext_ublock && env_chromium)"), ["a"]);
        assert_eq!(case("ext_ublock && !env_chromium"), ["b"]);
        assert_eq!(case("ext_ublock &&env_chromium"), ["a", "b"]);
    }

    #[test]
    fn raw_ag_unknown_token_is_false() {
        // FiltersDownloader `resolveConditionConstant`: anything not defined is false.
        let t = "!#if env_newthing\nyes\n!#else\nelse\n!#endif\n";
        assert_eq!(active(t, Origin::AdguardRaw, false), ["else"]);
    }

    #[test]
    fn syntax_family_of_url_table() {
        // `/extension/ublock/` is AdGuard's translation to uBO syntax; the other product builds and
        // raw sources are AdGuard syntax. Evidence: the same filter 2 in both builds holds
        // `site##sel:matches-css(...)` (ublock) where chromium has `site#?#sel:matches-css(...)`.
        let cases = [
            ("https://filters.adtidy.org/extension/ublock/filters/2.txt", false),
            ("https://filters.adtidy.org/extension/ublock/filters/3.txt", false),
            ("https://filters.adtidy.org/extension/chromium/filters/2.txt", true),
            ("https://filters.adtidy.org/extension/chromium/filters/3.txt", true),
            ("https://filters.adtidy.org/extension/firefox/filters/2.txt", true),
            ("https://filters.adtidy.org/extension/edge/filters/2.txt", true),
            ("https://filters.adtidy.org/extension/opera/filters/2.txt", true),
            ("https://filters.adtidy.org/extension/safari/filters/2.txt", true),
            ("https://filters.adtidy.org/windows/filters/2.txt", true),
            ("https://filters.adtidy.org/mac/filters/2.txt", true),
            ("https://filters.adtidy.org/android/filters/2.txt", true),
            ("https://filters.adtidy.org/ios/filters/2.txt", true),
            ("https://filters.adtidy.org/cli/filters/2.txt", true),
            ("https://filters.adtidy.org/", false),
            ("https://filters.adtidy.org/extension/", false),
            ("https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/BaseFilter/sections/adservers.txt", true),
            ("https://filters.adguard.com/filters/2.txt", true),
            ("https://easylist.to/easylist/easylist.txt", false),
            ("https://ublockorigin.github.io/uAssets/filters/filters.min.txt", false),
            ("https://example.com/filters.adtidy.org/windows/filters/2.txt", false),
            ("https://filters.adtidy.org.evil.test/windows/filters/2.txt", false),
            ("https://evil.test\\@filters.adtidy.org/windows/filters/2.txt", false),
            ("file:///extension/chromium/filters/2.txt", false),
            ("not a url", false),
        ];
        for (url, want) in cases {
            assert_eq!(url_is_adguard_syntax(url), want, "{url}");
        }
    }

    #[test]
    fn origin_of_url_table() {
        use Origin::{AdguardRaw as Ag, Ubo};
        let cases = [
            // The catalogue (crates/list-service/assets/catalogue/filters.json).
            ("https://easylist.to/easylist/easylist.txt", Ubo),
            ("https://easylist-downloads.adblockplus.org/easyprivacy.txt", Ubo),
            ("https://ublockorigin.github.io/uAssets/filters/filters.min.txt", Ubo),
            ("https://filters.adtidy.org/extension/ublock/filters/2_without_easylist.txt", Ubo),
            ("https://filters.adtidy.org/extension/ublock/filters/3.txt", Ubo),
            ("https://raw.githubusercontent.com/ABPindo/indonesianadblockrules/master/subscriptions/abpindo.txt", Ubo),
            ("https://raw.githubusercontent.com/metril/argus-lists/main/filters/argus-base.txt", Ubo),
            ("https://secure.fanboy.co.nz/fanboy-social.txt", Ubo),
            // Raw AdGuard sources a user may add.
            ("https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/BaseFilter/sections/adservers.txt", Ag),
            ("https://raw.githubusercontent.com/adguardteam/AdGuardSDNSFilter/master/Filters/filter.txt", Ag),
            ("https://github.com/AdguardTeam/AdguardFilters/raw/master/SpywareFilter/sections/tracking_servers.txt", Ag),
            ("https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt", Ag),
            ("https://filters.adguard.com/filters/2.txt", Ag),
            ("https://cdn.adguard.org/public/Adguard/Filters/filter_2.txt", Ag),
            // Compiled AdGuard builds and look-alikes are not raw.
            ("https://filters.adtidy.org/windows/filters/2.txt", Ubo),
            ("https://raw.githubusercontent.com/notadguardteam/x/master/a.txt", Ubo),
            ("https://example.com/adguard.com/list.txt", Ubo),
            ("https://notadguard.com/list.txt", Ubo),
            ("https://cdn.jsdelivr.net/gh/AdguardTeam/AdguardFilters@master/BaseFilter/sections/adservers.txt", Ag),
            ("https://cdn.jsdelivr.net/gh/someone/AdguardFilters@master/a.txt", Ubo),
            ("https://cdn.jsdelivr.net/npm/AdguardTeam/a.txt", Ubo),
            // Hostile spellings: the request goes to the real host the URL parser finds.
            ("https://evil.test\\@raw.githubusercontent.com/AdguardTeam/x", Ubo),
            ("https://evil.test?@raw.githubusercontent.com/AdguardTeam/x", Ubo),
            ("https://evil.test#@raw.githubusercontent.com/AdguardTeam/x", Ubo),
            ("https://raw.githubusercontent.com@evil.test/AdguardTeam/x", Ubo),
            ("https://raw.githubusercontent.com:pw@evil.test/AdguardTeam/x", Ubo),
            ("https://raw.githubusercontent.com.evil.test/AdguardTeam/x", Ubo),
            ("https://evil.test/https://raw.githubusercontent.com/AdguardTeam/x", Ubo),
            ("https://evil.test/?u=https://filters.adguard.com/x", Ubo),
            ("https://evil.test@filters.adguard.com/x", Ag),
            ("ftp://filters.adguard.com/x", Ubo),
            ("https://RAW.GithubUserContent.com/AdguardTeam/x", Ag),
            ("not a url", Ubo),
        ];
        for (url, want) in cases {
            assert_eq!(Origin::of_url(url), want, "{url}");
        }
    }

    #[test]
    fn regex_end_anchor_rewrite_counts_backslashes() {
        // Odd run: `\$` is a literal dollar, left alone. Even run: a real anchor.
        assert_eq!(routed(r"/re\$/"), r"emit:/re\$/");
        assert_eq!(routed(r"/re\\$/"), r"emit:/re\\\z/");
        assert_eq!(routed(r"/re\\\$/"), r"emit:/re\\\$/");
        assert_eq!(routed(r"@@/re\\\\$/"), r"emit:@@/re\\\\\z/");
    }

    #[test]
    fn uritransform_is_urltransform() {
        let Some(Rule::Ext(e)) = convert_line("||a.com^$uritransform=/a/b/,reason=x", false) else {
            panic!("not ext")
        };
        assert_eq!(e.raw, "||a.com^$urltransform=/a/b/");
        assert_eq!(e.kind, ExtKind::UrlTransform);
    }

    #[test]
    fn allowlist_keeps_bracket_prefix() {
        let Some(Rule::Ext(e)) = convert_line("[$path=/x]##.ad", true) else {
            panic!("not ext")
        };
        assert_eq!(
            (e.kind, e.raw.as_str()),
            (ExtKind::CosmeticLocation, "[$path=/x]#@#.ad")
        );
    }

    #[test]
    fn rejected_cosmetic_location_classifies_as_ext() {
        for l in [
            "[$path=/x]##.ad",
            "[$domain=/re$/]#?#div:has(a)",
            r"/^a\.com$/##.ad",
        ] {
            let e = crate::formats::classify_rejected(l).unwrap();
            assert_eq!(e.kind, ExtKind::CosmeticLocation, "{l}");
        }
    }

    #[test]
    fn domains_of_prefixed_and_regex_rules() {
        assert_eq!(
            rule_domains("[$domain=a.com|~b.com]##x"),
            vec!["a.com", "~b.com"]
        );
        assert_eq!(
            rule_domains(r"/^a{1,2}\.com$/,b.com##x"),
            vec![r"/^a{1,2}\.com$/", "b.com"]
        );
        assert_eq!(
            rule_domains(r"||a^$script,domain=/x,y$/|b.com"),
            vec!["/x,y$/", "b.com"]
        );
    }

    // ---- ABP snippets ---------------------------------------------------------------------

    fn emitted(line: &str) -> Vec<String> {
        match convert_line(line, false) {
            Some(Rule::Emit(r, _)) => r,
            _ => panic!("{line}: {}", routed(line)),
        }
    }

    #[test]
    fn abp_semicolon_multi() {
        assert_eq!(
            emitted("a.com#$#abort-on-property-read foo; abort-on-property-write bar;"),
            [
                "a.com##+js(abort-on-property-read, foo)",
                "a.com##+js(abort-on-property-write, bar)"
            ]
        );
        // An exception turns every call into an exception.
        assert_eq!(
            emitted("a.com#@$#abort-on-property-read foo; abort-on-property-write bar"),
            [
                "a.com#@#+js(abort-on-property-read, foo)",
                "a.com#@#+js(abort-on-property-write, bar)"
            ]
        );
        // One call nothing implements: the others still apply, it is handed off alone.
        let Some(Rule::Split(rules, e)) = convert_line(
            "a.com#$#abort-on-property-read foo; hide-if-contains x",
            false,
        ) else {
            panic!(
                "{}",
                routed("a.com#$#abort-on-property-read foo; hide-if-contains x")
            );
        };
        assert_eq!(rules, ["a.com##+js(abort-on-property-read, foo)"]);
        assert_eq!(
            (e.kind, e.raw.as_str()),
            (ExtKind::Snippet, "a.com#$#hide-if-contains x")
        );
    }

    #[test]
    fn abp_quoted_args() {
        use crate::formats::parse_abp_snippets as parse;
        // Only `'` quotes: a `"` is an ordinary character.
        let c = parse(r#"log 'a b' "c;d" e\;f g\ h A; log x"#).unwrap();
        assert_eq!(c.len(), 3);
        assert_eq!(c[0].args, ["a b", "\"c"]);
        assert_eq!(c[1].name, "d\"");
        assert_eq!(c[1].args, ["e;f", "g h", "A"]);
        assert_eq!(c[2].args, ["x"]);
        assert_eq!(c[0].raw, r#"log 'a b' "c"#);
        // An empty quoted argument is an argument; `;;` and a trailing `;` are empty calls.
        let c = parse("x ''; ;; y").unwrap();
        assert_eq!(c[0].args, [""]);
        assert_eq!(c[1].name, "y");
        assert_eq!(c.len(), 2);
        assert_eq!(
            emitted("a.com#$#abort-current-inline-script 'a b' 'c;d'"),
            ["a.com##+js(abort-current-script, a b, c;d)"]
        );
        // A comma in an argument is escaped for the engine.
        assert_eq!(
            emitted("a.com#$#abort-on-property-read 'a,b'"),
            [r"a.com##+js(abort-on-property-read, a\,b)"]
        );
    }

    #[test]
    fn abp_snippet_parse_follows_eyeo_parse_script() {
        use crate::formats::parse_abp_snippets as parse;
        let args = |s: &str| parse(s).unwrap().remove(0).args;
        // `"` is literal, so these are valid rules.
        assert_eq!(
            args(r#"abort-current-inline-script document.write /src="http/"#),
            ["document.write", "/src=\"http/"]
        );
        assert_eq!(args(r#"abort-on-property-read "x""#), ["\"x\""]);
        // `\n \r \t` are control characters; any other escaped character is itself.
        assert_eq!(args(r"log 'a\nb\rc\td\qe'"), ["a\nb\rc\tdqe"]);
        // `\u` takes exactly four characters, with `parseInt(.., 16)` semantics.
        assert_eq!(args(r"log \u0041\u00e9"), ["A\u{e9}"]);
        assert_eq!(args(r"log \u00g1"), ["\u{0}"]);
        assert_eq!(args(r"log \u0x41"), ["A"]);
        assert_eq!(args(r"log \u+041"), ["A"]);
        assert_eq!(args(r"log x\uzzzzy"), ["xy"]);
        // Surrogate pairs join.
        assert_eq!(args(r"log \ud83d\ude00"), ["\u{1F600}"]);
        // An escaped quote and an escaped backslash.
        assert_eq!(args(r"log \' \\"), ["'", "\\"]);
        // Quote runs may hold `;` and white space; a closed quote makes an empty argument count.
        assert_eq!(args("log '' 'a;b'"), ["", "a;b"]);
        assert_eq!(args("log a'b c'd"), ["ab cd"]);
        // The appended `;` is swallowed by an open quote, escape or `\u`: only the last call goes.
        let c = parse("log x; abort-on-property-read 'foo").unwrap();
        assert_eq!((c.len(), c[0].name.as_str()), (1, "log"));
        let c = parse("log x; log y\\").unwrap();
        assert_eq!((c.len(), c[0].args.clone()), (1, vec!["x".to_string()]));
        assert_eq!(parse("log x; log y\\u12").unwrap().len(), 1);
        assert!(parse("log 'open").unwrap().is_empty());
        assert_eq!(
            emitted("a.com#$#log x; abort-on-property-read 'foo"),
            ["a.com##+js(ag:log, x)"]
        );
        // A negative `\u` value is a RangeError in `String.fromCodePoint`.
        assert!(parse(r"log \u-001").is_err());
        // JavaScript white space separates and trims.
        assert_eq!(args("log\u{a0}a\u{3000}b"), ["a", "b"]);
    }

    #[test]
    fn snippet_arguments_never_break_the_converter_output() {
        // A newline in an argument would start another rule line.
        for body in [
            r"log 'x\u000a##+js(set, a, b)'",
            r"log 'x\ny'",
            r"log 'x\u000d'",
            "log 'x\u{2028}y'",
            r"log \u0009",
        ] {
            let line = format!("a.com#$#{body}");
            assert!(
                routed(&line).starts_with("err:"),
                "{body}: {}",
                routed(&line)
            );
        }
        // Arguments the engine's reader would misread are written so it reads them back.
        assert_eq!(
            emitted(r"a.com#$#abort-current-inline-script document.write \'ad"),
            [r#"a.com##+js(abort-current-script, document.write, "'ad")"#]
        );
        // A single backslash at the end can only be written in the last argument.
        assert_eq!(
            emitted(r"a.com#$#abort-current-inline-script 'foo\\'"),
            [r"a.com##+js(abort-current-script, foo\)"]
        );
        assert_eq!(
            emitted(r"a.com#$#abort-current-inline-script 'foo\\\\' bar"),
            [r"a.com##+js(abort-current-script, 'foo\\', bar)"]
        );
        assert!(routed(r"a.com#$#abort-current-inline-script 'foo\\' bar").starts_with("err:"));
        assert_eq!(
            emitted("a.com#$#abort-current-inline-script ' x '"),
            ["a.com##+js(abort-current-script, ' x ')"]
        );
        // Not representable: an argument holding every quote character.
        assert!(routed(r#"a.com#$#abort-on-property-read '\'"`'"#).starts_with("err:"));
    }

    #[test]
    fn abp_snippet_arguments_follow_the_scriptlets_parameters() {
        // prevent-listener: ABP's third argument is a selector, AdGuard's is `elements, <sel>`.
        let r = emitted("a.com#$#prevent-listener click foo .ad");
        assert_eq!(r.len(), 1);
        assert!(r[0].ends_with("click, foo, elements, .ad)"), "{}", r[0]);
        assert!(emitted("a.com#$#prevent-listener click")[0].ends_with("click)"));
        assert!(emitted("a.com#$#prevent-listener click foo")[0].ends_with("click, foo)"));
        assert_eq!(routed("a.com#$#prevent-listener"), "ext:snippet");
        assert_eq!(
            routed("a.com#$#prevent-listener click '' window"),
            "ext:snippet"
        );
        // cookie-remover: the second argument repeats the removal every second.
        assert!(emitted("a.com#$#cookie-remover utm")[0].ends_with("utm)"));
        assert_eq!(routed("a.com#$#cookie-remover utm true"), "ext:snippet");
        assert_eq!(routed("a.com#$#cookie-remover utm false"), "ext:snippet");
        assert!(emitted("a.com#$#cookie-remover utm ''")[0].ends_with("utm)"));
        assert_eq!(routed("a.com#$#cookie-remover"), "ext:snippet");
        // abort-on-property-*: `setConfigurable` is not a parameter of the AdGuard scriptlet.
        assert_eq!(
            emitted("a.com#$#abort-on-property-read foo true"),
            ["a.com##+js(abort-on-property-read, foo)"]
        );
        assert_eq!(
            routed("a.com#$#abort-on-property-write foo false"),
            "ext:snippet"
        );
        // abort-on-stack-trace: ABP has no such snippet; AdGuard's own (property, stack).
        assert_eq!(routed("a.com#$#abort-on-stack-trace foo"), "ext:snippet");
        assert_eq!(
            routed("a.com#$#abort-on-stack-trace foo a b"),
            "ext:snippet"
        );
        assert!(matches!(
            convert_line("a.com#$#abort-on-stack-trace foo bar", false),
            Some(Rule::Emit(..))
        ));
        // override-property-read: value keywords, and `setConfigurable` (3rd) is not `stack`.
        for (v, set) in [
            ("false", "false"),
            ("true", "true"),
            ("null", "null"),
            ("undefined", "undefined"),
            ("noopFunc", "noopFunc"),
            ("emptyArray", "emptyArr"),
            ("emptyObj", "emptyObj"),
            ("42", "42"),
            ("007", "7"),
            ("''", "\"''\""),
        ] {
            let r = emitted(&format!("a.com#$#override-property-read x {v}"));
            assert!(r[0].contains("set-constant"), "{v}: {r:?}");
            assert!(r[0].ends_with(&format!("x, {set})")), "{v}: {r:?}");
        }
        for bad in [
            "a.com#$#override-property-read x",
            "a.com#$#override-property-read x falseStr",
            "a.com#$#override-property-read x trueStr",
            "a.com#$#override-property-read x 40000",
            "a.com#$#override-property-read x -1",
            "a.com#$#override-property-read x hello",
            "a.com#$#override-property-read x true false",
        ] {
            assert_eq!(routed(bad), "ext:snippet", "{bad}");
        }
        assert!(emitted("a.com#$#override-property-read x true true")[0].ends_with("x, true)"));
        // json-prune: paths and needles are space lists in both; the stack is a needle list in ABP.
        assert!(emitted("a.com#$#json-prune 'a.b c.d' 'a'")[0].ends_with("a.b c.d, a)"));
        let r = emitted("a.com#$#json-prune a.b '' 'x.js y.js'");
        assert!(r[0].ends_with(r"a.b, '', /x\.js|y\.js/)"), "{r:?}");
        assert!(emitted("a.com#$#json-prune a.b '' /x/")[0].ends_with("a.b, '', /x/)"));
        for bad in [
            "a.com#$#json-prune 'a.[].b'",
            "a.com#$#json-prune 'a.{-}.b'",
            "a.com#$#json-prune 'jsonpath($.a)'",
            "a.com#$#json-prune a '' '/x/i y'",
            "a.com#$#json-prune",
        ] {
            assert_eq!(routed(bad), "ext:snippet", "{bad}");
        }
        // A path AdGuard would read as JSONPath is forced to its legacy reading.
        assert!(emitted("a.com#$#json-prune '.a.b'")[0].ends_with(".a.b, '', '', legacy)"));
        // strip-fetch-query-parameter: the name is one literal; the pattern is a URL pattern.
        assert!(
            emitted("a.com#$#strip-fetch-query-parameter utm /api/")[0].ends_with("utm, /api/)")
        );
        assert_eq!(
            routed("a.com#$#strip-fetch-query-parameter 'a,b'"),
            "ext:snippet"
        );
        assert_eq!(
            routed("a.com#$#strip-fetch-query-parameter /^utm/"),
            "ext:snippet"
        );
        // abort-current-inline-script: (api, search) in both; extras are ignored by ABP.
        assert!(
            emitted("a.com#$#abort-current-inline-script a.b /x/ extra")[0].ends_with("a.b, /x/)")
        );
        // log passes everything on.
        assert!(emitted("a.com#$#log a b c")[0].ends_with("a, b, c)"));
    }

    #[test]
    fn media_query_css_injection_goes_to_the_extended_rules() {
        for line in [
            "example.org#$#@media (min-width: 100px) { .sel { display: none !important; } }",
            "example.org#@$#@media (min-width: 100px) { .sel { display: none !important; } }",
            "example.org#$?#@media (min-width: 100px) { .sel:has(a) { display: none !important; } }",
            "example.org#$#@MEDIA screen { .sel { top: 0 } }",
        ] {
            assert_eq!(routed(line), "ext:extended-css", "{line}");
        }
        // Plain CSS injection is unchanged.
        assert_eq!(
            emitted("example.org#$#.sel { display: none !important; }"),
            ["example.org##.sel:style(display: none !important)"]
        );
    }

    #[test]
    fn mp4_follows_ubos_validation() {
        for ok in [
            "||a.com/v/^$mp4",
            "||a.com/v/^$third-party,mp4",
            "||a.com/v/^$all,mp4",
        ] {
            assert!(routed(ok).starts_with("emit:"), "{ok}: {}", routed(ok));
        }
        for bad in [
            "||a.com/v/^$media,mp4",
            "||a.com/v/^$mp4,media",
            "||a.com/v/^$mp4,csp=script-src 'none'",
            "||a.com/v/^$mp4,removeparam=x",
            "||a.com/v/^$redirect=noopjs,mp4",
            "||a.com/v/^$mp4,popup",
            "||a.com/v/^$~script,mp4",
            "||a.com/v/^$mp4,all",
            "||a.com/v/^$mp4,mp4",
            "||a.com/v/^$mp4,empty",
        ] {
            assert!(routed(bad).starts_with("err:"), "{bad}: {}", routed(bad));
        }
    }

    #[test]
    fn aliases_reject_negation_and_values_as_ubo_does() {
        for bad in [
            "||a.com^$~strict-first-party",
            "||a.com^$strict-third-party=x",
            "||a.com^$~strict1p",
            "||a.com^$~responseheader=via",
            "||a.com^$responseheader",
            "||a.com^$~queryprune=utm",
            "||a.com^$beacon=x",
        ] {
            assert!(routed(bad).starts_with("err:"), "{bad}: {}", routed(bad));
        }
        assert_eq!(emitted("||a.com^$~beacon"), ["||a.com^$~beacon"]);
    }

    #[test]
    fn ag_too_general_is_tsurlfilters_pattern_length_without_modifiers() {
        let ag = |l: &str| convert_line_for(l, false, Origin::AdguardRaw);
        // The pattern excludes `@@`: `@@ads` has 3 characters.
        for l in ["@@ads", "@@a", "||a", "ab"] {
            assert!(matches!(ag(l), Some(Rule::Error(_))), "{l}");
        }
        // Any modifier lifts the limit; the pattern is what is left of `$`.
        for l in ["||a$third-party", "@@a$script", "ad$important"] {
            assert!(!matches!(ag(l), Some(Rule::Error(_))), "{l}");
        }
        assert!(matches!(ag("@@ads^"), Some(Rule::Emit(..))));
        // JavaScript length: an astral character is two units.
        assert!(matches!(ag("a😀"), Some(Rule::Error(_))));
        assert!(matches!(ag("😀😀"), Some(Rule::Emit(..))));
    }

    #[test]
    fn strip_fetch_query_parameter_maps() {
        let r = emitted("a.com#$#strip-fetch-query-parameter utm_source");
        assert_eq!(r.len(), 1);
        assert!(
            r[0].starts_with("a.com##+js(ag:remove-request-query-parameter, utm_source"),
            "{r:?}"
        );
    }

    #[test]
    fn abp_snippet_names_are_the_ten_abp_aliases() {
        let want = [
            "abort-current-inline-script",
            "abort-on-property-read",
            "abort-on-property-write",
            "abort-on-stack-trace",
            "cookie-remover",
            "json-prune",
            "log",
            "override-property-read",
            "prevent-listener",
            "strip-fetch-query-parameter",
        ];
        assert_eq!(crate::formats::mapped_abp_snippet_names(), want);
        for n in want {
            let more = match n {
                "abort-on-stack-trace" => " y",
                "override-property-read" => " true",
                _ => "",
            };
            let line = format!("a.com#$#{n} x{more}");
            assert!(
                matches!(convert_line(&line, false), Some(Rule::Emit(..))),
                "{n}: {}",
                routed(&line)
            );
        }
    }

    #[test]
    fn unmapped_snippet_unsupported() {
        assert_eq!(routed("a.com#$#hide-if-contains 'x'"), "ext:snippet");
        assert_eq!(routed("a.com#$#hide-if-contains x; trace y"), "ext:snippet");
        assert_eq!(routed("a.com#@$#hide-if-contains x"), "ext:snippet");
        assert_eq!(routed("a.com#$#"), "err:empty snippet");
    }

    #[test]
    fn css_injection_and_snippet_readings_of_hash_dollar_hash() {
        // CSS injection: a selector, then a declaration block.
        assert_eq!(
            emitted("a.com#$#.sel { color: red }"),
            ["a.com##.sel:style(color: red)"]
        );
        assert_eq!(
            emitted("a.com#@$#.sel { color: red }"),
            ["a.com#@#.sel:style(color: red)"]
        );
        assert_eq!(
            emitted("a.com#$#.sel { remove: true }"),
            ["a.com##.sel:remove()"]
        );
        // A snippet whose arguments end in a brace is still the snippet when it starts with a
        // snippet name...
        assert_eq!(
            emitted("a.com#$#abort-on-property-read x {}"),
            ["a.com##+js(abort-on-property-read, x)"]
        );
        // ...while a first token that merely contains `{` is no snippet name.
        assert!(emitted("a.com#$#foo{color:red}")[0].starts_with("a.com##foo:style("));
        assert_eq!(routed("a.com#$#foo{bar} baz"), "ext:snippet");
        assert_eq!(routed("a.com#$#abort-on-property-read{x} y"), "ext:snippet");
        // `#$?#` is extended CSS only.
        assert_eq!(
            routed("a.com#$?#div:has(a) { color: red }"),
            "emit:a.com##div:has(a):style(color: red)"
        );
    }

    // ---- option aliases ---------------------------------------------------------------------

    #[test]
    fn strict_long_names() {
        assert_eq!(
            emitted("||a.com^$strict-first-party"),
            ["||a.com^$strict1p"]
        );
        assert_eq!(
            emitted("||a.com^$script,strict-third-party"),
            ["||a.com^$script,strict3p"]
        );
        assert_eq!(
            emitted("@@||a.com^$strict-third-party"),
            ["@@||a.com^$strict3p"]
        );
    }

    #[test]
    fn queryprune_is_removeparam() {
        assert_eq!(
            emitted("||a.com^$queryprune=utm"),
            ["||a.com^$removeparam=utm"]
        );
        assert_eq!(emitted("||a.com^$queryprune"), ["||a.com^$removeparam"]);
        assert_eq!(
            emitted("||a.com^$QueryPrune=/^u/"),
            ["||a.com^$removeparam=/^u/"]
        );
    }

    #[test]
    fn beacon_is_ping() {
        // The engine reads `beacon` itself; it is left alone there and in the extended parser.
        assert_eq!(emitted("||a.com^$beacon"), ["||a.com^$beacon"]);
    }

    #[test]
    fn rewrite_and_responseheader_synonyms() {
        assert_eq!(
            emitted("||a.com^$rewrite=noopjs"),
            ["||a.com^$redirect=noopjs"]
        );
        assert_eq!(
            emitted("||a.com^$rewrite=abp-resource:blank-js"),
            ["||a.com^$redirect=blank-js"]
        );
        let Some(Rule::Ext(e)) = convert_line("||a.com^$responseheader=via", false) else {
            panic!("{}", routed("||a.com^$responseheader=via"));
        };
        assert_eq!(
            (e.kind, e.raw.as_str()),
            (ExtKind::Header, "||a.com^$header=via")
        );
    }

    #[test]
    fn request_context_options_reach_the_extended_rules() {
        for (line, kind) in [
            (
                "||a.com^$script,top=b.com|~c.com",
                ExtKind::UnsupportedOption,
            ),
            (
                "||a.com^$script,3p,requestheader=Cookie:*x*",
                ExtKind::Header,
            ),
            ("@@||a.com^$requestheader=x", ExtKind::Header),
            ("1.2.3.4$network", ExtKind::UnsupportedOption),
            ("@@1.2.3.4:443$network", ExtKind::UnsupportedOption),
            (
                "[2001:4860:4860::8888]:443^$network",
                ExtKind::UnsupportedOption,
            ),
            (
                "/.+:3[0-9]{4}/$network,important",
                ExtKind::UnsupportedOption,
            ),
        ] {
            let e = match convert_line(line, false) {
                Some(Rule::Ext(e)) => e,
                // Left to the engine, which rejects the option it does not know; the rejected
                // line is then handed off as an unsupported option.
                Some(Rule::Emit(r, false)) if r == [line] => {
                    crate::formats::classify_rejected(line).expect("handed off")
                }
                _ => panic!("{line}: {}", routed(line)),
            };
            assert_eq!((e.kind, e.raw.as_str()), (kind, line), "{line}");
        }
    }

    #[test]
    fn mp4_redirect() {
        assert_eq!(
            emitted("||a.com/v/^$mp4"),
            ["||a.com/v/^$media,redirect=noopmp4-1s"]
        );
        assert_eq!(
            emitted("||a.com/v/^$third-party,mp4"),
            ["||a.com/v/^$third-party,media,redirect=noopmp4-1s"]
        );
        for bad in [
            "@@||a.com/v/^$mp4",
            "||a.com/v/^$~mp4",
            "||a.com/v/^$mp4=1",
            "||a.com/v/^$mp4,redirect=noopjs",
            "||a.com/v/^$mp4,image",
            "||a.com/v/^$mp4,media",
        ] {
            assert!(routed(bad).starts_with("err:"), "{bad}: {}", routed(bad));
        }
    }

    #[test]
    fn ag_rule_under_4_chars_dropped() {
        let ag = |l: &str| convert_line_for(l, false, Origin::AdguardRaw);
        let ubo = |l: &str| convert_line_for(l, false, Origin::Ubo);
        // Network rules: a 3-character rule is dropped, a 4-character one kept.
        for l in ["||a", "@@a", "ads", "a.b"] {
            assert!(matches!(ag(l), Some(Rule::Error(_))), "{l}");
            assert!(!matches!(ubo(l), Some(Rule::Error(_))), "{l}");
        }
        assert!(matches!(ag("||a^"), Some(Rule::Emit(..))));
        assert!(matches!(ag("-ad-"), Some(Rule::Emit(..))));
        // Only network rules: cosmetic rules, comments and blanks are not held to it.
        assert!(matches!(ag("##a"), Some(Rule::Emit(..))));
        assert!(matches!(ag("a##b"), Some(Rule::Emit(..))));
        assert!(ag("!x").is_none() && ag("").is_none() && ag("  ").is_none());
        // The count is characters, not bytes.
        assert!(matches!(ag("äöü"), Some(Rule::Error(_))));
        assert!(matches!(ag("äöüx"), Some(Rule::Emit(..))));
    }
}
