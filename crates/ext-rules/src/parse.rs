//! Rule text -> typed rule.

use crate::re::{Budget, JsFlags, JsRegex};
use filter_engine::formats::{split_cosmetic, split_options, ExtKind, ExtRule};

use crate::cookie::CookieSpec;
use crate::headers::is_removable_header;
use crate::hls::HlsPrune;
use crate::jsonprune::JsonPrune;
use crate::location::Location;
use crate::pattern::Pattern;
use crate::removeparam::RemoveParam;
use crate::replace::ReplaceSpec;
use crate::urlskip::UrlSkip;
use crate::util::{compile_slash_regex, host_is_or_under, DomainSet};
use crate::xmlprune::XmlPrune;
use std::net::IpAddr;

/// Bit set of rule behaviours; exceptions carry a mask of what they disable.
pub mod target {
    pub const BLOCK: u32 = 1;
    pub const REPLACE: u32 = 1 << 1;
    pub const JSONPRUNE: u32 = 1 << 2;
    pub const XMLPRUNE: u32 = 1 << 3;
    pub const HLS: u32 = 1 << 4;
    pub const REMOVEHEADER: u32 = 1 << 5;
    pub const COOKIE: u32 = 1 << 6;
    pub const PERMISSIONS: u32 = 1 << 7;
    pub const URLTRANSFORM: u32 = 1 << 8;
    pub const HEADER: u32 = 1 << 9;
    pub const HTML: u32 = 1 << 10;
    pub const JS: u32 = 1 << 11;
    pub const SNIPPET: u32 = 1 << 12;
    pub const SCRIPTLET: u32 = 1 << 13;
    pub const PCSS: u32 = 1 << 14;
    /// `$specifichide`: switches off the page's host-specific element hiding.
    pub const SPECIFICHIDE: u32 = 1 << 15;
    pub const REMOVEPARAM: u32 = 1 << 16;
    /// Exception only: `$stealth`. Not part of [`ALL`] (a `$document` exception leaves Stealth
    /// Mode on).
    pub const STEALTH: u32 = 1 << 17;
    /// `$redirect=` / `$redirect-rule=` (and their exceptions).
    pub const REDIRECT: u32 = 1 << 18;
    /// `$urlskip=` (and its exceptions).
    pub const URLSKIP: u32 = 1 << 19;
    /// Exception only: `$generichide` switches off generic (not host-specific) cosmetics.
    pub const GENERICHIDE: u32 = 1 << 20;
    /// Exception only: `$genericblock` switches off generic network rules.
    pub const GENERICBLOCK: u32 = 1 << 21;
    /// `$csp=` (and its exceptions).
    pub const CSP: u32 = 1 << 22;
    /// `$inline-script` / `$inline-font` (and their exceptions): the policies uBO injects for
    /// them. Separate from [`CSP`]: an `@@...$csp` exception does not cancel them, as in uBO.
    pub const INLINE: u32 = 1 << 23;
    /// `$referrerpolicy=` (and its exceptions).
    pub const REFERRERPOLICY: u32 = 1 << 24;
    /// Exception only: `$extension` switches off userscripts (all, or those its value names).
    /// Not part of [`ALL`]: a `$document` exception does not reach userscripts here, because the
    /// network engine, which takes most `$document` exceptions, cannot tell which list dialect
    /// wrote one, and an EasyList `$document` exception must not silently disable the user's own
    /// userscripts.
    pub const USERSCRIPT: u32 = 1 << 25;
    pub const ALL: u32 = ((1 << 17) - 1)
        | REDIRECT
        | URLSKIP
        | GENERICHIDE
        | GENERICBLOCK
        | CSP
        | INLINE
        | REFERRERPOLICY;
    /// AdGuard `$network`: a firewall-style rule on the remote endpoint (IP and port). Not part of
    /// [`ALL`]; such rules sit in no request or response index and are judged at connect time.
    pub const NETWORK: u32 = 1 << 26;
}

/// Stage bits: when a rule is evaluated.
pub(crate) const STAGE_REQ: u8 = 1;
pub(crate) const STAGE_RESP: u8 = 2;

pub(crate) const T_DOC: u16 = 1;
pub(crate) const T_ALL: u16 = (1 << 12) - 1;

/// Why a rule could not be turned into an active rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleError {
    /// Malformed.
    Invalid(String),
    /// Well-formed but uses something this crate does not implement.
    Unsupported(String),
    /// A style block that could load resources or escape the declaration list.
    Unsafe(String),
    /// Well-formed, but meaningless for a proxy (`$popunder`: needs the browser's window state).
    NotApplicable(String),
}

impl RuleError {
    pub fn reason(&self) -> &str {
        match self {
            Self::Invalid(s) | Self::Unsupported(s) | Self::Unsafe(s) | Self::NotApplicable(s) => s,
        }
    }
}

impl std::fmt::Display for RuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(s) => write!(f, "invalid: {s}"),
            Self::Unsupported(s) => write!(f, "unsupported: {s}"),
            Self::Unsafe(s) => write!(f, "unsafe: {s}"),
            Self::NotApplicable(s) => write!(f, "not applicable: {s}"),
        }
    }
}

fn inv<T>(s: impl Into<String>) -> Result<T, RuleError> {
    Err(RuleError::Invalid(s.into()))
}
fn uns<T>(s: impl Into<String>) -> Result<T, RuleError> {
    Err(RuleError::Unsupported(s.into()))
}

/// A `$header=` / `$requestheader=` condition on a response (or request) header.
///
/// Two dialects, chosen by the list the rule comes from:
/// * uBO (`static-filtering-parser.js` `parseHeaderValue`, `static-net-filtering.js`
///   `FilterOnHeaders`): the name is case-insensitive; a plain value is a case-insensitive
///   unanchored substring in which `*` stands for any run and `?` for zero or one character
///   (`.*` / `.?`); `/re/` or `/re/i` is a regular expression (case-sensitive unless `i`); a
///   leading `~` negates; an absent header matches only a negated condition; an empty value only
///   asks for the header's presence.
/// * AdGuard KB "$header": the name is case-insensitive and the value is compared as a whole
///   (a string, or a `/regex/`); the KB documents no glob, substring or negation form.
#[derive(Debug, Clone)]
pub struct HeaderMatch {
    pub value: String,
    name: String,
    cond: HeaderCond,
    negate: bool,
    /// `requestheader=`: judged on the request's headers, before it is sent upstream.
    pub request: bool,
}

#[derive(Debug, Clone)]
enum HeaderCond {
    Present,
    /// uBO `name:~`: an empty value asks only for presence, and a negated presence test holds
    /// with or without the header.
    Always,
    /// AdGuard: the whole (trimmed) value, case-insensitive.
    Equals(String),
    /// uBO: lower-cased substring.
    Contains(String),
    Regex(JsRegex),
}

fn glob_to_regex(s: &str) -> String {
    let esc = |t: &str| {
        let mut o = String::with_capacity(t.len());
        for c in t.chars() {
            if "\\^$.*+?()[]{}|/".contains(c) {
                o.push('\\');
            }
            o.push(c);
        }
        o
    };
    // uBO `parseHeaderValue` (static-filtering-parser.js): split at `(?<!\\)[*?]` on the raw text,
    // then `escapeForRegex` (backslash included) on every part: a wildcard right after a
    // backslash is literal.
    let (mut out, mut beg, b) = (String::new(), 0, s.as_bytes());
    for (i, &c) in b.iter().enumerate() {
        if matches!(c, b'*' | b'?') && (i == 0 || b[i - 1] != b'\\') {
            out.push_str(&esc(&s[beg..i]));
            out.push_str(if c == b'*' { ".*" } else { ".?" });
            beg = i + 1;
        }
    }
    out.push_str(&esc(&s[beg..]));
    out
}

impl HeaderMatch {
    /// uBO dialect. `name`, `name:value`, `name:/regex/i`, `name:~value`.
    pub fn parse(v: &str) -> Result<Self, String> {
        Self::parse_dialect(v, false)
    }

    /// Parse `v` as the AdGuard dialect when `adguard`, else as uBO's.
    pub fn parse_dialect(v: &str, adguard: bool) -> Result<Self, String> {
        let (name, val) = match v.split_once(':') {
            Some((n, x)) => (n, Some(x)),
            None => (v, None),
        };
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            return Err("empty header name".into());
        }
        let (mut negate, mut cond) = (false, HeaderCond::Present);
        if let Some(x) = val {
            let x = match x.strip_prefix('~') {
                Some(r) => {
                    negate = true;
                    r
                }
                None => x,
            };
            cond = if adguard {
                match x
                    .strip_prefix('/')
                    .and_then(|r| r.rfind('/').map(|i| (&r[..i], &r[i + 1..])))
                {
                    Some((re, fl)) => HeaderCond::Regex(
                        JsRegex::new(re, JsFlags::new(1 << 20).icase(fl.contains('i')))
                            .map_err(|e| format!("unsupported regex: {e}"))?,
                    ),
                    None => HeaderCond::Equals(x.to_string()),
                }
            } else if x.is_empty() {
                if negate {
                    HeaderCond::Always
                } else {
                    HeaderCond::Present
                }
            } else if let Some((re, fl)) = x
                .strip_prefix('/')
                .and_then(|r| {
                    r.strip_suffix("/i")
                        .map(|m| (m, true))
                        .or(r.strip_suffix('/').map(|m| (m, false)))
                })
                .filter(|(m, _)| !m.is_empty())
            {
                HeaderCond::Regex(
                    JsRegex::new(re, JsFlags::new(1 << 20).icase(fl))
                        .map_err(|e| format!("unsupported regex: {e}"))?,
                )
            } else if x.contains(['*', '?']) || !x.is_ascii() {
                // (A non-ASCII plain value goes through the regex too: JavaScript's `i` flag
                // folds more than ASCII case.)
                HeaderCond::Regex(
                    JsRegex::new(&glob_to_regex(x), JsFlags::new(1 << 20).icase(true))
                        .map_err(|e| format!("unsupported regex: {e}"))?,
                )
            } else {
                HeaderCond::Contains(x.to_ascii_lowercase())
            };
        }
        Ok(Self {
            value: v.to_string(),
            name,
            cond,
            negate,
            request: false,
        })
    }

    /// Does any header satisfy the condition?
    pub fn matches(&self, headers: &[(&str, &str)]) -> bool {
        self.matches_with(headers, &mut Budget::new())
    }

    /// [`Self::matches`] spending the request's `budget`. A regex that gave up makes the whole
    /// condition not hold, negated (`~name:/re/`) or not: the rule counts as absent.
    pub fn matches_with(&self, headers: &[(&str, &str)], budget: &mut Budget) -> bool {
        let mut any = false;
        for (_, v) in headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(&self.name))
        {
            let m = match &self.cond {
                HeaderCond::Present | HeaderCond::Always => true,
                HeaderCond::Equals(e) => v.trim().eq_ignore_ascii_case(e),
                HeaderCond::Contains(c) => v.to_ascii_lowercase().contains(c.as_str()),
                HeaderCond::Regex(r) => match r.try_match(v, budget) {
                    Some(m) => m,
                    None => return false,
                },
            };
            any |= m;
        }
        match (&self.cond, self.negate) {
            (HeaderCond::Always, _) => true,
            // `~value`: the header may be absent; it matches when no value equals / matches.
            (HeaderCond::Present, _) => any,
            (_, true) => !any,
            (_, false) => any,
        }
    }
}

/// Default cap on the length of an element an AdGuard `$$` filter with a content condition may
/// remove. The AdGuard KB documents `max-length` but states no default; the value is the one of
/// AdGuard's own extension (`ContentFilterRule`: `this.maxLength = 8192`). uBO's `##^` has no
/// such cap.
pub const DEFAULT_MAX_ELEMENT_LEN: usize = 8192;

#[derive(Debug, Clone)]
pub enum TextPred {
    /// Case-sensitive substring (AdGuard `tag-content`, `:contains`).
    Contains(String),
    /// Case-insensitive substring, stored lowercased: a plain uBO `:has-text(text)`
    /// (`regexFromString` makes it an `i` regex).
    ContainsFold(String),
    Regex(JsRegex),
}

impl TextPred {
    /// `None`: the regex gave up.
    pub(crate) fn matches_with(&self, s: &str, budget: &mut Budget) -> Option<bool> {
        match self {
            Self::Contains(c) => Some(s.contains(c.as_str())),
            Self::ContainsFold(c) => Some(if s.is_ascii() && c.is_ascii() {
                s.to_ascii_lowercase().contains(c.as_str())
            } else {
                s.to_lowercase().contains(c.as_str())
            }),
            Self::Regex(r) => r.try_match(s, budget),
        }
    }
}

/// Why a generic HTML filter that needs the parsed document is not enforced. uBO rejects every
/// generic `##^` filter (`html-filtering.js`, `compile`: "Only exception filters are allowed to be
/// global", and "Not allowed since it's equivalent to forbidden generic HTML filters" for a host
/// list of only negations). AdGuard's `$$` takes an empty domain list (`[domains] "$$" selector`):
/// those that the stream can decide from the element alone (its tag and attributes, its own text
/// through `:contains()` / `:has-text()`, and `tag-content`, `wildcard` and the lengths of a
/// `script` or `style`) are enforced on every site; one that needs more would make Argus buffer
/// and parse every HTML page of every site, so it must name the sites it is for.
fn generic_document_why(h: &HtmlRemoval) -> String {
    let need = if !h.parent_elements.is_empty() {
        "the element's ancestors (`parent-elements`)".to_string()
    } else if !h.program.only_content_tasks() {
        "ancestors, siblings or the rest of the document (an operator other than `:has-text()`)"
            .to_string()
    } else if !streams_css(&h.css) {
        format!(
            "ancestors or siblings (the selector `{}` is more than a streaming rewriter can run)",
            h.css
        )
    } else {
        "the element's markup (`tag-content`, `wildcard` and the lengths read it, which a stream only has for `script` and `style`; `:contains()` reads the element's text and is enforced)".to_string()
    };
    format!("a generic HTML filter that needs {need} would make Argus parse every page of every site; name the sites it is for (uBO rejects generic `##^` filters outright)")
}

/// An HTML element-removal filter (`##^`, AdGuard `$$`) as data for a streaming rewriter: select
/// candidate elements with `css`, buffer at most `max_len` bytes of the element, require every
/// `text` predicate to match its inner text / markup and `min_len..=max_len` to hold, then drop it.
#[derive(Debug, Clone)]
pub struct HtmlRemoval {
    /// CSS selector for candidate elements (`*` when only text conditions are given).
    pub css: String,
    /// Leading tag name, when the selector names one (cheap pre-filter for the rewriter).
    pub tag: Option<String>,
    /// All must match the element's content (AdGuard `tag-content` / `wildcard`, uBO `:has-text`).
    pub text: Vec<TextPred>,
    pub min_len: usize,
    pub max_len: usize,
    /// AdGuard `parent-elements`: the ancestor tag names whose nearest match, within
    /// `parent_search_level` levels, is removed instead of the element.
    pub parent_elements: Vec<String>,
    pub parent_search_level: usize,
    /// The whole rule as a selector plus task chain, for documents that are parsed (see
    /// [`crate::htmlfilter`]).
    pub program: std::sync::Arc<crate::htmlfilter::Program>,
    /// The streaming rewriter cannot decide this rule (ancestor, sibling or whole-document
    /// context, or CSS `lol_html` does not parse): the document must be parsed. Fixed when the rule
    /// is parsed, so nothing is decided per response.
    pub needs_document: bool,
    /// The element's own text (and its tag and attributes) decides the rule, so a stream can run
    /// it whatever the tag: no ancestor, sibling or markup condition, and a selector the stream
    /// parses. What lets a generic rule (no domain) be enforced on every site.
    pub element_text_decides: bool,
}

impl HtmlRemoval {
    /// Do all text predicates match `content`?
    pub fn text_matches(&self, content: &str) -> bool {
        self.text_matches_with(content, &mut Budget::new())
    }

    /// [`Self::text_matches`] spending the response's `budget` over all the elements the
    /// rewriter tests. A predicate that gave up makes the element not match (it is kept).
    pub fn text_matches_with(&self, content: &str, budget: &mut Budget) -> bool {
        self.text
            .iter()
            .all(|p| p.matches_with(content, budget).unwrap_or(false))
    }
    /// Is an element of `len` bytes within the length bounds?
    pub fn length_ok(&self, len: usize) -> bool {
        len >= self.min_len && len <= self.max_len
    }
    /// Whether the rewriter must buffer the element's content to decide.
    pub fn needs_text(&self) -> bool {
        !self.text.is_empty()
    }
    /// A selector alone: no content condition and no length bound.
    pub fn is_plain(&self) -> bool {
        !self.needs_text()
            && self.min_len == 0
            && (self.max_len == DEFAULT_MAX_ELEMENT_LEN || self.max_len == usize::MAX)
    }
}

/// Something to inject into the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Injection {
    /// Raw JavaScript (`#%#`).
    Script(String),
    /// AdGuard scriptlet with no uBO equivalent.
    /// `trusted`: the rule comes from a trusted list (decides whether a scriptlet that
    /// requires trust may run; the resource itself says which do).
    Scriptlet {
        name: String,
        args: Vec<String>,
        trusted: bool,
    },
    /// ABP snippet calls (`#$#a 1; b 2`).
    Snippet(Vec<(String, Vec<String>)>),
    /// Extended / procedural CSS the engine rejected: selector (+ optional style declarations)
    /// for the in-page procedural evaluator.
    ProceduralCss {
        selector: String,
        style: Option<String>,
        /// Media query the style applies under (AdGuard's `#$#@media (q) { sel { style } }`).
        media: Option<String>,
    },
}

fn js_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '<' => o.push_str("\\u003c"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

impl Injection {
    /// JavaScript to put in a `<script>` for script-like injections. Scriptlets and snippets call
    /// the in-page runtime hook `run(kind, name, args)` of the object on `window` under the name the
    /// running `<script>` carries in its `data-r` attribute (random per document, so this text is
    /// the same on every page); when the hook is absent they are no-ops. `ProceduralCss` returns `None` (use the selector data).
    pub fn script_body(&self) -> Option<String> {
        let call = |kind: &str, name: &str, args: &[String]| {
            let a: Vec<String> = args.iter().map(|x| js_str(x)).collect();
            format!(
                "(function(){{try{{var r=self[Object.getOwnPropertyDescriptor(Document.prototype,'currentScript').get.call(document).getAttribute('data-r')];r&&r.run({},{},[{}])}}catch(e){{}}}})()",
                js_str(kind),
                js_str(name),
                a.join(",")
            )
        };
        match self {
            Self::Script(s) => Some(s.clone()),
            Self::Scriptlet { name, args, .. } => Some(call("scriptlet", name, args)),
            Self::Snippet(calls) => Some(
                calls
                    .iter()
                    .map(|(n, a)| call("snippet", n, a))
                    .collect::<Vec<_>>()
                    .join(";"),
            ),
            Self::ProceduralCss { .. } => None,
        }
    }
}

/// What a rule does.
#[derive(Debug, Clone)]
pub enum Action {
    /// Block the request / response.
    Block,
    Replace(ReplaceSpec),
    JsonPrune(JsonPrune),
    XmlPrune(XmlPrune),
    Hls(HlsPrune),
    RemoveHeader {
        name: String,
        request: bool,
    },
    Cookie(CookieSpec),
    /// `Permissions-Policy` directives to add.
    Permissions(String),
    /// `$csp=`: one more `Content-Security-Policy` header on a document or frame response.
    Csp(String),
    /// uBO's `$inline-script` / `$inline-font`: the policy that forbids inline script (`script-src
    /// 'unsafe-eval' * blob: data:`) / inline fonts (`font-src *`) on the frame itself.
    Inline {
        script: bool,
        font: bool,
    },
    /// AdGuard's `$referrerpolicy=`: the response's `Referrer-Policy` becomes this one token.
    ReferrerPolicy(String),
    UrlTransform(ReplaceSpec),
    /// `$removeparam` (regex, negated or bare forms).
    RemoveParam(RemoveParam),
    /// Block when a response header matches.
    Header(HeaderMatch),
    HtmlRemove(HtmlRemoval),
    Inject(Injection),
    /// `$redirect=name` (blocks and redirects) / `$redirect-rule=name` (`rule_only`: redirects a
    /// request something else blocks).
    Redirect {
        resource: String,
        rule_only: bool,
        /// `name:priority` (default 0): among competing redirects the highest wins, the first
        /// of equals (as uBO and adblock-rust order them).
        priority: i32,
    },
    /// `$urlskip=`: navigate to the URL extracted from the matching URL.
    UrlSkip(UrlSkip),
    /// AdGuard `$network` (a block, or with `exception` the "bypass data" allowance).
    Network(Endpoint),
    /// An exception: disables rules whose [`target`] bit is in `mask` and whose
    /// [`ParsedRule::value`] equals the exception's (an empty value disables all of them).
    Disable {
        mask: u32,
    },
}

impl Action {
    /// The [`target`] bit of a positive action (0 for exceptions).
    pub fn target(&self) -> u32 {
        use target::*;
        match self {
            Self::Block => BLOCK,
            Self::Replace(_) => REPLACE,
            Self::JsonPrune(_) => JSONPRUNE,
            Self::XmlPrune(_) => XMLPRUNE,
            Self::Hls(_) => HLS,
            Self::RemoveHeader { .. } => REMOVEHEADER,
            Self::Cookie(_) => COOKIE,
            Self::Permissions(_) => PERMISSIONS,
            Self::Csp(_) => CSP,
            Self::Inline { .. } => INLINE,
            Self::ReferrerPolicy(_) => REFERRERPOLICY,
            Self::UrlTransform(_) => URLTRANSFORM,
            Self::RemoveParam(_) => REMOVEPARAM,
            Self::Header(_) => HEADER,
            Self::HtmlRemove(_) => HTML,
            Self::Inject(Injection::Script(_)) => JS,
            Self::Inject(Injection::Scriptlet { .. }) => SCRIPTLET,
            Self::Inject(Injection::Snippet(_)) => SNIPPET,
            Self::Inject(Injection::ProceduralCss { .. }) => PCSS,
            Self::Redirect { .. } => REDIRECT,
            Self::UrlSkip(_) => URLSKIP,
            Self::Network(_) => NETWORK,
            Self::Disable { .. } => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Party {
    Any,
    Third,
    First,
    /// `$strict1p`: request and page share the exact hostname.
    StrictFirst,
    /// `$strict3p`: request and page hostnames differ.
    StrictThird,
}

/// `$ipaddress=` condition on the resolved upstream address (uBO "Static filter syntax").
#[derive(Debug, Clone)]
pub(crate) enum IpCond {
    Exact(IpAddr),
    /// `1.2.*`: textual prefix.
    Prefix(String),
    Regex(JsRegex),
    /// `lan`: private / link-local / unique-local ranges.
    Lan,
    Loopback,
}

impl IpCond {
    pub fn parse(v: &str) -> Result<Self, String> {
        let v = v.trim();
        match v {
            "lan" => return Ok(Self::Lan),
            "loopback" => return Ok(Self::Loopback),
            _ => {}
        }
        if v.starts_with('/') {
            return compile_slash_regex(v, false).map(Self::Regex);
        }
        if let Some(p) = v.strip_suffix('*') {
            if p.is_empty()
                || !p
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() || c == b'.' || c == b':')
            {
                return Err(format!("bad ipaddress prefix `{v}`"));
            }
            return Ok(Self::Prefix(p.to_ascii_lowercase()));
        }
        v.trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .map(|a| match a {
                IpAddr::V6(x) => x.to_ipv4_mapped().map_or(a, IpAddr::V4),
                v4 => v4,
            })
            .map(Self::Exact)
            .map_err(|_| format!("bad ipaddress `{v}`"))
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        // `::ffff:1.2.3.4` is judged as the IPv4 address it carries.
        let ip = match ip {
            IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        match self {
            Self::Exact(a) => *a == ip,
            Self::Prefix(p) => ip.to_string().starts_with(p.as_str()),
            Self::Regex(r) => r.is_match(&ip.to_string()),
            Self::Loopback => ip.is_loopback(),
            Self::Lan => match ip {
                IpAddr::V4(a) => a.is_private() || a.is_link_local(),
                IpAddr::V6(a) => {
                    let s = a.segments()[0];
                    (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
                }
            },
        }
    }
}

/// The remote endpoint a `$network` rule names (AdGuard KB "$network"): `IP`, `IP:port`
/// (`[v6]:port`; a trailing `^` is accepted), or a `/regex/` tested against `IP:port` (an IPv6
/// address in brackets). Domains are never matched.
#[derive(Debug, Clone)]
pub struct Endpoint {
    kind: EndpointKind,
}

#[derive(Debug, Clone)]
enum EndpointKind {
    Addr(IpAddr, Option<u16>),
    Regex(JsRegex),
}

fn canonical_ip(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(x) => x.to_ipv4_mapped().map_or(a, IpAddr::V4),
        v4 => v4,
    }
}

impl Endpoint {
    pub(crate) fn parse(p: &str) -> Result<Self, String> {
        let p = p.trim();
        if p.starts_with('/') {
            return compile_slash_regex(p, false).map(|r| Self {
                kind: EndpointKind::Regex(r),
            });
        }
        let p = p.strip_suffix('^').unwrap_or(p);
        let bad = || format!("bad $network endpoint `{p}`");
        let (ip, port) = if let Some(rest) = p.strip_prefix('[') {
            let (ip, tail) = rest.split_once(']').ok_or_else(bad)?;
            let port = match tail {
                "" => None,
                t => Some(t.strip_prefix(':').ok_or_else(bad)?),
            };
            (ip, port)
        } else {
            match p.split_once(':') {
                Some((ip, port)) if !port.contains(':') => (ip, Some(port)),
                _ => (p, None),
            }
        };
        let ip: IpAddr = ip.parse().map_err(|_| bad())?;
        let port = match port {
            None => None,
            Some(t) => Some(t.parse::<u16>().map_err(|_| bad())?),
        };
        Ok(Self {
            kind: EndpointKind::Addr(canonical_ip(ip), port),
        })
    }

    pub fn matches(&self, ip: IpAddr, port: u16) -> bool {
        let ip = canonical_ip(ip);
        match &self.kind {
            EndpointKind::Addr(a, p) => *a == ip && p.is_none_or(|p| p == port),
            EndpointKind::Regex(r) => {
                let s = match ip {
                    IpAddr::V4(a) => format!("{a}:{port}"),
                    IpAddr::V6(a) => format!("[{a}]:{port}"),
                };
                r.is_match(&s)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NetMatch {
    pub pat: Pattern,
    /// The pattern is a gated regex (size retry or backtracking): test it after the other
    /// conditions.
    pub pat_last: bool,
    /// Something in the rule can run a backtracking regex or give up (a gated pattern, a regex in
    /// `from=` / `to=`): [`Ctx::matches`] takes the budgeted path for it; every other rule takes
    /// the plain one.
    pub special: bool,
    /// Fewest bytes of URL the pattern can match in (0 unless gated).
    pub min_url: u32,
    pub types: u16,
    pub party: Party,
    pub src: DomainSet,
    pub to: DomainSet,
    pub deny: Box<[String]>,
    /// `top=`: the top page's hostname (empty when the caller does not know it).
    pub top: DomainSet,
    pub methods_in: Box<[String]>,
    pub methods_out: Box<[String]>,
    pub popup: bool,
    /// `$popunder`: matches only the pop-under check (the opener's new URL).
    pub popunder: bool,
    /// `$ipaddress=`: matches only with a known upstream address.
    pub ip: Option<IpCond>,
    /// `$cname`: matches the CNAME-uncloaked hostname, never the request's own.
    pub cname: bool,
}

impl NetMatch {
    pub fn method_ok(&self, m: &str) -> bool {
        (self.methods_in.is_empty() || self.methods_in.iter().any(|x| x.eq_ignore_ascii_case(m)))
            && !self.methods_out.iter().any(|x| x.eq_ignore_ascii_case(m))
    }
    #[inline]
    pub fn host_ok(&self, host: &str) -> bool {
        self.to.matches_plain_set(host) && !self.deny.iter().any(|d| host_is_or_under(host, d))
    }
    #[inline]
    pub fn host_ok_cell(&self, host: &str, budget: &crate::re::SharedBudget) -> bool {
        self.to.matches_cell(host, budget) && !self.deny.iter().any(|d| host_is_or_under(host, d))
    }
}

/// A rule in typed form.
#[derive(Debug, Clone)]
pub struct ParsedRule {
    /// The kind the filter converter classified it as.
    pub src_kind: ExtKind,
    pub raw: String,
    /// Source list id and trust, carried from [`ExtRule`].
    pub list: String,
    pub trusted: bool,
    pub exception: bool,
    pub important: bool,
    pub badfilter: bool,
    pub action: Action,
    /// Pairing key: an exception with a non-empty value disables the rule with the same value.
    pub value: String,
    /// Evaluation stage bits (request / response); 0 for page-scoped rules.
    pub(crate) stage: u8,
    /// Normalised text used to pair `$badfilter` rules with their target.
    pub(crate) key: String,
    pub(crate) net: Option<NetMatch>,
    /// Page-domain scope of cosmetic rules.
    pub(crate) dom: Option<DomainSet>,
    /// AdGuard `[$path=…]` / `[$domain=…]` / `[$url=…]` prefix conditions of cosmetic rules (ANDed
    /// with `dom`).
    pub(crate) loc: Option<Location>,
    /// uBO: the header condition of an `@@...$header=` / `$requestheader=` exception, judged on
    /// the headers of the request or response it is paired with (see `ExtIndex::survivors`).
    /// `None` for every other rule and for AdGuard's, whose exception pairs by value text.
    pub(crate) exc_header: Option<HeaderMatch>,
    /// Why this rule is understood but cannot act here (`$app`: the process is invisible to a
    /// proxy). Such a rule is not indexed.
    pub(crate) not_enforced: Option<&'static str>,
    /// The browser variants the rule applies to (0: every one), see `filter_engine::variant`.
    pub(crate) variants: u8,
}

impl ParsedRule {
    /// Does this page-scoped rule apply to the document at `url` (host `host`, path plus query
    /// `pq`)?
    pub(crate) fn applies_to_page(&self, url: &str, host: &str, pq: &str) -> bool {
        self.dom.as_ref().is_some_and(|d| d.matches(host))
            && self.loc.as_ref().is_none_or(|l| l.matches(url, host, pq))
    }

    /// A plain blocking network rule with no permitted `$domain=` / `from=` (AdGuard's "generic
    /// basic rule", the only kind `$genericblock` switches off): `~domain` entries do not
    /// restrict it. An `$important` rule counts only for an `$important` exception (`level`); the
    /// rules that have a behaviour of their own (`$redirect` goes to AdGuard's redirect slot,
    /// `$popup`, `$ipaddress`, `$cname`) are not counted: they stay in force.
    pub fn is_generic_block(&self, level: filter_engine::GenericOff) -> bool {
        !self.exception
            && (!self.important || level == filter_engine::GenericOff::Important)
            && matches!(self.action, Action::Block)
            && self.net.as_ref().is_some_and(|n| {
                n.src.include.is_empty() && !n.popup && !n.popunder && n.ip.is_none() && !n.cname
            })
    }

    /// Is this a `$genericblock` exception (`@@...$genericblock`, the form that disables a page's
    /// generic blocking rules)?
    pub fn is_genericblock_exception(&self) -> bool {
        self.exception
            && self.value.is_empty()
            && self.target_mask() & target::GENERICBLOCK != 0
            && matches!(self.action, Action::Disable { .. })
    }

    /// Is this a page-level blocking exception (`@@...$urlblock`, or `@@...$document`, which
    /// includes it)? Such an exception switches off the blocking rules for the requests the page
    /// makes (and `$csp`): the only exceptions whose scope holds both the block and the `$csp`
    /// bits (a plain `@@` exception covers the block alone, `@@$csp` the policy alone).
    pub fn is_page_exception(&self) -> bool {
        const BOTH: u32 = target::BLOCK | target::CSP;
        self.exception
            && self.value.is_empty()
            && matches!(&self.action, Action::Disable { mask } if mask & BOTH == BOTH)
    }

    /// Is this a `$content` exception (`@@...$content`, also what `@@...$document` includes)?
    /// AdGuard KB: it "disables HTML filtering, `$hls`, `$replace`, and `$jsonprune` rules on the
    /// pages that match the rule".
    pub fn is_content_exception(&self) -> bool {
        const CONTENT: u32 =
            target::REPLACE | target::HTML | target::HLS | target::JSONPRUNE | target::XMLPRUNE;
        self.exception
            && self.value.is_empty()
            && matches!(&self.action, Action::Disable { mask } if mask & CONTENT == CONTENT)
    }

    /// A page-level exception of either kind (see [`Self::is_page_exception`] and
    /// [`Self::is_content_exception`]).
    pub fn is_page_level_exception(&self) -> bool {
        self.is_page_exception() || self.is_content_exception()
    }

    /// A `$csp`, `$inline-*` or `$referrerpolicy` rule, or an exception of one (also
    /// `@@$urlblock`, which switches the `$csp` rules off).
    pub fn is_header_policy(&self) -> bool {
        self.target_mask() & (target::CSP | target::INLINE | target::REFERRERPOLICY) != 0
    }

    /// How far this `$genericblock` exception reaches: an `$important` one also covers the
    /// generic `$important` blocks.
    pub fn generic_off(&self) -> filter_engine::GenericOff {
        if self.important {
            filter_engine::GenericOff::Important
        } else {
            filter_engine::GenericOff::Normal
        }
    }

    /// A cosmetic / injection rule with no host or location restriction.
    pub(crate) fn is_generic_cosmetic(&self) -> bool {
        self.net.is_none()
            && self.dom.as_ref().is_some_and(|d| d.include.is_empty())
            && matches!(
                self.action,
                Action::Inject(Injection::ProceduralCss { .. }) | Action::HtmlRemove(_)
            )
    }

    /// Behaviour bit(s): the action's target, or the mask an exception disables.
    pub fn target_mask(&self) -> u32 {
        match &self.action {
            Action::Disable { mask } => *mask,
            a => a.target(),
        }
    }
}

/// `'…'` -> `…` (uBO quotes a `replace=` value that holds commas).
fn unquote_single(v: &str) -> &str {
    v.strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .unwrap_or(v)
}

/// Split options on unescaped commas (`\,` becomes `,`), keeping regex values and
/// `replace=/re/sub/flags` whole (shared with the filter converter).
fn split_opts(opts: &str) -> Vec<String> {
    filter_engine::formats::split_option_tokens(opts)
        .into_iter()
        .map(|t| t.replace("\\,", ","))
        .collect()
}

fn type_bit(n: &str) -> Option<u16> {
    Some(match n {
        "document" | "doc" => 1,
        "subdocument" | "frame" => 1 << 1,
        "stylesheet" | "css" => 1 << 2,
        "script" => 1 << 3,
        "image" => 1 << 4,
        "font" => 1 << 5,
        "media" => 1 << 6,
        "xmlhttprequest" | "xhr" => 1 << 7,
        "websocket" => 1 << 8,
        "ping" | "beacon" => 1 << 9,
        "object" | "object-subrequest" => 1 << 10,
        "other" => 1 << 11,
        _ => return None,
    })
}

/// Snippets the in-page runtime (`boot.js`) implements itself.
const RUNTIME_SNIPPETS: &[&str] = &["log", "log-addEventListener"];

fn unquote_arg(s: &str) -> String {
    let s = s.trim();
    for q in ['\'', '"'] {
        if s.len() >= 2 && s.starts_with(q) && s.ends_with(q) {
            return s[1..s.len() - 1].to_string();
        }
    }
    s.to_string()
}

/// Normalised identity of a network rule for `$badfilter` pairing.
fn norm_key(pattern: &str, opts: &[String]) -> String {
    let mut o: Vec<String> = opts
        .iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.eq_ignore_ascii_case("badfilter") && !t.is_empty())
        .map(|t| match t.split_once('=') {
            Some((k, v)) => format!("{}={v}", k.to_ascii_lowercase()),
            None => t.to_ascii_lowercase(),
        })
        .collect();
    o.sort();
    format!("{pattern}${}", o.join(","))
}

/// Parse one handed-off rule.
pub fn parse_rule(r: &ExtRule) -> Result<ParsedRule, RuleError> {
    let raw = r.raw.trim();
    if raw.is_empty() {
        return inv("empty rule");
    }
    if r.kind == ExtKind::Dns {
        // Enforced on the host of a request by the DNS table (`filter_engine::dnsrules`); the
        // index holds the rule as an inert entry so it has a state of its own.
        return match filter_engine::dnsrules::judge(raw) {
            Ok(()) => {
                let mut rule = blank(raw, Action::Disable { mask: 0 }, false);
                rule.src_kind = ExtKind::Dns;
                rule.list = r.list.clone();
                rule.trusted = r.trusted;
                Ok(rule)
            }
            Err(Ok(why)) => Err(RuleError::NotApplicable(why)),
            Err(Err(why)) => Err(RuleError::Invalid(why)),
        };
    }
    let mut rule = if let Some(c) = split_cosmetic(raw) {
        let ex =
            raw[c.prefix.len() + c.domains.len()..].starts_with("$@$") || c.sep.starts_with("#@");
        // A `[$…]` prefix is never dropped: every modifier is enforced or the rule is refused.
        let loc = if c.prefix.is_empty() && c.modifiers.is_empty() {
            None
        } else {
            Some(Location::parse(&c.modifiers)?)
        };
        parse_cosmetic(raw, c.domains, c.sep, c.body, ex, loc)?
    } else {
        parse_network(raw)?
    };
    if r.adguard {
        match &mut rule.action {
            Action::Replace(s) | Action::UrlTransform(s) => s.set_adguard(),
            // AdGuard's `$header` value is compared whole, not as a uBO substring / glob.
            Action::Header(h) => {
                let request = h.request;
                *h = HeaderMatch::parse_dialect(&h.value.clone(), true)
                    .map_err(RuleError::Invalid)?;
                h.request = request;
            }
            _ => {}
        }
    }
    // uBO evaluates an exception's own header condition (`FilterOnHeaders` in the allow realm,
    // `matchHeaders`), not the text of the block it pairs with. A `$requestheader` exception is
    // the one that also joins the response stage.
    if !r.adguard
        && rule.exception
        && !rule.value.is_empty()
        && matches!(rule.action, Action::Disable { mask } if mask == target::HEADER)
    {
        if let Ok(mut h) = HeaderMatch::parse_dialect(&rule.value, false) {
            h.request = rule.stage & STAGE_REQ != 0;
            rule.exc_header = Some(h);
        }
    }
    rule.src_kind = r.kind;
    rule.list = r.list.clone();
    rule.trusted = r.trusted;
    rule.variants = r.variants;
    if let Action::Inject(Injection::Scriptlet { trusted, .. }) = &mut rule.action {
        *trusted = r.trusted;
    }
    Ok(rule)
}

fn blank(raw: &str, action: Action, exception: bool) -> ParsedRule {
    ParsedRule {
        src_kind: ExtKind::Other,
        raw: raw.to_string(),
        list: String::new(),
        trusted: false,
        exception,
        important: false,
        badfilter: false,
        action,
        value: String::new(),
        stage: 0,
        key: raw.to_string(),
        net: None,
        dom: None,
        loc: None,
        exc_header: None,
        not_enforced: None,
        variants: 0,
    }
}

fn parse_network(raw: &str) -> Result<ParsedRule, RuleError> {
    use target::*;
    let (pattern, opts) = split_options(raw);
    let Some(opts) = opts else {
        return uns("not an extended network rule");
    };
    let (exception, pat) = match pattern.strip_prefix("@@") {
        Some(p) => (true, p),
        None => (false, pattern),
    };
    let toks = split_opts(opts);
    let key = norm_key(pattern, &toks);

    let mut match_case = false;
    let mut important = false;
    let mut badfilter = false;
    let mut party = Party::Any;
    let (mut incl, mut excl) = (0u16, 0u16);
    let mut src = DomainSet::default();
    let mut to = DomainSet::default();
    let mut top = DomainSet::default();
    let mut network = false;
    let mut deny: Vec<String> = Vec::new();
    let (mut m_in, mut m_out) = (Vec::new(), Vec::new());
    let mut popup = false;
    let mut popunder = false;
    let mut ip: Option<IpCond> = None;
    let mut cname = false;
    let mut scope_mask = 0u32;
    let mut stealth_val = String::new();
    let mut ext_val = String::new();
    let mut app_only = false;
    let (mut inline_script, mut inline_font) = (false, false);
    // (target, value, compiled-lazily action builder input)
    let mut act: Option<(String, String)> = None;

    {
        let refs: Vec<&str> = toks.iter().map(|t| t.trim()).collect();
        if let Some(why) = filter_engine::formats::mp4_conflict(&refs) {
            return inv(why);
        }
    }
    for t in &toks {
        let t = t.trim();
        if t.is_empty() {
            continue;
        }
        // uBO ignores options made only of underscores (readability padding).
        if t.bytes().all(|c| c == b'_') {
            continue;
        }
        let (neg, body) = match t.strip_prefix('~') {
            Some(b) => (true, b),
            None => (false, t),
        };
        let (name, val) = match body.split_once('=') {
            Some((n, v)) => (n.to_ascii_lowercase(), Some(v)),
            None => (body.to_ascii_lowercase(), None),
        };
        if let Some(why) = filter_engine::formats::ubo_option_misuse(&name, neg, val.is_some()) {
            return inv(why);
        }
        // uBO's synonyms (`static-filtering-parser.js`, `netOptionTokenDescriptors`).
        let name = match name.as_str() {
            "queryprune" => "removeparam".to_string(),
            "responseheader" => "header".to_string(),
            "rewrite" => "redirect".to_string(),
            _ => name,
        };
        let val = match (
            body.len() >= 7 && body[..7].eq_ignore_ascii_case("rewrite"),
            val,
        ) {
            (true, Some(v)) => Some(v.strip_prefix("abp-resource:").unwrap_or(v)),
            _ => val,
        };
        let need = |what: &str| -> Result<&str, RuleError> {
            match val {
                Some(v) if !v.is_empty() => Ok(v),
                _ => inv(format!("${what} needs a value")),
            }
        };
        match name.as_str() {
            "domain" | "from" => {
                src = DomainSet::parse(need("domain")?, '|').map_err(unsupported_or_invalid)?
            }
            "to" => to = DomainSet::parse(need("to")?, '|').map_err(unsupported_or_invalid)?,
            // uBO: the hostname of the tab's top document (`FilterTopDomain*`).
            "top" => {
                if neg {
                    return inv("$top cannot be negated");
                }
                top = DomainSet::parse(need("top")?, '|').map_err(unsupported_or_invalid)?
            }
            "network" => {
                if neg || val.is_some() {
                    return inv("$network takes no `~` and no value");
                }
                network = true;
            }
            "denyallow" => {
                for d in need("denyallow")?.split('|') {
                    if d.starts_with('~') || d.is_empty() || d.contains('/') {
                        return inv("bad $denyallow entry");
                    }
                    deny.push(d.to_ascii_lowercase());
                }
            }
            "method" => {
                for m in need("method")?.split('|') {
                    let (n, m) = match m.strip_prefix('~') {
                        Some(x) => (true, x),
                        None => (false, m),
                    };
                    if m.is_empty() || !m.bytes().all(|c| c.is_ascii_alphabetic()) {
                        return inv("bad $method entry");
                    }
                    (if n { &mut m_out } else { &mut m_in }).push(m.to_ascii_uppercase());
                }
            }
            "strict1p" | "strict-first-party" => {
                party = if neg {
                    Party::StrictThird
                } else {
                    Party::StrictFirst
                }
            }
            "strict3p" | "strict-third-party" => {
                party = if neg {
                    Party::StrictFirst
                } else {
                    Party::StrictThird
                }
            }
            // `reason=` is a free-text note for list maintainers.
            "reason" => {}
            "popunder" => popunder = !neg,
            // uBO's pseudo-types: the policy is injected into the document that matches.
            "inline-script" | "inline-font" => {
                if neg {
                    return inv("`$inline-script` and `$inline-font` cannot be negated");
                }
                if val.is_some() {
                    return inv("`$inline-script` and `$inline-font` take no value");
                }
                if matches!(&act, Some((n, _)) if n != "inline") {
                    return inv("more than one action modifier");
                }
                if name == "inline-script" {
                    inline_script = true;
                } else {
                    inline_font = true;
                }
                act = Some(("inline".to_string(), String::new()));
            }
            // Deprecated in both products: `media,redirect=noopmp4-1s` (block-only).
            "mp4" => {
                if neg || exception || val.is_some() {
                    return inv("$mp4 only works on a blocking rule, without `~` or a value");
                }
                if act.is_some() {
                    return inv("more than one action modifier");
                }
                incl |= 1 << 6;
                act = Some(("redirect".to_string(), "noopmp4-1s".to_string()));
            }
            "app" => {
                if neg {
                    return inv("$app cannot be negated");
                }
                // Only a list of applications cannot be judged; a list of exclusions applies.
                app_only |=
                    crate::location::AppScope::parse(val)? == crate::location::AppScope::Only;
            }
            "extension" => {
                if neg || !exception {
                    return inv("$extension only works on an exception (@@) without `~`");
                }
                crate::extension::UserscriptSpec::parse(val).map_err(RuleError::Invalid)?;
                ext_val = val.unwrap_or("").trim().to_string();
                scope_mask |= USERSCRIPT;
            }
            "ipaddress" => {
                if neg {
                    return inv("$ipaddress cannot be negated");
                }
                ip = Some(IpCond::parse(need("ipaddress")?).map_err(unsupported_or_invalid)?);
            }
            "cname" => {
                if neg {
                    return inv("$cname cannot be negated");
                }
                cname = true;
            }
            "generichide" | "ghide" if exception => scope_mask |= GENERICHIDE,
            "genericblock" if exception => scope_mask |= GENERICBLOCK,
            "third-party" | "3p" => party = if neg { Party::First } else { Party::Third },
            "first-party" | "1p" => party = if neg { Party::Third } else { Party::First },
            "match-case" => match_case = !neg,
            "important" => important = !neg,
            "badfilter" => badfilter = true,
            "popup" => popup = !neg,
            "all" => incl = T_ALL,
            "content" if exception => scope_mask |= REPLACE | HTML | HLS | JSONPRUNE | XMLPRUNE,
            "jsinject" if exception => scope_mask |= JS | SCRIPTLET | SNIPPET,
            // Cosmetic rules only: `$elemhide` leaves HTML filtering (`##^`) on, as in AdGuard (only
            // `$content` switches that off), and `$specifichide` never touched it either.
            "elemhide" | "ehide" if exception => scope_mask |= PCSS | SPECIFICHIDE,
            "specifichide" | "shide" if exception => scope_mask |= SPECIFICHIDE,
            // AdGuard KB "$urlblock": it also switches off every `$csp` rule of the page.
            // It gives the rule the document and subdocument types, as tsurlfilter's
            // `NetworkRule.loadOption` does (`OPTIONS.URLBLOCK` sets `Document` and `SubDocument`):
            // without a type of its own it does not match script, image... requests.
            // AdGuard KB: `$urlblock` "disables blocking of all requests sent from the pages
            // matching the rule and disables all `$cookie` rules"; `$removeparam`,
            // `$removeheader`, `$permissions` and `$csp` rules "can also be disabled by
            // `$document` and `$urlblock` exception rules".
            "urlblock" if exception => {
                scope_mask |=
                    BLOCK | URLTRANSFORM | REMOVEPARAM | CSP | COOKIE | REMOVEHEADER | PERMISSIONS;
                incl |= T_DOC | 2;
            }
            "stealth" if exception && !neg => {
                if crate::stealth::parse_value(val.unwrap_or("")).is_none() {
                    return inv("unknown $stealth option");
                }
                stealth_val = val.unwrap_or("").to_ascii_lowercase();
                scope_mask |= STEALTH;
            }
            "replace" | "jsonprune" | "xmlprune" | "hls" | "cookie" | "removeheader"
            | "permissions" | "urltransform" | "header" | "requestheader" | "removeparam"
            | "redirect" | "redirect-rule" | "urlskip" | "csp" | "referrerpolicy" => {
                if neg {
                    return inv("action modifiers cannot be negated");
                }
                if act.is_some() {
                    return inv("more than one action modifier");
                }
                act = Some((name.clone(), val.unwrap_or("").to_string()));
            }
            n => {
                if let Some(b) = type_bit(n) {
                    if exception && b == T_DOC && !neg {
                        // `@@...$document` lifts every rule on the page (AdGuard KB "$document").
                        scope_mask |= ALL;
                    }
                    if neg {
                        excl |= b
                    } else {
                        incl |= b
                    }
                } else {
                    return uns(format!("modifier `{n}`"));
                }
            }
        }
    }

    if network {
        // AdGuard KB: "only be used ... together with the `$app` and `$important` modifiers".
        if act.is_some()
            || incl != 0
            || excl != 0
            || party != Party::Any
            || !src.is_unrestricted()
            || !to.is_unrestricted()
            || !top.is_unrestricted()
            || !deny.is_empty()
            || !m_in.is_empty()
            || !m_out.is_empty()
            || popup
            || popunder
            || ip.is_some()
            || cname
            || match_case
            || scope_mask != 0
        {
            return inv("$network can only be combined with $important and $app");
        }
        let mut r = blank(
            raw,
            Action::Network(Endpoint::parse(pat).map_err(unsupported_or_invalid)?),
            exception,
        );
        r.important = important;
        r.badfilter = badfilter;
        r.key = key;
        r.not_enforced = app_only.then_some(crate::location::APP_BLIND_WHY);
        return Ok(r);
    }

    // Build the action.
    let mut value = String::new();
    let mut stage = STAGE_REQ;
    let header_only = matches!(
        act.as_ref().map(|a| a.0.as_str()),
        Some("csp" | "inline" | "referrerpolicy")
    );
    if header_only && (popup || popunder) {
        return inv("a response-header modifier cannot be combined with `$popup` or `$popunder`");
    }
    let action = match &act {
        None => {
            if exception {
                let mask = if scope_mask != 0 {
                    scope_mask
                } else {
                    BLOCK | HEADER
                };
                stage = STAGE_REQ | STAGE_RESP;
                if mask & STEALTH != 0 {
                    value = stealth_val.clone();
                }
                if mask & USERSCRIPT != 0 && !ext_val.is_empty() {
                    if mask != USERSCRIPT {
                        return inv(
                            "a named $extension cannot be combined with other exception modifiers",
                        );
                    }
                    value = ext_val.clone();
                }
                Action::Disable { mask }
            } else {
                if scope_mask != 0 {
                    return uns("exception-only modifier on a blocking rule");
                }
                Action::Block
            }
        }
        Some((name, v)) => {
            value = v.clone();
            if name == "inline" {
                value = inline_policy(inline_script, inline_font);
            }
            let tgt = match name.as_str() {
                "csp" => CSP,
                "inline" => INLINE,
                "referrerpolicy" => REFERRERPOLICY,
                "replace" => REPLACE,
                "jsonprune" => JSONPRUNE,
                "xmlprune" => XMLPRUNE,
                "hls" => HLS,
                "cookie" => COOKIE,
                "removeheader" => REMOVEHEADER,
                "permissions" => PERMISSIONS,
                "urltransform" => URLTRANSFORM,
                "removeparam" => REMOVEPARAM,
                "redirect" | "redirect-rule" => REDIRECT,
                "urlskip" => URLSKIP,
                _ => HEADER,
            };
            let (req_side, resp_side) = match name.as_str() {
                "cookie" => (true, true),
                "urltransform" | "removeparam" | "redirect" | "redirect-rule" | "urlskip" => {
                    (true, false)
                }
                "removeheader" => (
                    v.to_ascii_lowercase().starts_with("request:"),
                    !v.to_ascii_lowercase().starts_with("request:"),
                ),
                // An exception also joins the response stage, so it can cancel a `$header` block.
                "requestheader" => (true, exception),
                _ => (false, true),
            };
            stage =
                (if req_side { STAGE_REQ } else { 0 }) | (if resp_side { STAGE_RESP } else { 0 });
            if exception {
                match name.as_str() {
                    "csp" if !v.trim().is_empty() => {
                        check_csp_value(v)?;
                        value = v.trim().to_string();
                    }
                    "referrerpolicy" if !v.trim().is_empty() => {
                        value = v.trim().to_ascii_lowercase();
                        if !REFERRER_POLICIES.contains(&value.as_str()) {
                            return inv(format!("`{v}` is not a Referrer-Policy token"));
                        }
                    }
                    _ => {}
                }
                Action::Disable { mask: tgt }
            } else {
                let need_val = || -> Result<(), RuleError> {
                    if v.is_empty() {
                        inv(format!("${name} needs a value"))
                    } else {
                        Ok(())
                    }
                };
                match name.as_str() {
                    "replace" => {
                        need_val()?;
                        Action::Replace(
                            ReplaceSpec::parse(unquote_single(v))
                                .map_err(unsupported_or_invalid)?,
                        )
                    }
                    "urltransform" => {
                        need_val()?;
                        Action::UrlTransform(
                            ReplaceSpec::parse(unquote_single(v))
                                .map_err(unsupported_or_invalid)?,
                        )
                    }
                    "removeparam" => {
                        Action::RemoveParam(RemoveParam::parse(v).map_err(unsupported_or_invalid)?)
                    }
                    "jsonprune" => Action::JsonPrune(
                        JsonPrune::parse(&v.replace("\\$", "$")).map_err(unsupported_or_invalid)?,
                    ),
                    "xmlprune" => {
                        Action::XmlPrune(XmlPrune::parse(v).map_err(unsupported_or_invalid)?)
                    }
                    "hls" => Action::Hls(HlsPrune::parse(v).map_err(unsupported_or_invalid)?),
                    "redirect" | "redirect-rule" => {
                        need_val()?;
                        // `name:priority`: the priority only orders competing redirects.
                        let (resource, priority) = match v.rsplit_once(':') {
                            Some((n, p)) => match p.trim().parse::<i32>() {
                                Ok(p) => (n.trim().to_string(), p),
                                Err(_) => (v.trim().to_string(), 0),
                            },
                            None => (v.trim().to_string(), 0),
                        };
                        if resource.is_empty() || resource.contains(['/', ' ']) {
                            return inv("bad $redirect resource name");
                        }
                        Action::Redirect {
                            resource,
                            rule_only: name == "redirect-rule",
                            priority,
                        }
                    }
                    "urlskip" => {
                        need_val()?;
                        Action::UrlSkip(UrlSkip::parse(v).map_err(unsupported_or_invalid)?)
                    }
                    "cookie" => Action::Cookie(CookieSpec::parse(v).map_err(RuleError::Invalid)?),
                    "csp" => {
                        need_val()?;
                        check_csp_value(v)?;
                        value = v.trim().to_string();
                        Action::Csp(value.clone())
                    }
                    "inline" => Action::Inline {
                        script: inline_script,
                        font: inline_font,
                    },
                    "referrerpolicy" => {
                        need_val()?;
                        let t = v.trim().to_ascii_lowercase();
                        if !REFERRER_POLICIES.contains(&t.as_str()) {
                            return inv(format!("`{v}` is not a Referrer-Policy token"));
                        }
                        value = t.clone();
                        Action::ReferrerPolicy(t)
                    }
                    "permissions" => {
                        need_val()?;
                        let v = v.replace("\\,", ",");
                        if !crate::permissions::is_valid(&v) {
                            return inv(format!("`{v}` is not a Permissions-Policy value"));
                        }
                        Action::Permissions(v)
                    }
                    "removeheader" => {
                        need_val()?;
                        let lv = v.to_ascii_lowercase();
                        let (request, n) = match lv.strip_prefix("request:") {
                            Some(n) => (true, n.to_string()),
                            None => (false, lv.clone()),
                        };
                        if !is_removable_header(&n) {
                            return inv(format!("header `{n}` may not be removed"));
                        }
                        Action::RemoveHeader { name: n, request }
                    }
                    _ => {
                        need_val()?;
                        let mut h = HeaderMatch::parse(v).map_err(RuleError::Invalid)?;
                        h.request = name == "requestheader";
                        Action::Header(h)
                    }
                }
            }
        }
    };
    // `$popup` / `$popunder` only fire for their own checks; it implies the document type.
    let is_block = matches!(action, Action::Block | Action::Redirect { .. })
        || matches!(&action, Action::Disable { mask } if mask & BLOCK != 0);
    let types = if popup || popunder {
        T_DOC
    } else if header_only {
        // Documents and frames only (uBO: "implicitly apply only to document/subdocument", an
        // explicit `doc` / `frame` narrows it; AdGuard: documents and frames). Another request
        // type cannot carry the header: uBO refuses the rule, so do we. `all` is every type.
        const FRAMES: u16 = T_DOC | 2;
        if incl != 0 && incl != T_ALL && incl & !FRAMES != 0 {
            return inv("applies to documents and frames only, not to other request types");
        }
        (if incl == 0 || incl == T_ALL {
            FRAMES
        } else {
            incl
        }) & !excl
    } else {
        let base = if incl != 0 {
            incl
        } else if is_block {
            T_ALL & !T_DOC
        } else {
            T_ALL
        };
        base & !excl
    };
    // Permissions-Policy only matters on documents.
    let types = if matches!(action, Action::Permissions(_)) && incl == 0 {
        types & (T_DOC | 2)
    } else {
        types
    };
    let pat = Pattern::parse(pat, match_case).map_err(unsupported_or_invalid)?;
    let net = NetMatch {
        pat_last: pat.is_gated(),
        special: pat.is_gated() || src.can_give_up() || to.can_give_up() || top.can_give_up(),
        min_url: u32::try_from(pat.min_len()).unwrap_or(u32::MAX),
        pat,
        types,
        party,
        src,
        to,
        deny: deny.into_boxed_slice(),
        top,
        methods_in: m_in.into_boxed_slice(),
        methods_out: m_out.into_boxed_slice(),
        popup,
        popunder,
        ip,
        cname,
    };
    let mut r = blank(raw, action, exception);
    r.important = important;
    r.badfilter = badfilter;
    r.value = value;
    r.stage = stage;
    r.key = key;
    r.net = Some(net);
    r.not_enforced = app_only.then_some(crate::location::APP_BLIND_WHY);
    Ok(r)
}

pub(crate) fn unsupported_or_invalid(e: String) -> RuleError {
    if e.contains("unsupported") {
        RuleError::Unsupported(e)
    } else {
        RuleError::Invalid(e)
    }
}

/// The `Referrer-Policy` tokens a `$referrerpolicy` value may name (Referrer Policy spec).
const REFERRER_POLICIES: &[&str] = &[
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

/// uBO's `cspNoInlineScript` and `cspNoInlineFont` (background.js): what `$inline-script` and
/// `$inline-font` inject. Both together make two policies.
pub(crate) const INLINE_SCRIPT_CSP: &str = "script-src 'unsafe-eval' * blob: data:";
pub(crate) const INLINE_FONT_CSP: &str = "font-src *";

fn inline_policy(script: bool, font: bool) -> String {
    match (script, font) {
        (true, true) => format!("{INLINE_SCRIPT_CSP}, {INLINE_FONT_CSP}"),
        (true, false) => INLINE_SCRIPT_CSP.to_string(),
        _ => INLINE_FONT_CSP.to_string(),
    }
}

/// uBO refuses a `$csp` value that sets a reporting endpoint (`report-uri`, `report-to`): a list
/// must not make pages send reports to it (`reBadCSP`, static-filtering-parser.js).
fn check_csp_value(v: &str) -> Result<(), RuleError> {
    let l = v.to_ascii_lowercase();
    let bad = l.split([';', ',']).any(|d| {
        matches!(
            d.split_whitespace().next(),
            Some("report-uri" | "report-to")
        )
    });
    if bad {
        return inv("`$csp` may not set `report-uri` or `report-to`");
    }
    if v.trim().is_empty() {
        return inv("`$csp` needs a value");
    }
    Ok(())
}

/// Split on `sep` outside quotes and parentheses.
fn split_top(s: &str, sep: char) -> Vec<&str> {
    let (mut out, mut depth, mut q, mut start) = (Vec::new(), 0i32, None::<char>, 0);
    let mut esc = false;
    for (i, c) in s.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        match (q, c) {
            (_, '\\') => esc = true,
            (Some(x), c) if c == x => q = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => q = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => depth -= 1,
            (None, c) if c == sep && depth == 0 => {
                out.push(&s[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

pub(crate) fn re_from(s: &str) -> Result<JsRegex, String> {
    let (src, fl) = match s
        .strip_prefix('/')
        .and_then(|r| r.rfind('/').map(|i| (&r[..i], &r[i + 1..])))
    {
        Some(x) => x,
        None => return Err("not a regex".into()),
    };
    JsRegex::new(
        src,
        JsFlags::new(1 << 20)
            .icase(fl.contains('i'))
            .dotall(fl.contains('s'))
            .body(),
    )
    .map_err(|e| format!("unsupported regex: {e}"))
}

/// `+js(call):matches-path(arg)` as `(+js(call), arg)`.
fn split_js_path(body: &str) -> Option<(&str, &str)> {
    if !body.starts_with("+js(") || !body.ends_with(')') {
        return None;
    }
    let i = body.rfind("):matches-path(")?;
    let arg = &body[i + "):matches-path(".len()..body.len() - 1];
    (!arg.trim().is_empty()).then(|| (&body[..=i], arg))
}

/// Can the streaming rewriter (`lol_html`) run this selector? (`:has()`, `:is()` and sibling
/// combinators it cannot.) Decided once, when the rule is parsed.
fn streams_css(css: &str) -> bool {
    css.parse::<lol_html::Selector>().is_ok()
}

/// Leading tag name of a selector (cheap pre-filter for the rewriter).
fn leading_tag(css: &str) -> Option<String> {
    css.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .next()
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
}

/// uBO `##^selector` (with its procedural operators) as a removal rule.
fn parse_html_selector(body: &str) -> Result<HtmlRemoval, RuleError> {
    if body.contains("responseheader(") {
        return uns("responseheader() combined with other selectors");
    }
    let program = crate::htmlfilter::Program::compile(body)?;
    let css = program.base_css().to_string();
    // Only `:has-text` operators after the selector: the streaming rewriter decides those; any
    // other operator needs the parsed document.
    let streamed = program.text_only();
    Ok(HtmlRemoval {
        tag: leading_tag(&css),
        needs_document: streamed.is_none() || !streams_css(&css),
        element_text_decides: false,
        text: streamed.unwrap_or_default(),
        css,
        min_len: 0,
        // uBO's HTML filtering has no length cap.
        max_len: usize::MAX,
        parent_elements: vec![],
        parent_search_level: 0,
        program: std::sync::Arc::new(program),
    })
}

/// Index of the `)` of the `:contains(` argument opened at `open`: the balanced one, else (the
/// KB allows unbalanced parentheses in the text) the last `)` of the selector.
fn contains_close(body: &str, open: usize) -> Option<usize> {
    crate::htmlfilter::close_paren(body, open).or_else(|| body.rfind(')').filter(|&i| i > open))
}

/// AdGuard `$$` (KB "HTML filtering rules"): `tag[attr="v"]` with the special attributes
/// `tag-content`, `wildcard`, `min-length`, `max-length` and the pseudo-class `:contains()`
/// (`:-abp-contains()` and `:has-text()` are synonyms), plus `parent-elements` and
/// `parent-search-level` of AdGuard's own extension. A plain `[attr="v"]` is a substring test, as
/// in the KB's `script[data-src="banner"]` example; `[attr]` tests presence.
fn parse_adguard_html(body: &str) -> Result<HtmlRemoval, RuleError> {
    let body = body.trim();
    let b = body.as_bytes();
    let mut css = String::new();
    let mut content: Vec<TextPred> = Vec::new();
    let (mut min_len, mut max_len, mut explicit) = (0usize, DEFAULT_MAX_ELEMENT_LEN, false);
    // Markup conditions (`tag-content`, `wildcard`, the lengths), as against `:contains()` (text).
    let mut markup = false;
    let mut parents: Vec<String> = Vec::new();
    let mut level = 3usize;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'[' => {
                // find closing ']' outside quotes (AdGuard escapes `"` as `""`)
                let mut j = i + 1;
                let mut inq = false;
                while j < b.len() {
                    if b[j] == b'"' {
                        if inq && b.get(j + 1) == Some(&b'"') {
                            j += 2;
                            continue;
                        }
                        inq = !inq;
                    } else if b[j] == b']' && !inq {
                        break;
                    }
                    j += 1;
                }
                if j >= b.len() {
                    return inv("unterminated [ ]");
                }
                let inner = &body[i + 1..j];
                i = j + 1;
                let (name, val) = match inner.split_once('=') {
                    Some((n, v)) => (n.trim(), Some(v.trim())),
                    None => (inner.trim(), None),
                };
                let unq = |v: &str| -> String {
                    let v = v.trim();
                    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                        v[1..v.len() - 1].replace("\"\"", "\"")
                    } else {
                        v.to_string()
                    }
                };
                let plain = name.trim_end_matches(['*', '^', '$', '~', '|']);
                let num = |v: &str, what: &str| -> Result<usize, RuleError> {
                    unq(v)
                        .parse()
                        .map_err(|_| RuleError::Invalid(format!("bad {what}")))
                };
                match (plain, val) {
                    ("tag-content", Some(v)) => {
                        markup = true;
                        content.push(TextPred::Contains(unq(v)))
                    }
                    ("wildcard", Some(v)) => {
                        markup = true;
                        let g = unq(v);
                        let re = format!(
                            "(?s)^{}$",
                            g.split('*')
                                .map(regex::escape)
                                .collect::<Vec<_>>()
                                .join(".*")
                        );
                        content.push(TextPred::Regex(
                            JsRegex::new(&re, JsFlags::new(10 << 20).body())
                                .map_err(RuleError::Invalid)?,
                        ));
                    }
                    ("max-length", Some(v)) => {
                        max_len = num(v, "max-length")?;
                        explicit = true;
                        markup = true;
                    }
                    ("min-length", Some(v)) => {
                        min_len = num(v, "min-length")?;
                        explicit = true;
                        markup = true;
                    }
                    ("parent-elements", Some(v)) => {
                        parents = unq(v)
                            .split(',')
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                            .collect()
                    }
                    ("parent-search-level", Some(v)) => {
                        level = num(v, "parent-search-level")?.max(1)
                    }
                    (_, Some(v)) if !unq(v).is_empty() => {
                        let op = &name[plain.len()..];
                        let op = if op.is_empty() { "*" } else { op };
                        css.push_str(&format!(
                            "[{plain}{op}=\"{}\"]",
                            unq(v).replace('\\', "\\\\").replace('"', "\\\"")
                        ));
                    }
                    (_, _) => css.push_str(&format!("[{plain}]")),
                }
            }
            b':' => {
                let st = i + 1;
                let mut e = st;
                while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'-') {
                    e += 1;
                }
                let name = body[st..e].to_ascii_lowercase();
                if b.get(e) != Some(&b'(') {
                    css.push_str(&body[i..e.max(i + 1)]);
                    i = e.max(i + 1);
                    continue;
                }
                if matches!(name.as_str(), "contains" | "-abp-contains" | "has-text") {
                    let close = contains_close(body, e)
                        .ok_or_else(|| RuleError::Invalid("unterminated :contains(".into()))?;
                    content.push(crate::htmlfilter::text_needle(&body[e + 1..close], false)?);
                    i = close + 1;
                } else {
                    let close = crate::htmlfilter::close_paren(body, e)
                        .ok_or_else(|| RuleError::Invalid(format!("unterminated :{name}(")))?;
                    css.push_str(&body[i..=close]);
                    i = close + 1;
                }
            }
            _ => {
                let ch = body[i..].chars().next().expect("in range");
                css.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    let css = css.trim().to_string();
    let css = if css.is_empty() { "*".to_string() } else { css };
    let bounded = explicit || !content.is_empty();
    let program = crate::htmlfilter::Program::adguard(
        &css,
        content.clone(),
        min_len,
        max_len,
        bounded,
        parents.clone(),
        level,
    )?;
    let tag = leading_tag(&css);
    // The streaming rewriter reads an element's text nodes; `tag-content`, `wildcard` and the
    // lengths are about its markup. They agree for raw-text elements (`script`, `style`: no child
    // markup), so only those, with no ancestor or sibling context, stay on the streaming path.
    let raw_text = matches!(tag.as_deref(), Some("script" | "style"))
        && !css.contains([' ', '>', '+', '~', ',', ':']);
    let needs_document = !parents.is_empty()
        || !program.only_content_tasks()
        || (bounded && !raw_text)
        || !streams_css(&css);
    let element_text_decides =
        parents.is_empty() && program.only_content_tasks() && !markup && streams_css(&css);
    Ok(HtmlRemoval {
        tag,
        css,
        element_text_decides,
        text: content,
        min_len,
        max_len,
        parent_elements: parents,
        parent_search_level: level,
        program: std::sync::Arc::new(program),
        needs_document,
    })
}

fn is_media_block(body: &str) -> bool {
    body.get(..6)
        .is_some_and(|h| h.eq_ignore_ascii_case("@media"))
        && body[6..].starts_with(|c: char| c.is_whitespace() || c == '(')
}

/// `@media <query> { <selector> { <declarations> } }` (AdGuard's CSS injection under a media
/// query) as (query, selector, declarations). One inner rule only: a second rule, a nested
/// at-rule or an unsafe query is refused.
fn split_media_block(body: &str) -> Result<(String, String, String), RuleError> {
    let open = body.find('{').unwrap_or(0);
    let query = body[6..open].trim();
    if !crate::style::is_safe_media_query(query) {
        return inv("unsupported media query");
    }
    let inner = body[open + 1..body.len() - 1].trim();
    let Some(o) = inner.find('{') else {
        return inv("@media block without a rule");
    };
    let Some(inner) = inner.strip_suffix('}') else {
        return inv("@media block without a rule");
    };
    let (sel, decl) = (inner[..o].trim(), inner[o + 1..].trim());
    if sel.is_empty() || sel.starts_with('@') {
        return inv("@media block needs a selector rule");
    }
    if decl.contains(['{', '}']) {
        return uns("@media block with more than one rule");
    }
    Ok((query.to_string(), sel.to_string(), decl.to_string()))
}

/// Split a trailing `:remove()` / `:style(...)` action off a selector: the selector, and the
/// declarations (`remove: true` for the remove action).
fn split_action(body: &str) -> (String, Option<String>) {
    let t = body.trim();
    if let Some(sel) = t.strip_suffix(":remove()").map(str::trim_end) {
        if !sel.is_empty() {
            return (sel.to_string(), Some("remove: true".to_string()));
        }
    }
    if let (Some(i), true) = (t.rfind(":style("), t.ends_with(')')) {
        let sel = t[..i].trim_end();
        if !sel.is_empty() {
            return (
                sel.to_string(),
                Some(t[i + 7..t.len() - 1].trim().to_string()),
            );
        }
    }
    (t.to_string(), None)
}

fn parse_cosmetic(
    raw: &str,
    domains: &str,
    sep: &str,
    body: &str,
    exception: bool,
    mut loc: Option<Location>,
) -> Result<ParsedRule, RuleError> {
    use target::*;
    // `##+js(...):matches-path(...)`: uBO writes a path restriction after the scriptlet call. Its
    // own parser reads the suffix as part of the last scriptlet argument (so such a rule or
    // exception never matches anything there); here it is the same path scope `[$path=]` gives.
    let js_body;
    let body = match (sep, split_js_path(body.trim())) {
        ("##" | "#@#", Some((call, arg))) => {
            let l = loc.get_or_insert_with(Location::default);
            if l.path.is_some() {
                return inv("`:matches-path()` and `[$path=]` on the same scriptlet rule");
            }
            l.path = Some(
                crate::location::PathCond::from_matches_path(arg)
                    .map_err(unsupported_or_invalid)?,
            );
            js_body = call.to_string();
            js_body.as_str()
        }
        _ => body,
    };
    let mut dom = DomainSet::parse(domains, ',').map_err(unsupported_or_invalid)?;
    // A `[$domain=…]` prefix is the rule's domain scope (bucketed like an ordinary domain list);
    // AdGuard rejects it together with a domain list.
    if let Some(l) = loc.as_mut() {
        if let Some(d) = l.domain.take() {
            if !dom.is_unrestricted() {
                return inv("a [$domain=…] prefix cannot be combined with a domain list");
            }
            dom = d;
        }
    }
    let loc = loc.filter(|l| l.is_scoped());
    let body_t = body.trim();
    let (mut action, value) = match sep {
        "$$" => {
            let b = body.strip_prefix("@$").unwrap_or(body);
            if exception {
                (Action::Disable { mask: HTML }, b.trim().to_string())
            } else {
                (
                    Action::HtmlRemove(parse_adguard_html(b)?),
                    b.trim().to_string(),
                )
            }
        }
        "##" | "#@#" if body_t.starts_with('^') => {
            let inner = body_t[1..].trim();
            if exception {
                (Action::Disable { mask: HTML }, inner.to_string())
            } else if let Some(h) = inner
                .strip_prefix("responseheader(")
                .and_then(|r| r.strip_suffix(')'))
            {
                let n = unquote_arg(h).to_ascii_lowercase();
                if !is_removable_header(&n) {
                    return inv(format!("header `{n}` may not be removed"));
                }
                (
                    Action::RemoveHeader {
                        name: n,
                        request: false,
                    },
                    inner.to_string(),
                )
            } else {
                (
                    Action::HtmlRemove(parse_html_selector(inner)?),
                    inner.to_string(),
                )
            }
        }
        "#%#" | "#@%#" => {
            if let Some(inner) = body_t
                .strip_prefix("//scriptlet(")
                .and_then(|b| b.strip_suffix(')'))
            {
                let args: Vec<String> = split_top(inner, ',')
                    .into_iter()
                    .map(unquote_arg)
                    .filter(|a| !a.is_empty())
                    .collect();
                let Some((name, rest)) = args.split_first() else {
                    return inv("scriptlet without a name");
                };
                if exception {
                    (Action::Disable { mask: SCRIPTLET }, body_t.to_string())
                } else {
                    (
                        Action::Inject(Injection::Scriptlet {
                            name: name.clone(),
                            args: rest.to_vec(),
                            trusted: false,
                        }),
                        body_t.to_string(),
                    )
                }
            } else if exception {
                (
                    Action::Disable {
                        mask: if body_t.is_empty() {
                            JS | SCRIPTLET
                        } else {
                            JS
                        },
                    },
                    body_t.to_string(),
                )
            } else if body_t.is_empty() {
                return inv("empty script");
            } else {
                (
                    Action::Inject(Injection::Script(body_t.to_string())),
                    body_t.to_string(),
                )
            }
        }
        "#$#" | "#@$#" if !filter_engine::formats::is_css_injection(body_t) => {
            if exception {
                (Action::Disable { mask: SNIPPET }, body_t.to_string())
            } else {
                let calls: Vec<(String, Vec<String>)> =
                    match filter_engine::formats::parse_abp_snippets(body_t) {
                        Ok(c) => c.into_iter().map(|c| (c.name, c.args)).collect(),
                        Err(e) => return inv(e),
                    };
                if calls.is_empty() {
                    return inv("empty snippet");
                }
                // The converter turns every snippet AdGuard has an `abp-` alias for into a
                // scriptlet call; what is left runs only if the page runtime has it.
                if let Some((n, a)) = calls
                    .iter()
                    .find(|(n, _)| !RUNTIME_SNIPPETS.contains(&n.as_str()))
                {
                    if filter_engine::formats::is_mapped_abp_snippet(n) {
                        if let Err(why) = filter_engine::formats::translate_snippet_args(n, a) {
                            return uns(format!("snippet `{n}`: {why}"));
                        }
                    }
                    return uns(format!(
                        "snippet `{n}`: neither uBlock Origin nor AdGuard implements it"
                    ));
                }
                (
                    Action::Inject(Injection::Snippet(calls)),
                    body_t.to_string(),
                )
            }
        }
        // uBO scriptlet call that adblock-rust would not take (it rejects generic ones): `##+js(...)`.
        "##" | "#@#" if body_t.starts_with("+js(") && body_t.ends_with(')') => {
            if exception {
                (Action::Disable { mask: SCRIPTLET }, body_t.to_string())
            } else {
                let inner = &body_t[4..body_t.len() - 1];
                let mut args: Vec<String> = split_top(inner, ',')
                    .into_iter()
                    .map(|a| unquote_arg(&a.replace("\\,", ",")))
                    .collect();
                while args.last().is_some_and(String::is_empty) {
                    args.pop();
                }
                let name = args.first().map(|n| n.trim_end_matches(".js").to_string());
                match name {
                    Some(n) if !n.is_empty() => (
                        Action::Inject(Injection::Scriptlet {
                            name: n,
                            args: args[1..].to_vec(),
                            trusted: false,
                        }),
                        body_t.to_string(),
                    ),
                    _ => return inv("scriptlet without a name"),
                }
            }
        }
        "#?#" | "#@?#" | "#$?#" | "#@$?#" | "#$#" | "#@$#" | "##" | "#@#" => {
            // The old `[-ext-has="x"]` form means `:has(x)`; rule and exception are compared in that form.
            let converted = filter_engine::formats::legacy_ext_to_pseudo(body_t);
            let body_t = converted.as_deref().unwrap_or(body_t);
            // AdGuard's own syntax keeps AdGuard's `:xpath` / `:matches-css` meaning (same rewrite as
            // the converter). Rule and exception are compared in that form whatever the separator
            // (`value`), while the selector keeps the meaning its own separator has.
            let key = filter_engine::formats::ag_semantics(body_t);
            let key = key.as_deref().unwrap_or(body_t).to_string();
            let own = if sep.contains('?') {
                key.as_str()
            } else {
                body_t
            };
            let body_t = own;
            if exception {
                (Action::Disable { mask: PCSS }, key)
            } else {
                let mut media = None;
                let (selector, style) =
                    match (sep.contains('$'), body_t.find('{'), body_t.ends_with('}')) {
                        (true, Some(_), true) if is_media_block(body_t) => {
                            let (q, sel, decl) = split_media_block(body_t)?;
                            media = Some(q);
                            (sel, Some(decl))
                        }
                        (true, Some(o), true) => (
                            body_t[..o].trim().to_string(),
                            Some(body_t[o + 1..body_t.len() - 1].trim().to_string()),
                        ),
                        _ => split_action(body_t),
                    };
                if selector.is_empty() {
                    return inv("empty selector");
                }
                if style
                    .as_deref()
                    .is_some_and(|s| !crate::style::is_safe_style(s))
                {
                    return Err(RuleError::Unsafe(
                        "style declaration can load resources or break out of the rule".into(),
                    ));
                }
                (
                    Action::Inject(Injection::ProceduralCss {
                        selector,
                        style,
                        media,
                    }),
                    key,
                )
            }
        }
        other => return uns(format!("cosmetic separator `{other}`")),
    };
    if let Action::HtmlRemove(h) = &mut action {
        if h.needs_document && dom.include.is_empty() {
            if h.element_text_decides {
                // Generic, and the element's text decides it: the stream runs it on every site.
                h.needs_document = false;
            } else {
                return uns(generic_document_why(h));
            }
        }
    }
    let mut r = blank(raw, action, exception);
    r.value = value;
    r.stage = 0;
    r.dom = Some(dom);
    r.not_enforced = loc.as_ref().and_then(|l| l.not_enforced());
    r.loc = loc;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(raw: &str) -> Result<ParsedRule, RuleError> {
        parse_rule(&ExtRule::new(ExtKind::Other, raw))
    }

    /// A `#?#` rule in the old attribute form parses to the pseudo-class selector, and its
    /// exception compares equal to it.
    #[test]
    fn old_ext_form_in_extended_rule() {
        let r = p(r#"a.com#?#div[-ext-has=".ad"]"#).unwrap();
        let Action::Inject(Injection::ProceduralCss { selector, .. }) = r.action else {
            panic!("not procedural")
        };
        assert_eq!(selector, "div:has(.ad)");
        let e = p(r#"a.com#@?#div[-ext-has=".ad"]"#).unwrap();
        assert_eq!(e.value, r.value);
    }

    /// `#?#` rules carry AdGuard's meaning of `:xpath` and `:matches-css`; `##` rules do not.
    #[test]
    fn adguard_syntax_semantics_in_extended_rule() {
        let sel = |raw: &str| match p(raw).unwrap().action {
            Action::Inject(Injection::ProceduralCss { selector, .. }) => selector,
            _ => panic!("not procedural"),
        };
        assert_eq!(sel("a.com#?#:xpath(//div)"), "body:xpath(//div)");
        assert_eq!(sel("a.com##:xpath(//div)"), ":xpath(//div)");
        assert_eq!(
            sel("a.com#?#div:matches-css(content: *AD*)"),
            "div:matches-css(content: /^.*AD.*$/i)"
        );
        assert_eq!(
            sel("a.com##div:matches-css(content: *AD*)"),
            "div:matches-css(content: *AD*)"
        );
        // An exception typed against the original text, of either separator, matches the AdGuard
        // rule (rewritten) and the uBO rule (as written) alike.
        for sep in ["#@#", "#@?#"] {
            for rule in ["a.com#?#", "a.com##"] {
                assert_eq!(
                    p(&format!("a.com{sep}div:matches-css(content: *AD*)"))
                        .unwrap()
                        .value,
                    p(&format!("{rule}div:matches-css(content: *AD*)"))
                        .unwrap()
                        .value,
                    "{sep} {rule}"
                );
            }
        }
        assert_eq!(
            p("a.com#@?#:xpath(//div)").unwrap().value,
            p("a.com#?#:xpath(//div)").unwrap().value
        );
    }

    #[test]
    fn document_keeps_stealth_in_either_order() {
        for raw in [
            "@@||x.test^$stealth,document",
            "@@||x.test^$document,stealth",
        ] {
            let r = p(raw).unwrap();
            let Action::Disable { mask } = r.action else {
                panic!("{raw}")
            };
            assert!(
                mask & target::STEALTH != 0 && mask & target::BLOCK != 0,
                "{raw}"
            );
        }
    }

    #[test]
    fn options_and_exceptions() {
        let r = p("||a.example^$replace=/x\\,y/z/,domain=b.example|~c.b.example,script,important,match-case").unwrap();
        assert!(r.important && !r.exception);
        assert!(matches!(r.action, Action::Replace(_)));
        let r = p("@@||a.example^$replace").unwrap();
        assert!(
            matches!(
                r.action,
                Action::Disable {
                    mask: target::REPLACE
                }
            ) && r.value.is_empty()
        );
        let r = p("||a.example^$method=post|~get,badfilter,denyallow=x.example|y.example").unwrap();
        assert!(r.badfilter && matches!(r.action, Action::Block));
        assert_eq!(
            p("||a^$replace=/a/b/").unwrap().key,
            p("||a^$badfilter,replace=/a/b/").unwrap().key
        );
    }

    #[test]
    fn errors_are_structured() {
        assert!(matches!(
            p("||a^$bogus=x.exe"),
            Err(RuleError::Unsupported(_))
        ));
        // `$app` parses; only a list of applications cannot be enforced by a proxy.
        assert!(p("||a^$app=x.exe").unwrap().not_enforced.is_some());
        assert!(p("@@||msn.com^$app=msedgewebview2.exe,removeparam=ocid")
            .unwrap()
            .not_enforced
            .is_some());
        assert!(p("||a^$app=~x.exe|~y.*").unwrap().not_enforced.is_none());
        // `$network` may carry `$important` and `$app`: a list of applications is inert, a
        // list of exclusions applies.
        assert!(p("1.2.3.4$network,app=x.exe")
            .unwrap()
            .not_enforced
            .is_some());
        assert!(p("1.2.3.4$network,important,app=~x.exe")
            .unwrap()
            .not_enforced
            .is_none());
        assert!(matches!(
            p("||a^$app=x.exe|~y.exe"),
            Err(RuleError::Invalid(_))
        ));
        assert!(matches!(p("||a^$app"), Err(RuleError::Invalid(_))));
        assert!(matches!(
            p("||a^$replace=/(?<=x+)y/z/"),
            Err(RuleError::Unsupported(_))
        ));
        assert!(matches!(
            p("||a^$removeheader=content-length"),
            Err(RuleError::Invalid(_))
        ));
        assert!(matches!(p("||a^$replace"), Err(RuleError::Invalid(_))));
        assert!(matches!(
            p("||a^$replace=/a/b/,jsonprune=\\$.x"),
            Err(RuleError::Invalid(_))
        ));
        assert!(p("").is_err());
    }

    #[test]
    fn cosmetic_forms() {
        let r = p("example.com##^script:has-text(adblock)").unwrap();
        let Action::HtmlRemove(h) = &r.action else {
            panic!()
        };
        assert_eq!(
            (h.css.as_str(), h.tag.as_deref(), h.text.len()),
            ("script", Some("script"), 1)
        );
        let r = p(
            "example.com$$script[tag-content=\"say \"\"hi\"\"\"][max-length=\"500\"][data-x=\"1\"]",
        )
        .unwrap();
        let Action::HtmlRemove(h) = &r.action else {
            panic!()
        };
        // A plain `[attr="v"]` is a substring test (KB: `script[data-src="banner"]`).
        assert_eq!((h.css.as_str(), h.max_len), ("script[data-x*=\"1\"]", 500));
        assert!(h.text_matches("... say \"hi\" ..."));
        let r = p("example.com#@#^script:has-text(x)").unwrap();
        assert!(r.exception && r.value == "script:has-text(x)");
        let r = p("a.com#%#//scriptlet('foo', 'x', 'y')").unwrap();
        let Action::Inject(Injection::Scriptlet { name, args, .. }) = &r.action else {
            panic!()
        };
        assert_eq!((name.as_str(), args.len()), ("foo", 2));
        let r = p("a.com#$#log 'x y' z; log-addEventListener").unwrap();
        let Action::Inject(Injection::Snippet(c)) = &r.action else {
            panic!()
        };
        assert_eq!(c.len(), 2);
        assert!(p("a.com#?#div:-abp-has(.x)").is_ok());
        assert!(p("a.com#$?#div:xpath(//a) { display:none }").is_ok());
    }

    #[test]
    fn css_injection_under_a_media_query() {
        let r = p("example.org#$#@media (min-width: 100px) { .sel { display: none !important; } }")
            .unwrap();
        let Action::Inject(Injection::ProceduralCss {
            selector,
            style,
            media,
        }) = &r.action
        else {
            panic!("{:?}", r.action)
        };
        assert_eq!(selector, ".sel");
        assert_eq!(style.as_deref(), Some("display: none !important;"));
        assert_eq!(media.as_deref(), Some("(min-width: 100px)"));
        // Real rules from the lists.
        for raw in [
            "emojipedia.org#$#@media (max-width: 899px) { body div[class^=\"Container_container-wrapper\"] > .flex-col > div[class^=\"Tabs_tabs_\"][data-sticky] { top: 65px !important; } }",
            "glosbe.com#$#@media (min-width: 1024px) { .dictionary-grid { grid-template-columns: minmax(180px,200px) minmax(400px,736px) 0 !important; grid-template-rows: 0 auto !important; } }",
            "yourstory.com#$#@media (max-width: 48rem) { html > body #app_root > main:has(> #header-collapse-trigger) { margin-top: 60px !important; } }",
            "wunderground.com#$#@media (min-width: 1024px) { body .content-wrap #inner-wrap { height: calc(100vh - 53px) !important; } }",
        ] {
            assert!(p(raw).is_ok(), "{raw}: {:?}", p(raw).err());
        }
        // Not one rule, an unsafe query or an unsafe style.
        assert!(matches!(
            p("a.com#$#@media (min-width: 1px) { .a { top: 0 } .b { top: 1px } }"),
            Err(RuleError::Unsupported(_))
        ));
        for bad in [
            "a.com#$#@media (min-width: 1px) { @import x; { .a { top: 0 } }",
            "a.com#$#@media url(x) { .a { top: 0 } }",
            "a.com#$#@media (min-width: 1px) { .a { background: url(x) } }",
            "a.com#$#@media (min-width: 1px) { }",
            "a.com#$#@media (a) { { top: 0 } }",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }
}

#[cfg(test)]
mod option_tests {
    use super::*;

    fn net(raw: &str) -> Result<ParsedRule, RuleError> {
        parse_rule(&ExtRule::new(ExtKind::Other, raw))
    }

    #[test]
    fn strict_long_names() {
        for (long, short) in [
            ("strict-first-party", "strict1p"),
            ("strict-third-party", "strict3p"),
        ] {
            let l = net(&format!("||a.test^${long},denyallow=b.test")).unwrap();
            let s = net(&format!("||a.test^${short},denyallow=b.test")).unwrap();
            let party = |r: &ParsedRule| r.net.as_ref().map(|n| format!("{:?}", n.party));
            assert_eq!(party(&l), party(&s), "{long}");
            assert_ne!(party(&l), Some("Any".into()), "{long}");
        }
    }

    #[test]
    fn ubo_rejects_negation_and_values_where_it_does() {
        // uBO `validateNet`: strict1p/strict3p `isNegated || hasValue`, responseheader
        // `isNegated || hasValue === false`, removeparam `isNegated`, ping `hasValue`.
        for bad in [
            "||a.test^$~strict-first-party,denyallow=b.test",
            "||a.test^$~strict-third-party",
            "||a.test^$~strict1p",
            "||a.test^$strict3p=x",
            "||a.test^$strict-first-party=x",
            "||a.test^$~responseheader=via",
            "||a.test^$responseheader",
            "||a.test^$~queryprune=utm",
            "||a.test^$~removeparam=utm",
            "||a.test^$beacon=x",
            "||a.test^$ping=x",
        ] {
            assert!(net(bad).is_err(), "{bad}");
        }
        assert!(net("||a.test^$~beacon,denyallow=b.test").is_ok());
        assert!(net("@@||a.test^$strict-first-party").is_ok());
    }

    #[test]
    fn queryprune_is_removeparam() {
        let r = net("||a.test^$queryprune=utm").unwrap();
        assert!(matches!(r.action, Action::RemoveParam(_)));
        assert!(net("||a.test^$~queryprune=utm").is_err());
    }

    #[test]
    fn beacon_is_ping() {
        let a = net("||a.test^$beacon,denyallow=b.test").unwrap();
        let b = net("||a.test^$ping,denyallow=b.test").unwrap();
        assert_eq!(a.net.unwrap().types, b.net.unwrap().types);
        let a = net("||a.test^$~beacon,denyallow=b.test").unwrap();
        let b = net("||a.test^$~ping,denyallow=b.test").unwrap();
        assert_eq!(a.net.unwrap().types, b.net.unwrap().types);
    }

    #[test]
    fn mp4_redirect() {
        let a = net("||a.test^$mp4,denyallow=b.test").unwrap();
        let b = net("||a.test^$media,redirect=noopmp4-1s,denyallow=b.test").unwrap();
        assert_eq!(a.net.unwrap().types, b.net.unwrap().types);
        assert!(matches!(
            &a.action,
            Action::Redirect { resource, .. } if resource == "noopmp4-1s"
        ));
        for bad in [
            "@@||a.test^$mp4",
            "||a.test^$~mp4",
            "||a.test^$mp4=x",
            "||a.test^$mp4,redirect=noopjs",
            "||a.test^$redirect=noopjs,mp4",
            "||a.test^$media,mp4",
            "||a.test^$mp4,media",
            "||a.test^$mp4,image",
            "||a.test^$~image,mp4",
            "||a.test^$mp4,csp=script-src 'none'",
            "||a.test^$mp4,removeparam=x",
            "||a.test^$mp4,all",
            "||a.test^$mp4,mp4",
        ] {
            assert!(net(bad).is_err(), "{bad}");
        }
        // `all` before `mp4` is allowed in uBO (`all` neither sets a modifier nor counts as a type).
        assert!(net("||a.test^$all,mp4").is_ok());
        assert!(net("||a.test^$third-party,mp4").is_ok());
    }

    #[test]
    fn rewrite_and_responseheader_are_synonyms() {
        let a = net("||a.test^$rewrite=abp-resource:blank-js,denyallow=b.test").unwrap();
        assert!(matches!(
            &a.action,
            Action::Redirect { resource, .. } if resource == "blank-js"
        ));
        assert!(matches!(
            net("||a.test^$responseheader=via").unwrap().action,
            Action::Header(_)
        ));
    }

    #[test]
    fn regex_values_keep_their_commas() {
        let t =
            split_opts(r"script,1p,ipaddress=/^1(72\.104|39\.162)\.\d{3}\.\d{2,3}$/,match-case");
        assert_eq!(t.len(), 4, "{t:?}");
        assert_eq!(t[2], r"ipaddress=/^1(72\.104|39\.162)\.\d{3}\.\d{2,3}$/");
        let r = parse_rule(&ExtRule::new(
            ExtKind::UnsupportedOption,
            r"/\/_static\/[a-z0-9]{12}\.js\?nonce=\d+$/$script,1p,match-case,ipaddress=/^1(72\.104|39\.162)\.\d{3}\.\d{2,3}$/",
        ))
        .unwrap();
        assert!(r.net.unwrap().ip.is_some());
        // Underscore padding is ignored.
        assert!(parse_rule(&ExtRule::new(ExtKind::Other, "||a^$script,_____,3p")).is_ok());
    }

    /// Every `$csp` shape of the real lists parses, with the types it narrows to.
    #[test]
    fn csp_shapes() {
        let ty = |raw: &str| {
            let r = net(raw).unwrap_or_else(|e| panic!("{raw}: {e}"));
            (r.action.clone(), r.exception, r.net.unwrap().types, r.value)
        };
        let (a, e, t, v) = ty("||a.test^$csp=script-src 'none'");
        assert!(matches!(&a, Action::Csp(x) if x == "script-src 'none'") && !e);
        assert_eq!((t, v.as_str()), (T_DOC | 2, "script-src 'none'"));
        // `doc` narrows to top-level documents, `frame` / `subdocument` to frames.
        assert_eq!(ty("*$doc,csp=worker-src 'none',domain=a.test").2, T_DOC);
        assert_eq!(ty("||a.test^$document,csp=x").2, T_DOC);
        assert_eq!(ty("||a.test^$frame,csp=x").2, 2);
        assert_eq!(ty("||a.test^$csp=x,subdocument").2, 2);
        assert_eq!(ty("||a.test^$all,csp=x").2, T_DOC | 2);
        assert_eq!(ty("||a.test^$~document,csp=x").2, 2);
        // Exceptions: no value cancels every `$csp`, a value only that one.
        let (a, e, t, v) = ty("@@||google.com/recaptcha/$csp,subdocument");
        assert!(matches!(a, Action::Disable { mask } if mask == target::CSP) && e);
        assert_eq!((t, v.as_str()), (2, ""));
        let (_, _, t, v) = ty("@@||recaptcha.net^$frame,csp=script-src 'self'");
        assert_eq!((t, v.as_str()), (2, "script-src 'self'"));
        assert_eq!(ty("@@||a.test^$csp").2, T_DOC | 2);
        // Combinations uBO has and the engine could not hold.
        for ok in [
            "||a.test^$csp=x,denyallow=b.test",
            "||a.test^$csp=x,to=b.test|~c.test",
            "||a.test^$csp=x,method=get,3p",
            "||a.test^$csp=x,important",
            "@@||a.test^$csp=x,important",
            "||a.test^$csp=x,from=b.test,badfilter",
        ] {
            assert!(net(ok).is_ok(), "{ok}");
        }
        assert!(net("||a.test^$csp=x,important").unwrap().important);
    }

    #[test]
    fn csp_refusals() {
        for bad in [
            "||a.test^$csp",
            "||a.test^$csp=",
            "||a.test^$script,csp=x",
            "||a.test^$image,csp=x",
            "||a.test^$csp=x,popup",
            "||a.test^$csp=script-src 'none'; report-uri https://e.test",
            "||a.test^$csp=report-to grp",
            "@@||a.test^$csp=report-uri https://e.test",
            "||a.test^$csp=x,redirect=noopjs",
            "||a.test^$csp=x,cookie",
            "||a.test^$~csp=x",
        ] {
            assert!(
                matches!(net(bad), Err(RuleError::Invalid(_))),
                "{bad}: {:?}",
                net(bad)
            );
        }
    }

    #[test]
    fn inline_pseudo_types() {
        let r = net("||au.ign.com^$inline-script").unwrap();
        assert!(matches!(
            r.action,
            Action::Inline {
                script: true,
                font: false
            }
        ));
        assert_eq!(r.value, INLINE_SCRIPT_CSP);
        assert_eq!(r.net.as_ref().unwrap().types, T_DOC | 2);
        assert_eq!(r.target_mask(), target::INLINE);
        let r = net("||a.test^$inline-font,domain=b.test").unwrap();
        assert_eq!(r.value, INLINE_FONT_CSP);
        let e = net("@@||a.test^$inline-script").unwrap();
        assert!(matches!(e.action, Action::Disable { mask } if mask == target::INLINE));
        assert_eq!(e.value, INLINE_SCRIPT_CSP);
        // Both on one rule make two policies; neither takes `~` or a value or another action.
        let r = net("||a.test^$inline-script,inline-font").unwrap();
        assert!(matches!(
            r.action,
            Action::Inline {
                script: true,
                font: true
            }
        ));
        for bad in [
            "||a.test^$~inline-script",
            "||a.test^$inline-script=x",
            "||a.test^$inline-script,csp=x",
            "||a.test^$inline-script,popup",
            "||a.test^$script,inline-font",
        ] {
            assert!(net(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn referrerpolicy_shapes() {
        let r = net("||a.test^$referrerpolicy=Unsafe-URL").unwrap();
        assert!(matches!(&r.action, Action::ReferrerPolicy(v) if v == "unsafe-url"));
        assert_eq!(r.net.as_ref().unwrap().types, T_DOC | 2);
        let e = net("@@||a.test^$referrerpolicy").unwrap();
        assert!(matches!(e.action, Action::Disable { mask } if mask == target::REFERRERPOLICY));
        assert_eq!(
            net("@@||a.test^$referrerpolicy=origin").unwrap().value,
            "origin"
        );
        for bad in [
            "||a.test^$referrerpolicy",
            "||a.test^$referrerpolicy=sometimes",
            "||a.test^$referrerpolicy=origin,script",
            "@@||a.test^$referrerpolicy=nope",
        ] {
            assert!(net(bad).is_err(), "{bad}");
        }
    }

    /// `$document` and `$urlblock` exceptions switch the policies off (AdGuard KB), but a plain
    /// `@@$csp` does not touch the `$inline-*` ones (uBO judges those on their own).
    #[test]
    fn page_exceptions_reach_csp() {
        for raw in ["@@||a.test^$document", "@@||a.test^$urlblock"] {
            let m = net(raw).unwrap().target_mask();
            assert!(m & target::CSP != 0, "{raw}");
        }
        assert!(net("@@||a.test^$document").unwrap().target_mask() & target::INLINE != 0);
        assert!(net("@@||a.test^$document").unwrap().target_mask() & target::REFERRERPOLICY != 0);
        assert_eq!(
            net("@@||a.test^$csp").unwrap().target_mask() & target::INLINE,
            0
        );
    }
}
