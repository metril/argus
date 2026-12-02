//! DNS rules: AdGuard Home's `$dnsrewrite`, `$dnstype`, `$client`, `$ctag` (and a hostlike
//! `$denyallow`), judged against the host a request is for.
//!
//! Argus is not a DNS server, but it chooses the address every upstream connection goes to, so
//! the rules that decide what a name resolves to or whether it resolves at all are enforced where
//! the request is made: a rewrite makes the connection go to the rewritten address (or the
//! rewritten name's), an `NXDOMAIN` / `REFUSED` / `SERVFAIL` answer fails the request as a
//! failed lookup does, `$dnstype=A` / `AAAA` removes that family from the addresses the request
//! may use. Rules about other record types (`MX`, `TXT`, ...) need a client-facing DNS server and
//! are reported as not applicable.
//!
//! Semantics follow AdGuard Home: rules whose `$client` / `$ctag` do not match the asking client
//! are dropped first; a `$dnsrewrite` rule outranks basic blocking (a basic `@@` exception does
//! not cancel it, only an `@@...$dnsrewrite` one does); `$important` blocks outrank plain
//! exceptions.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use regex::Regex;

use crate::formats::{split_options, ExtKind, ExtRule, IpRange};

/// The client tags AdGuard Home knows (`$ctag=`), which a device may be given too.
pub use common::profile_store::CLIENT_TAGS;

/// Why a rule cannot act in a proxy.
pub const NEEDS_DNS_SERVER: &str =
    "needs a client-facing DNS server: Argus is not asked for this record type";

/// A DNS response code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rcode {
    NoError,
    FormErr,
    ServFail,
    NxDomain,
    NotImp,
    Refused,
    YxDomain,
    YxRrset,
    NxRrset,
    NotAuth,
    NotZone,
}

impl Rcode {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_uppercase().as_str() {
            "NOERROR" => Self::NoError,
            "FORMERR" => Self::FormErr,
            "SERVFAIL" => Self::ServFail,
            "NXDOMAIN" => Self::NxDomain,
            "NOTIMP" => Self::NotImp,
            "REFUSED" => Self::Refused,
            "YXDOMAIN" => Self::YxDomain,
            "YXRRSET" => Self::YxRrset,
            "NXRRSET" => Self::NxRrset,
            "NOTAUTH" => Self::NotAuth,
            "NOTZONE" => Self::NotZone,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoError => "NOERROR",
            Self::FormErr => "FORMERR",
            Self::ServFail => "SERVFAIL",
            Self::NxDomain => "NXDOMAIN",
            Self::NotImp => "NOTIMP",
            Self::Refused => "REFUSED",
            Self::YxDomain => "YXDOMAIN",
            Self::YxRrset => "YXRRSET",
            Self::NxRrset => "NXRRSET",
            Self::NotAuth => "NOTAUTH",
            Self::NotZone => "NOTZONE",
        }
    }
}

/// The record a `$dnsrewrite` answers with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Only a response code (`NXDOMAIN`, `REFUSED`, ...; `NOERROR` with nothing is "no data").
    None,
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    /// A record type a proxy never resolves (`MX`, `TXT`, `PTR`, `HTTPS`, `SVCB`).
    Other(String),
}

/// What a `$dnsrewrite` rule answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewrite {
    pub rcode: Rcode,
    pub answer: Answer,
}

fn is_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

impl Rewrite {
    /// The value of `$dnsrewrite=`: the short forms (an IPv4 or IPv6 address, a host name, an
    /// RCODE) or the full `RCODE;RRTYPE;VALUE`.
    pub fn parse(v: &str) -> Result<Self, String> {
        let v = v.trim();
        if v.contains(';') {
            let mut it = v.splitn(3, ';');
            let (rc, ty, val) = (
                it.next().unwrap_or("").trim(),
                it.next().unwrap_or("").trim(),
                it.next().unwrap_or("").trim(),
            );
            let rcode = Rcode::parse(rc).ok_or_else(|| format!("unknown response code `{rc}`"))?;
            if ty.is_empty() {
                // `NXDOMAIN;;`: a response code alone.
                if !val.is_empty() {
                    return Err("a value needs a record type".into());
                }
                return Ok(Self {
                    rcode,
                    answer: Answer::None,
                });
            }
            let answer = match ty.to_ascii_uppercase().as_str() {
                "A" => Answer::A(
                    val.parse()
                        .map_err(|_| format!("`{val}` is not an IPv4 address"))?,
                ),
                "AAAA" => Answer::Aaaa(
                    val.parse()
                        .map_err(|_| format!("`{val}` is not an IPv6 address"))?,
                ),
                "CNAME" => {
                    let n = val.trim_end_matches('.').to_ascii_lowercase();
                    if !is_hostname(&n) {
                        return Err(format!("`{val}` is not a host name"));
                    }
                    Answer::Cname(n)
                }
                t @ ("MX" | "TXT" | "PTR" | "HTTPS" | "SVCB") => Answer::Other(t.to_string()),
                t => return Err(format!("unsupported record type `{t}`")),
            };
            return Ok(Self { rcode, answer });
        }
        if let Ok(a) = v.parse::<Ipv4Addr>() {
            return Ok(Self {
                rcode: Rcode::NoError,
                answer: Answer::A(a),
            });
        }
        if let Ok(a) = v.parse::<Ipv6Addr>() {
            return Ok(Self {
                rcode: Rcode::NoError,
                answer: Answer::Aaaa(a),
            });
        }
        if let Some(rcode) = Rcode::parse(v) {
            return Ok(Self {
                rcode,
                answer: Answer::None,
            });
        }
        let n = v.trim_end_matches('.').to_ascii_lowercase();
        if is_hostname(&n) {
            return Ok(Self {
                rcode: Rcode::NoError,
                answer: Answer::Cname(n),
            });
        }
        Err(format!(
            "`{v}` is not an address, a host name or a response code"
        ))
    }
}

// ---- scopes -----------------------------------------------------------------------------------

/// Who is asking: the device's name and addresses (the connection's peer address when it is no
/// known device) and its tags.
#[derive(Debug, Clone, Copy, Default)]
pub struct DnsClient<'a> {
    pub name: Option<&'a str>,
    pub ips: &'a [IpAddr],
    pub tags: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClientTerm {
    Name(String),
    Ips(IpRange),
}

impl ClientTerm {
    fn matches(&self, c: &DnsClient<'_>) -> bool {
        match self {
            Self::Name(n) => c.name == Some(n.as_str()),
            Self::Ips(r) => c.ips.iter().any(|ip| in_range(r, *ip)),
        }
    }
}

fn in_range(r: &IpRange, ip: IpAddr) -> bool {
    match (r.start, r.end, ip) {
        (IpAddr::V4(s), IpAddr::V4(e), IpAddr::V4(i)) => s <= i && i <= e,
        (IpAddr::V6(s), IpAddr::V6(e), IpAddr::V6(i)) => s <= i && i <= e,
        _ => false,
    }
}

/// `a|b|~c` terms: the rule applies to what matches one of the positive terms (any, when there
/// are none) and none of the negated ones.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Scope<T> {
    include: Vec<T>,
    exclude: Vec<T>,
}

impl<T> Scope<T> {
    fn applies(&self, hit: impl Fn(&T) -> bool) -> bool {
        (self.include.is_empty() || self.include.iter().any(&hit)) && !self.exclude.iter().any(hit)
    }
}

/// Split `s` on `sep` outside single quotes (`\'` inside a quote is a quote).
fn split_quoted(s: &str, sep: char) -> Vec<&str> {
    let (mut out, mut start, mut quoted, mut esc) = (Vec::new(), 0, false, false);
    for (i, c) in s.char_indices() {
        if esc {
            esc = false;
        } else if c == '\\' && quoted {
            esc = true;
        } else if c == '\'' {
            quoted = !quoted;
        } else if c == sep && !quoted {
            out.push(&s[start..i]);
            start = i + c.len_utf8();
        }
    }
    out.push(&s[start..]);
    out
}

fn parse_client_scope(v: &str) -> Result<Scope<ClientTerm>, String> {
    let mut s = Scope {
        include: Vec::new(),
        exclude: Vec::new(),
    };
    for t in split_quoted(v, '|') {
        let t = t.trim();
        let (neg, body) = t.strip_prefix('~').map_or((false, t), |b| (true, b));
        let term =
            if let Some(q) = body.strip_prefix('\'') {
                let q = q
                    .strip_suffix('\'')
                    .ok_or_else(|| format!("unterminated client name in `{t}`"))?;
                let mut name = String::new();
                let mut esc = false;
                for c in q.chars() {
                    if esc {
                        name.push(c);
                        esc = false;
                    } else if c == '\\' {
                        esc = true;
                    } else {
                        name.push(c);
                    }
                }
                if name.is_empty() {
                    return Err("empty client name".into());
                }
                ClientTerm::Name(name)
            } else {
                ClientTerm::Ips(IpRange::parse(body).ok_or_else(|| {
                    format!("`{body}` is not an address, a range or a quoted name")
                })?)
            };
        if neg {
            s.exclude.push(term);
        } else {
            s.include.push(term);
        }
    }
    if s.include.is_empty() && s.exclude.is_empty() {
        return Err("empty $client".into());
    }
    Ok(s)
}

fn parse_tag_scope(v: &str) -> Result<Scope<String>, String> {
    let mut s = Scope {
        include: Vec::new(),
        exclude: Vec::new(),
    };
    for t in v.split('|') {
        let t = t.trim();
        let (neg, body) = t.strip_prefix('~').map_or((false, t), |b| (true, b));
        if !CLIENT_TAGS.contains(&body) {
            return Err(format!("unknown client tag `{body}`"));
        }
        if neg {
            s.exclude.push(body.to_string());
        } else {
            s.include.push(body.to_string());
        }
    }
    Ok(s)
}

/// `$dnstype=` terms, upper case.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TypeSet {
    include: Vec<String>,
    exclude: Vec<String>,
}

impl TypeSet {
    fn parse(v: &str) -> Result<Self, String> {
        let mut s = Self {
            include: Vec::new(),
            exclude: Vec::new(),
        };
        for t in v.split('|') {
            let t = t.trim();
            let (neg, body) = t.strip_prefix('~').map_or((false, t), |b| (true, b));
            if body.is_empty() || !body.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(format!("`{t}` is not a record type"));
            }
            let body = body.to_ascii_uppercase();
            if neg {
                s.exclude.push(body);
            } else {
                s.include.push(body);
            }
        }
        Ok(s)
    }

    fn covers(&self, ty: &str) -> bool {
        (self.include.is_empty() || self.include.iter().any(|t| t == ty))
            && !self.exclude.iter().any(|t| t == ty)
    }
}

// ---- patterns ---------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Pattern {
    /// `||host^`: the host and its subdomains.
    Suffix(String),
    /// `|host^`: the host alone.
    Exact(String),
    /// `*` (or `||*^`): every host.
    Any,
    /// Anything else, as a regex over the host.
    Regex(Regex),
}

impl PartialEq for Pattern {
    fn eq(&self, o: &Self) -> bool {
        match (self, o) {
            (Self::Suffix(a), Self::Suffix(b)) | (Self::Exact(a), Self::Exact(b)) => a == b,
            (Self::Any, Self::Any) => true,
            (Self::Regex(a), Self::Regex(b)) => a.as_str() == b.as_str(),
            _ => false,
        }
    }
}

fn host_chars(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'_'
        })
}

/// An ABP pattern as a regex over a host name.
fn abp_to_regex(p: &str) -> Result<Regex, String> {
    let mut re = String::new();
    let mut rest = p;
    if let Some(r) = rest.strip_prefix("||") {
        re.push_str("(?:^|\\.)");
        rest = r;
    } else if let Some(r) = rest.strip_prefix('|') {
        re.push('^');
        rest = r;
    }
    let (rest, end) = match rest.strip_suffix('|') {
        Some(r) => (r, true),
        None => (rest, false),
    };
    for c in rest.chars() {
        match c {
            '*' => re.push_str(".*"),
            '^' => re.push_str("(?:[^a-z0-9_.%-]|$)"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    if end {
        re.push('$');
    }
    regex::RegexBuilder::new(&re)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| e.to_string())
}

fn parse_pattern(p: &str) -> Result<Pattern, String> {
    let p = p.trim();
    if p.is_empty() {
        return Err("empty pattern".into());
    }
    if p == "*" || p == "||*^" || p == "||*" {
        return Ok(Pattern::Any);
    }
    if p.len() > 2 && p.starts_with('/') && p.ends_with('/') {
        let body = &p[1..p.len() - 1];
        return regex::RegexBuilder::new(body)
            .size_limit(1 << 20)
            .case_insensitive(true)
            .build()
            .map(Pattern::Regex)
            .map_err(|e| {
                format!(
                    "invalid regex: {}",
                    e.to_string().lines().last().unwrap_or("")
                )
            });
    }
    let lower = p.to_ascii_lowercase();
    if let Some(h) = lower.strip_prefix("||").and_then(|r| r.strip_suffix('^')) {
        if host_chars(h) {
            return Ok(Pattern::Suffix(h.to_string()));
        }
    }
    if let Some(h) = lower
        .strip_prefix('|')
        .filter(|r| !r.starts_with('|'))
        .and_then(|r| r.strip_suffix('^'))
    {
        if host_chars(h) {
            return Ok(Pattern::Exact(h.to_string()));
        }
    }
    abp_to_regex(&lower).map(Pattern::Regex)
}

// ---- rules ------------------------------------------------------------------------------------

/// One DNS rule.
#[derive(Debug, Clone)]
pub struct DnsRule {
    pub raw: String,
    /// The list it came from (empty when unknown).
    pub list: String,
    pub exception: bool,
    pub important: bool,
    pub badfilter: bool,
    pat: Pattern,
    client: Option<Scope<ClientTerm>>,
    ctag: Option<Scope<String>>,
    dnstype: Option<TypeSet>,
    /// `$dnsrewrite` was given; the value is `None` for an exception without one.
    has_rewrite: bool,
    rewrite: Option<Rewrite>,
    denyallow: Vec<String>,
}

/// Options of a DNS rule split on commas outside quotes (a client name may hold one).
fn split_dns_options(opts: &str) -> Vec<&str> {
    split_quoted(opts, ',')
}

fn dns_opt_name(t: &str) -> &str {
    t.split('=').next().unwrap_or(t).trim_start_matches('~')
}

/// Does this rule line carry a DNS modifier (`$dnsrewrite`, `$dnstype`, `$client`, `$ctag`)?
pub fn is_dns_line(line: &str) -> bool {
    let Some(opts) = split_options(line.trim()).1 else {
        return false;
    };
    split_dns_options(opts).into_iter().any(|t| {
        matches!(
            dns_opt_name(t.trim()),
            "dnsrewrite" | "dnstype" | "client" | "ctag"
        )
    })
}

/// Does the line carry `$denyallow` (judged against the request host in a hostlike list)?
pub fn has_denyallow(line: &str) -> bool {
    split_options(line.trim()).1.is_some_and(|o| {
        split_dns_options(o)
            .into_iter()
            .any(|t| dns_opt_name(t.trim()) == "denyallow")
    })
}

impl DnsRule {
    /// Parse a rule line (`||example.org^$dnsrewrite=1.2.3.4`, `@@||x^$client=...`, ...).
    pub fn parse(line: &str) -> Result<Self, String> {
        let line = line.trim();
        let (exception, rest) = match line.strip_prefix("@@") {
            Some(r) => (true, r),
            None => (false, line),
        };
        let (pattern, opts) = split_options(rest);
        let pat = parse_pattern(pattern)?;
        let mut r = Self {
            raw: line.to_string(),
            list: String::new(),
            exception,
            important: false,
            badfilter: false,
            pat,
            client: None,
            ctag: None,
            dnstype: None,
            has_rewrite: false,
            rewrite: None,
            denyallow: Vec::new(),
        };
        for t in opts.map(split_dns_options).unwrap_or_default() {
            let t = t.trim();
            let (name, val) = t.split_once('=').map_or((t, None), |(n, v)| (n, Some(v)));
            fn need<'a>(name: &str, v: Option<&'a str>) -> Result<&'a str, String> {
                v.filter(|v| !v.is_empty())
                    .ok_or_else(|| format!("`${name}` needs a value"))
            }
            match name {
                "important" => r.important = true,
                "badfilter" => r.badfilter = true,
                "dnsrewrite" => {
                    r.has_rewrite = true;
                    match val.filter(|v| !v.is_empty()) {
                        Some(v) => r.rewrite = Some(Rewrite::parse(v)?),
                        None if exception => {}
                        None => return Err("`$dnsrewrite` needs a value".into()),
                    }
                }
                "dnstype" => r.dnstype = Some(TypeSet::parse(need(name, val)?)?),
                "client" => r.client = Some(parse_client_scope(need(name, val)?)?),
                "ctag" => r.ctag = Some(parse_tag_scope(need(name, val)?)?),
                "denyallow" => {
                    for h in need(name, val)?.split('|') {
                        let h = h.trim().trim_start_matches("*.").to_ascii_lowercase();
                        if !host_chars(&h) {
                            return Err(format!("`{h}` is not a host name in $denyallow"));
                        }
                        r.denyallow.push(h);
                    }
                }
                other => return Err(format!("unsupported modifier `${other}` in a DNS rule")),
            }
        }
        Ok(r)
    }

    /// Whether the rule can act here, else why not (see [`NEEDS_DNS_SERVER`]).
    pub fn applicability(&self) -> Result<(), String> {
        if let Some(t) = &self.dnstype {
            if !(t.covers("A") || t.covers("AAAA")) {
                return Err(NEEDS_DNS_SERVER.into());
            }
        }
        if let Some(Rewrite {
            answer: Answer::Other(t),
            ..
        }) = &self.rewrite
        {
            return Err(format!("a {t} record: {NEEDS_DNS_SERVER}"));
        }
        Ok(())
    }

    fn matches_host(&self, host: &str) -> bool {
        match &self.pat {
            Pattern::Suffix(s) => {
                host == s || host.strip_suffix(s).is_some_and(|p| p.ends_with('.'))
            }
            Pattern::Exact(s) => host == s,
            Pattern::Any => true,
            Pattern::Regex(r) => r.is_match(host),
        }
    }

    fn in_scope(&self, c: &DnsClient<'_>) -> bool {
        self.client
            .as_ref()
            .is_none_or(|s| s.applies(|t| t.matches(c)))
            && self
                .ctag
                .as_ref()
                .is_none_or(|s| s.applies(|t| c.tags.iter().any(|x| x == t)))
    }

    /// `(covers A, covers AAAA)`.
    fn families(&self) -> (bool, bool) {
        match &self.dnstype {
            None => (true, true),
            Some(t) => (t.covers("A"), t.covers("AAAA")),
        }
    }

    /// The identity `$badfilter` pairs on: the rule without its `$badfilter` option.
    fn key(&self) -> String {
        let (p, o) = split_options(&self.raw);
        let Some(o) = o else { return self.raw.clone() };
        let mut toks: Vec<&str> = split_dns_options(o)
            .into_iter()
            .map(str::trim)
            .filter(|t| *t != "badfilter")
            .collect();
        toks.sort_unstable();
        format!("{p}${}", toks.join(","))
    }
}

/// Parse and check one rule line the way the index does (state of an extended rule): `Ok` when it
/// acts, `Err(Ok(why))` when it cannot act here, `Err(Err(why))` when it is malformed.
pub fn judge(line: &str) -> Result<(), Result<String, String>> {
    match DnsRule::parse(line) {
        Err(e) => Err(Err(e)),
        Ok(r) => r.applicability().map_err(Ok),
    }
}

// ---- the table --------------------------------------------------------------------------------

/// What the rules say about one host for one client.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DnsVerdict {
    /// No rule applies.
    #[default]
    NoMatch,
    /// An exception covers the host: nothing is changed.
    Allow { rule: String },
    /// The name does not resolve. `important`: the rule is `$important`, so not even an
    /// exception of another engine (a plain `@@||host^` of a network list) cancels it.
    Block { rule: String, important: bool },
    /// Only the other address family resolves.
    TypeFilter {
        drop_a: bool,
        drop_aaaa: bool,
        rule: String,
        important: bool,
    },
    /// The name resolves to `addrs`, or to `cname`'s, or fails with `rcode`.
    Rewrite {
        addrs: Vec<IpAddr>,
        cname: Option<String>,
        rcode: Rcode,
        rules: Vec<String>,
    },
}

impl DnsVerdict {
    pub fn is_match(&self) -> bool {
        *self != Self::NoMatch
    }
}

/// The DNS rules of a build, indexed by host.
#[derive(Debug, Default)]
pub struct DnsRules {
    rules: Vec<DnsRule>,
    suffix: HashMap<String, Vec<u32>>,
    exact: HashMap<String, Vec<u32>>,
    /// Rules matched by scanning: regexes and `*`.
    scan: Vec<u32>,
}

impl DnsRules {
    /// The DNS rules among `ext` (the extended rules of kind [`ExtKind::Dns`]). A malformed rule
    /// and one that cannot act here is left out; `$badfilter` rules cancel their target.
    pub fn from_ext(ext: &[ExtRule]) -> Self {
        let mut parsed: Vec<DnsRule> = ext
            .iter()
            .filter(|e| e.kind == ExtKind::Dns)
            .filter_map(|e| {
                let mut r = DnsRule::parse(&e.raw).ok()?;
                r.applicability().ok()?;
                r.list = e.list.clone();
                Some(r)
            })
            .collect();
        let bad: std::collections::HashSet<String> = parsed
            .iter()
            .filter(|r| r.badfilter)
            .map(DnsRule::key)
            .collect();
        parsed.retain(|r| !r.badfilter && !bad.contains(&r.key()));
        let mut out = Self::default();
        for r in parsed {
            let id = out.rules.len() as u32;
            match &r.pat {
                Pattern::Suffix(s) => out.suffix.entry(s.clone()).or_default().push(id),
                Pattern::Exact(s) => out.exact.entry(s.clone()).or_default().push(id),
                _ => out.scan.push(id),
            }
            out.rules.push(r);
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    fn matching(&self, host: &str, client: &DnsClient<'_>) -> Vec<&DnsRule> {
        let mut ids: Vec<u32> = Vec::new();
        if let Some(v) = self.exact.get(host) {
            ids.extend(v);
        }
        if !self.suffix.is_empty() {
            let mut s = host;
            loop {
                if let Some(v) = self.suffix.get(s) {
                    ids.extend(v);
                }
                match s.split_once('.') {
                    Some((_, rest)) => s = rest,
                    None => break,
                }
            }
        }
        ids.extend(&self.scan);
        ids.sort_unstable();
        ids.dedup();
        ids.into_iter()
            .map(|i| &self.rules[i as usize])
            .filter(|r| r.matches_host(host))
            .filter(|r| {
                !r.denyallow.iter().any(|d| {
                    host == d
                        || host
                            .strip_suffix(d.as_str())
                            .is_some_and(|p| p.ends_with('.'))
                })
            })
            .filter(|r| r.in_scope(client))
            .collect()
    }

    /// What the rules say about `host` (lower case, no trailing dot) for `client`.
    pub fn decide(&self, host: &str, client: &DnsClient<'_>) -> DnsVerdict {
        if self.rules.is_empty() {
            return DnsVerdict::NoMatch;
        }
        let hits = self.matching(host, client);
        if hits.is_empty() {
            return DnsVerdict::NoMatch;
        }
        // $dnsrewrite first: outranks basic blocking, and only an `@@...$dnsrewrite` exception
        // cancels it.
        let (rw, basic): (Vec<&DnsRule>, Vec<&DnsRule>) =
            hits.into_iter().partition(|r| r.has_rewrite);
        let exc_all = rw.iter().any(|r| r.exception && r.rewrite.is_none());
        let live: Vec<&DnsRule> = rw
            .iter()
            .copied()
            .filter(|r| !r.exception && r.rewrite.is_some() && !exc_all)
            .filter(|r| {
                !rw.iter()
                    .any(|e| e.exception && e.rewrite.is_some() && e.rewrite == r.rewrite)
            })
            .collect();
        if !live.is_empty() {
            return rewrite_verdict(&live);
        }
        let had_rw_exception = rw.iter().find(|r| r.exception).map(|r| r.raw.clone());
        match basic_verdict(&basic) {
            DnsVerdict::NoMatch => {
                had_rw_exception.map_or(DnsVerdict::NoMatch, |rule| DnsVerdict::Allow { rule })
            }
            v => v,
        }
    }
}

fn rewrite_verdict(live: &[&DnsRule]) -> DnsVerdict {
    let rules: Vec<String> = live.iter().map(|r| r.raw.clone()).collect();
    // The first response code other than NOERROR answers alone.
    if let Some(r) = live
        .iter()
        .filter_map(|r| r.rewrite.as_ref())
        .find(|w| w.rcode != Rcode::NoError)
    {
        return DnsVerdict::Rewrite {
            addrs: Vec::new(),
            cname: None,
            rcode: r.rcode,
            rules,
        };
    }
    // A CNAME replaces the name: the last one wins and the addresses are not used.
    let cname = live
        .iter()
        .filter_map(|r| match r.rewrite.as_ref().map(|w| &w.answer) {
            Some(Answer::Cname(n)) => Some(n.clone()),
            _ => None,
        })
        .next_back();
    let mut addrs = Vec::new();
    if cname.is_none() {
        for r in live {
            match r.rewrite.as_ref().map(|w| &w.answer) {
                Some(Answer::A(a)) if !addrs.contains(&IpAddr::V4(*a)) => {
                    addrs.push(IpAddr::V4(*a))
                }
                Some(Answer::Aaaa(a)) if !addrs.contains(&IpAddr::V6(*a)) => {
                    addrs.push(IpAddr::V6(*a))
                }
                _ => {}
            }
        }
    }
    DnsVerdict::Rewrite {
        addrs,
        cname,
        rcode: Rcode::NoError,
        rules,
    }
}

fn basic_verdict(basic: &[&DnsRule]) -> DnsVerdict {
    if basic.is_empty() {
        return DnsVerdict::NoMatch;
    }
    // Per family: blocked by a rule that covers it, unless an exception covers it too (an
    // `$important` block only yields to an `$important` exception).
    let mut blocked = [false; 2];
    let mut rule_of: [Option<&DnsRule>; 2] = [None, None];
    let mut exc_rule: Option<&DnsRule> = None;
    for fam in 0..2 {
        let covers = |r: &&&DnsRule| {
            if fam == 0 {
                r.families().0
            } else {
                r.families().1
            }
        };
        let blocks: Vec<&&DnsRule> = basic
            .iter()
            .filter(|r| !r.exception)
            .filter(covers)
            .collect();
        let excs: Vec<&&DnsRule> = basic
            .iter()
            .filter(|r| r.exception)
            .filter(covers)
            .collect();
        if let Some(e) = excs.first() {
            exc_rule.get_or_insert(**e);
        }
        let imp_block = blocks.iter().any(|r| r.important);
        let imp_exc = excs.iter().any(|r| r.important);
        let b = !blocks.is_empty() && (excs.is_empty() || (imp_block && !imp_exc));
        blocked[fam] = b;
        if b {
            rule_of[fam] = blocks
                .iter()
                .find(|r| r.important)
                .or(blocks.first())
                .map(|r| **r);
        }
    }
    match (blocked[0], blocked[1]) {
        (true, true) => DnsVerdict::Block {
            rule: rule_of[0].map(|r| r.raw.clone()).unwrap_or_default(),
            important: rule_of.iter().flatten().any(|r| r.important),
        },
        (a, b) if a || b => DnsVerdict::TypeFilter {
            drop_a: a,
            drop_aaaa: b,
            rule: rule_of[usize::from(b)]
                .map(|r| r.raw.clone())
                .unwrap_or_default(),
            important: rule_of.iter().flatten().any(|r| r.important),
        },
        _ => exc_rule.map_or(DnsVerdict::NoMatch, |r| DnsVerdict::Allow {
            rule: r.raw.clone(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(lines: &[&str]) -> DnsRules {
        let ext: Vec<ExtRule> = lines
            .iter()
            .map(|l| ExtRule::new(ExtKind::Dns, l))
            .collect();
        DnsRules::from_ext(&ext)
    }

    fn anon() -> DnsClient<'static> {
        DnsClient::default()
    }

    #[test]
    fn dnsrewrite_short_and_full_forms_parse() {
        let p = |v: &str| Rewrite::parse(v).unwrap();
        assert_eq!(p("1.2.3.4").answer, Answer::A("1.2.3.4".parse().unwrap()));
        assert_eq!(p("::1").answer, Answer::Aaaa("::1".parse().unwrap()));
        assert_eq!(p("example.net").answer, Answer::Cname("example.net".into()));
        assert_eq!(p("NXDOMAIN").rcode, Rcode::NxDomain);
        assert_eq!(p("REFUSED;;").rcode, Rcode::Refused);
        assert_eq!(
            p("NOERROR;A;1.2.3.4"),
            Rewrite {
                rcode: Rcode::NoError,
                answer: Answer::A("1.2.3.4".parse().unwrap())
            }
        );
        assert_eq!(
            p("NOERROR;CNAME;Example.Net.").answer,
            Answer::Cname("example.net".into())
        );
        assert_eq!(p("NOERROR;MX;10 mail.x").answer, Answer::Other("MX".into()));
        assert!(Rewrite::parse("NOERROR;A;nope").is_err());
        assert!(Rewrite::parse("BOGUS;A;1.2.3.4").is_err());
    }

    #[test]
    fn dnsrewrite_multiple_a_combine() {
        let r = rules(&[
            "||x.test^$dnsrewrite=1.1.1.1",
            "||x.test^$dnsrewrite=2.2.2.2",
            "||x.test^$dnsrewrite=NOERROR;AAAA;::1",
        ]);
        match r.decide("x.test", &anon()) {
            DnsVerdict::Rewrite { addrs, cname, .. } => {
                assert_eq!(addrs.len(), 3);
                assert!(cname.is_none());
            }
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn dnsrewrite_cname_nxdomain_and_exception() {
        let r = rules(&[
            "||c.test^$dnsrewrite=target.test",
            "||n.test^$dnsrewrite=NXDOMAIN",
        ]);
        assert!(matches!(
            r.decide("sub.c.test", &anon()),
            DnsVerdict::Rewrite { cname: Some(c), .. } if c == "target.test"
        ));
        assert!(matches!(
            r.decide("n.test", &anon()),
            DnsVerdict::Rewrite {
                rcode: Rcode::NxDomain,
                ..
            }
        ));
        let r = rules(&[
            "||x.test^$dnsrewrite=1.1.1.1",
            "||x.test^$dnsrewrite=2.2.2.2",
            "@@||x.test^$dnsrewrite=1.1.1.1",
        ]);
        match r.decide("x.test", &anon()) {
            DnsVerdict::Rewrite { addrs, .. } => {
                assert_eq!(addrs, vec!["2.2.2.2".parse::<IpAddr>().unwrap()])
            }
            v => panic!("{v:?}"),
        }
        let r = rules(&["||x.test^$dnsrewrite=1.1.1.1", "@@||x.test^$dnsrewrite"]);
        assert!(matches!(
            r.decide("x.test", &anon()),
            DnsVerdict::Allow { .. }
        ));
    }

    #[test]
    fn dnsrewrite_beats_block_and_basic_exception_does_not_cancel_it() {
        let r = rules(&["||x.test^$dnsrewrite=1.1.1.1", "||x.test^$client=1.2.3.4"]);
        assert!(matches!(
            r.decide("x.test", &anon()),
            DnsVerdict::Rewrite { .. }
        ));
        let r = rules(&["||x.test^$dnsrewrite=1.1.1.1", "@@||x.test^$dnstype=A"]);
        assert!(matches!(
            r.decide("x.test", &anon()),
            DnsVerdict::Rewrite { .. }
        ));
    }

    #[test]
    fn dnstype_families() {
        let r = rules(&[
            "||a.test^$dnstype=AAAA",
            "||b.test^$dnstype=A|AAAA",
            "||c.test^$dnstype=MX",
        ]);
        assert!(matches!(
            r.decide("a.test", &anon()),
            DnsVerdict::TypeFilter {
                drop_a: false,
                drop_aaaa: true,
                ..
            }
        ));
        assert!(matches!(
            r.decide("b.test", &anon()),
            DnsVerdict::Block { .. }
        ));
        // MX only: cannot act here, so the rule is not in the table.
        assert_eq!(r.decide("c.test", &anon()), DnsVerdict::NoMatch);
        assert!(judge("||c.test^$dnstype=MX").unwrap_err().is_ok());
        let r = rules(&["||d.test^$dnstype=~A"]);
        assert!(matches!(
            r.decide("d.test", &anon()),
            DnsVerdict::TypeFilter {
                drop_a: false,
                drop_aaaa: true,
                ..
            }
        ));
    }

    #[test]
    fn client_name_quoted_escape() {
        let r = rules(&[r"||x.test^$client='Frank\'s laptop'|'a,b'"]);
        let named = |n| DnsClient {
            name: Some(n),
            ..Default::default()
        };
        assert!(r.decide("x.test", &named("Frank's laptop")).is_match());
        assert!(r.decide("x.test", &named("a,b")).is_match());
        assert!(!r.decide("x.test", &named("Frank")).is_match());
        assert!(!r.decide("x.test", &anon()).is_match());
    }

    #[test]
    fn client_cidr_and_negation() {
        let r = rules(&["||x.test^$client=192.168.0.0/24|~192.168.0.5"]);
        let ip = |s: &str| vec![s.parse::<IpAddr>().unwrap()];
        fn at(v: &[IpAddr]) -> DnsClient<'_> {
            DnsClient {
                ips: v,
                ..Default::default()
            }
        }
        assert!(r.decide("x.test", &at(&ip("192.168.0.9"))).is_match());
        assert!(!r.decide("x.test", &at(&ip("192.168.0.5"))).is_match());
        assert!(!r.decide("x.test", &at(&ip("10.0.0.1"))).is_match());
        let neg = rules(&["||y.test^$client=~10.0.0.1"]);
        assert!(neg.decide("y.test", &at(&ip("10.0.0.2"))).is_match());
        assert!(!neg.decide("y.test", &at(&ip("10.0.0.1"))).is_match());
    }

    #[test]
    fn ctag_device_and_untagged() {
        let r = rules(&[
            "||x.test^$ctag=device_phone|device_tablet",
            "||y.test^$ctag=~os_android",
        ]);
        let tags = vec!["device_phone".to_string()];
        let phone = DnsClient {
            tags: &tags,
            ..Default::default()
        };
        assert!(r.decide("x.test", &phone).is_match());
        // An untagged client: a positive tag never matches, a negated one always does.
        assert!(!r.decide("x.test", &anon()).is_match());
        assert!(r.decide("y.test", &anon()).is_match());
        let droid = vec!["os_android".to_string()];
        let c = DnsClient {
            tags: &droid,
            ..Default::default()
        };
        assert!(!r.decide("y.test", &c).is_match());
        assert!(DnsRule::parse("||x^$ctag=device_toaster").is_err());
    }

    #[test]
    fn denyallow_hostlike_request_host() {
        let r = rules(&["*$denyallow=allowed.test|org"]);
        assert!(r.decide("anything.com", &anon()).is_match());
        assert!(!r.decide("allowed.test", &anon()).is_match());
        assert!(!r.decide("www.allowed.test", &anon()).is_match());
        assert!(!r.decide("example.org", &anon()).is_match());
        assert!(r.decide("notallowed.test", &anon()).is_match());
    }

    #[test]
    fn important_and_badfilter() {
        let r = rules(&["||x.test^$important", "@@||x.test^"]);
        assert!(matches!(
            r.decide("x.test", &anon()),
            DnsVerdict::Block { .. }
        ));
        let r = rules(&[
            "||x.test^$dnsrewrite=1.1.1.1",
            "||x.test^$dnsrewrite=1.1.1.1,badfilter",
        ]);
        assert!(r.is_empty());
    }

    #[test]
    fn empty_dnsrules_zero_cost() {
        let r = DnsRules::default();
        assert!(r.is_empty());
        assert_eq!(r.decide("x.test", &anon()), DnsVerdict::NoMatch);
        // Plain blocking lines never reach the table.
        assert!(!is_dns_line("||x.test^$important"));
        assert!(is_dns_line("||x.test^$dnsrewrite=1.1.1.1"));
        assert!(is_dns_line(r"||x.test^$client='a,b',important"));
    }
}
