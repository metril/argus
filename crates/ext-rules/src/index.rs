//! The immutable rule index and the request / response evaluators.
//!
//! Precedence (per behaviour, see each modifier's docs): among the rules that match a request, a
//! rule is switched off by a matching exception (`@@`) whose [`target`] mask covers it and whose
//! value is empty (disable all) or equal to the rule's value, unless the rule is `$important` and
//! the exception is not. `$badfilter` removes the identical rule (any list) at build time.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use filter_engine::formats::ExtRule;
use filter_engine::GenericOff;
use serde::{Deserialize, Serialize};

use crate::cookie::{
    apply_set_cookie_traced_with, filter_request_cookie_with, removed_request_cookies_with,
    CookieName, CookieSpec, SetCookie,
};
use crate::headers::HeaderEdit;
use crate::parse::{parse_rule, target, Action, Injection, NetMatch, ParsedRule, Party, RuleError};
use crate::pattern::{for_each_token, token_hash};
use crate::re::Budget;
use crate::replace::is_textual_content_type;
use crate::types::{
    BodyTransform, RequestDecision, RequestInfo, ResourceType, ResponseInfo, ResponsePlan, RuleId,
};
use crate::util::{host_range, lower, suffixes, FxMap};

/// Candidate counts for the benchmarks: `[visited, type_ok, matches_called, gated_visited]`.
#[cfg(feature = "regex-stats")]
pub static CAND: [std::sync::atomic::AtomicU64; 4] = [
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
];

#[cfg(feature = "regex-stats")]
macro_rules! cand {
    ($i:expr) => {
        CAND[$i].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    };
}
#[cfg(not(feature = "regex-stats"))]
macro_rules! cand {
    ($i:expr) => {};
}

#[cfg(test)]
mod budget_tests;
#[cfg(test)]
mod difftest;
#[cfg(test)]
mod reference;

/// Per-kind build statistics (kinds are [`filter_engine::formats::ExtKind::as_str`] names).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindStats {
    /// Parsed successfully.
    pub parsed: usize,
    /// In the index.
    pub active: usize,
    /// Dropped because the source list is not trusted for this kind.
    pub dropped_untrusted: usize,
    /// Well-formed but outside what this crate implements.
    pub unsupported: usize,
    /// Malformed.
    pub parse_errors: usize,
    /// Style blocks refused because they could load resources (counted in `parse_errors` too).
    #[serde(default)]
    pub rejected_unsafe_style: usize,
    /// Switched off by a `$badfilter` rule.
    pub badfiltered: usize,
    /// Parsed and matchable, but nothing in the proxy applies the verdict yet (not in `active`).
    #[serde(default)]
    pub not_enforced: usize,
    /// Meaningless for a proxy (none today; `$popunder` is judged by the extension bridge).
    #[serde(default)]
    pub not_applicable: usize,
}

/// One rule that could not be used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleIssue {
    pub kind: String,
    pub list: String,
    pub raw: String,
    pub reason: String,
    pub unsupported: bool,
}

/// What the build did with the handed-off rules.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtStats {
    pub total: usize,
    pub per_kind: BTreeMap<String, KindStats>,
    /// Untrusted rules dropped, per source list id.
    pub dropped_untrusted_by_list: BTreeMap<String, usize>,
    /// First [`BuildOptions::max_issues`] failures.
    pub issues: Vec<RuleIssue>,
    /// Failures beyond the kept ones.
    pub issues_truncated: usize,
}

/// What the build did with one handed-off rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleState {
    /// In the index (enforced; exceptions disable matching rules at request time).
    Active,
    /// Needs a trusted list and the list is not trusted.
    DroppedUntrusted,
    /// Well-formed but not implemented.
    Unsupported(String),
    /// Malformed.
    Invalid(String),
    /// Switched off by a `$badfilter` rule.
    Badfiltered,
    /// A `$badfilter` rule itself (no effect of its own).
    Badfilter,
    /// Understood, but cannot act here (no proxy hook, or a scope a proxy cannot see: `$app`); such a rule is not indexed.
    NotEnforced(String),
    /// Well-formed but meaningless for a proxy (not an error).
    NotApplicable(String),
}

impl RuleState {
    /// Stable machine name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::DroppedUntrusted => "dropped_untrusted",
            Self::Unsupported(_) => "unsupported",
            Self::Invalid(_) => "invalid",
            Self::Badfiltered => "badfiltered",
            Self::Badfilter => "badfilter",
            Self::NotEnforced(_) => "not_enforced",
            Self::NotApplicable(_) => "not_applicable",
        }
    }
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Unsupported(r)
            | Self::Invalid(r)
            | Self::NotEnforced(r)
            | Self::NotApplicable(r) => Some(r),
            _ => None,
        }
    }
}

/// Index build options.
#[derive(Debug, Clone)]
pub struct BuildOptions {
    /// Ids of lists whose rules are trusted in addition to rules already marked
    /// [`ExtRule::trusted`].
    pub trusted_lists: HashSet<String>,
    /// How many [`RuleIssue`]s to keep.
    pub max_issues: usize,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            trusted_lists: HashSet::new(),
            max_issues: 50,
        }
    }
}

/// Rules that run code in pages or rewrite content arbitrarily; honoured only from trusted
/// sources (uBO "trusted-only" modifiers). Exceptions never need trust, except `@@$network`
/// (it switches decryption off).
fn needs_trust(r: &ParsedRule) -> bool {
    // `$permissions` is honoured from any list only while it can merely restrict.
    if let Action::Permissions(v) = &r.action {
        return !r.exception && !crate::permissions::is_restrictive(v);
    }
    // An exception that turns decryption off for an endpoint (`@@...$network`) takes every
    // engine block, the user's `$important` rules, switches, scriptlets and the bridge off for it:
    // the same reach as a bypass list, so only a trusted list may carry one (blocks are fine).
    if r.exception && matches!(r.action, Action::Network(_)) {
        return true;
    }
    // `$referrerpolicy` likewise: only values no looser than the browser default.
    if let Action::ReferrerPolicy(v) = &r.action {
        return !r.exception && !crate::referrer::is_tightening(v);
    }
    // Scriptlets are gated where they are resolved, by the resource's own trust requirement
    // (the rule's `trusted` flag travels with the injection); never by name, aliases exist.
    // `$urlskip` turns a list rule into a redirect of the user's navigations: uBO accepts it only
    // from a trusted source ("Can only be used in a trusted-source origin", Static filter syntax).
    !r.exception
        && matches!(
            r.action,
            Action::Replace(_)
                | Action::UrlSkip(_)
                | Action::UrlTransform(_)
                | Action::Inject(Injection::Script(_) | Injection::Snippet(_))
        )
}

/// Why a parsed rule is matched here but not yet applied by the proxy (`None`: enforced). One
/// place to flip when the proxy hook for a feature lands.
fn not_enforced(r: &ParsedRule) -> Option<&'static str> {
    // Enforced by the proxy: `$redirect` / `$redirect-rule` (resource served), `$urlskip`
    // (navigation redirect), `$ipaddress` (checked on the connected address, see
    // `ExtIndex::state_of` for upstream-proxy mode), `$cname` (uncloaked name), `$generichide`
    // (the main engine's generic hides are masked) and `$genericblock` (the generic network
    // rules are left out for the page). What is left is the rule scoped to an application
    // (`$app=`, `[$app=]`): a proxy cannot tell which process sent a request.
    r.not_enforced
}

/// Why `$ipaddress=` rules cannot be judged while an upstream proxy carries the traffic.
pub const IP_BLIND_WHY: &str = "ipaddress cannot be enforced while an upstream proxy is configured: the origin's address is unknown to Argus (the proxy resolves and connects)";

/// Why `$network` rules cannot be judged while an upstream proxy carries the traffic.
pub const NETWORK_BLIND_WHY: &str = "network cannot be enforced while an upstream proxy is configured: the remote endpoint's address is unknown to Argus (the proxy resolves and connects)";

/// Why `top=`, `requestheader=` and `$network` rules written in a profile's own rules do nothing:
/// the extended-rule index is built from the lists (and the default profile's custom rules, which
/// join them) alone; a profile's own rules run as a small overlay engine that the index does not
/// see, apart from its `$genericblock` exceptions.
pub const OWN_RULES_BLIND_WHY: &str = "top=, requestheader= and $network are applied from lists and the default profile's custom rules only; a profile's own rules do not carry them yet";

/// `Some(why)` when `rule`, written in a profile's own rules, uses a request-context feature
/// (`top=`, `requestheader=`, `$network`) that only the lists' index evaluates: it parses, but
/// nothing would act on it. See [`OWN_RULES_BLIND_WHY`].
pub fn own_rule_not_enforced(rule: &crate::ExtRule) -> Option<&'static str> {
    let p = parse_rule(rule).ok()?;
    let top = p.net.as_ref().is_some_and(|n| !n.top.is_unrestricted());
    let request_header = matches!(&p.action, Action::Header(h) if h.request)
        || (p.exception && is_header_exception(&p) && p.stage & crate::parse::STAGE_REQ != 0);
    (top || request_header || matches!(p.action, Action::Network(_))).then_some(OWN_RULES_BLIND_WHY)
}

static ORIGIN_IP_UNKNOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Tell the index that the origin's IP is not visible (an upstream proxy is configured), so
/// `$ipaddress=` rules report [`RuleState::NotEnforced`] with [`IP_BLIND_WHY`]. Process-wide: the
/// proxy sets it whenever its upstream proxy changes.
pub fn set_origin_ip_unknown(on: bool) {
    ORIGIN_IP_UNKNOWN.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// An `@@...$header=` / `@@...$requestheader=` exception (a header-targeted `Disable`).
fn is_header_exception(p: &ParsedRule) -> bool {
    matches!(p.action, Action::Disable { mask } if mask == target::HEADER)
}

/// Does exception `e` name the same value as rule `r`? A redirect's value is `name[:priority]`;
/// an exception names the resource only (`@@...$redirect-rule=noopjs`).
fn same_value(e: &ParsedRule, r: &ParsedRule) -> bool {
    if e.value == r.value {
        return true;
    }
    if r.target_mask() & target::REDIRECT != 0 {
        if let Action::Redirect { resource, .. } = &r.action {
            return e.value == *resource;
        }
    }
    false
}

#[derive(Default)]
struct NetIdx {
    by_host: FxMap<Box<str>, Vec<u32>>,
    by_src: FxMap<Box<str>, Vec<u32>>,
    by_tok: FxMap<u64, Vec<u32>>,
    generic: Vec<u32>,
    /// Gated regex rules (size retry or backtracking) with no rare token to key them by. They
    /// stay out of the host / source / generic buckets, which most requests visit; a request is
    /// offered them only when its URL is long enough for the shortest of them.
    rx: Vec<(u16, u32)>,
    /// Smallest `min_url` among `rx`.
    rx_min: usize,
    /// Union of the request types of `rx` (0 when empty): a request of another type is not
    /// offered any of them.
    rx_types: u16,
    /// Exact-name `$cookie` rules that would otherwise sit in `generic` (no host, source or token
    /// key), by cookie name. They can only act on a cookie of that name, so they are looked up
    /// only for the names a request's `Cookie` (or a response's `Set-Cookie`) header carries.
    cookie: FxMap<Box<str>, Vec<u32>>,
    len: usize,
}

/// The cookie name of a positive `$cookie=name` rule that names one cookie exactly.
fn exact_cookie_name(r: &ParsedRule) -> Option<&str> {
    match &r.action {
        Action::Cookie(c) if !r.exception => match &c.name {
            CookieName::Exact(n) => Some(n),
            _ => None,
        },
        _ => None,
    }
}

impl NetIdx {
    fn add(&mut self, id: u32, r: &ParsedRule, n: &NetMatch) {
        self.len += 1;
        if n.pat.is_gated() {
            // Candidates are a superset of the matches, whichever key is used. A page-domain
            // list is the most selective key; then a token every match contains; then a
            // destination host that names a site (a bare `to=com` is every request, so it is
            // no key at all).
            if let Some(keys) = n.src.bucket_keys() {
                for k in keys {
                    self.by_src.entry(k.into()).or_default().push(id);
                }
            } else if let Some(t) = n.pat.regex_token() {
                self.by_tok
                    .entry(token_hash(t.as_bytes()))
                    .or_default()
                    .push(id);
            } else if let Some(keys) =
                n.to.bucket_keys()
                    .filter(|ks| ks.iter().all(|k| k.contains('.')))
            {
                for k in keys {
                    self.by_host.entry(k.into()).or_default().push(id);
                }
            } else {
                self.rx_min = if self.rx.is_empty() {
                    n.min_url as usize
                } else {
                    self.rx_min.min(n.min_url as usize)
                };
                self.rx_types |= n.types;
                self.rx.push((n.types, id));
            }
            return;
        }
        if let Some(h) = n.pat.host_key() {
            self.by_host
                .entry(h.to_ascii_lowercase().into())
                .or_default()
                .push(id);
        } else if let Some(keys) = n.to.bucket_keys() {
            for k in keys {
                self.by_host.entry(k.into()).or_default().push(id);
            }
        } else if let Some(keys) = n.src.bucket_keys() {
            for k in keys {
                self.by_src.entry(k.into()).or_default().push(id);
            }
        } else if let Some(t) = n.pat.token() {
            self.by_tok.entry(token_hash(&t)).or_default().push(id);
        } else if let Some(name) = exact_cookie_name(r) {
            self.cookie.entry(name.into()).or_default().push(id);
        } else {
            self.generic.push(id);
        }
    }

    /// Visit the ids of exact-name cookie rules for `name` (possibly repeated across calls).
    fn cookie_candidates(&self, name: &str, mut f: impl FnMut(u32)) {
        if let Some(v) = self.cookie.get(name) {
            v.iter().for_each(|&i| f(i));
        }
    }

    /// Visit candidate ids (possibly repeated).
    fn candidates(&self, ctx: &Ctx<'_>, mut f: impl FnMut(u32)) {
        if !self.by_host.is_empty() {
            for s in suffixes(&ctx.host) {
                if let Some(v) = self.by_host.get(s) {
                    v.iter().for_each(|&i| f(i));
                }
            }
        }
        if !self.by_src.is_empty() {
            for s in suffixes(&ctx.src_host) {
                if let Some(v) = self.by_src.get(s) {
                    v.iter().for_each(|&i| f(i));
                }
            }
        }
        if !self.by_tok.is_empty() {
            for_each_token(ctx.url, |h| {
                if let Some(v) = self.by_tok.get(&h) {
                    v.iter().for_each(|&i| f(i));
                }
                false
            });
        }
        self.generic.iter().for_each(|&i| f(i));
        if self.rx_types & ctx.rt != 0 && ctx.url.len() >= self.rx_min {
            self.rx
                .iter()
                .filter(|&&(t, _)| t & ctx.rt != 0)
                .for_each(|&(_, i)| f(i));
        }
    }
}

#[derive(Default)]
struct DomIdx {
    by_dom: FxMap<Box<str>, Vec<u32>>,
    /// Rules with an `example.*` entry, by `example` (any label sequence).
    by_entity: FxMap<Box<str>, Vec<u32>>,
    generic: Vec<u32>,
    len: usize,
}

struct Ctx<'a> {
    url: &'a str,
    host: Cow<'a, str>,
    hr: (usize, usize),
    src_host: Cow<'a, str>,
    /// Hostname of the top document (`top=`); empty when unknown.
    top_host: Cow<'a, str>,
    has_source: bool,
    source_url: Option<&'a str>,
    rt: u16,
    method: &'a str,
    popup: bool,
    popunder: bool,
    popup_check: bool,
    third: Cell<Option<bool>>,
    /// Resolved upstream address, when the caller knows it (`$ipaddress`).
    ip: Option<IpAddr>,
    /// Evaluating a CNAME-uncloaked request: only `$cname` rules apply (and only then).
    cname: bool,
    /// Candidate test for `$ipaddress` rules: the address condition is assumed to hold.
    ip_any: bool,
    /// Allowance of backtracking-regex work: the caller's, shared with its other evaluations of
    /// the same request or response, else the entry point's own (on its stack frame).
    shared: Option<&'a crate::re::SharedBudget>,
    own: &'a std::cell::OnceCell<crate::re::SharedBudget>,
}

impl<'a> Ctx<'a> {
    fn new(
        r: &RequestInfo<'a>,
        own: &'a std::cell::OnceCell<crate::re::SharedBudget>,
    ) -> Option<Ctx<'a>> {
        let hr = host_range(r.url)?;
        let host = lower(&r.url[hr.0..hr.1]);
        let src = r
            .source_url
            .and_then(|s| host_range(s).map(|h| lower(&s[h.0..h.1])));
        let has_source = src.is_some();
        let top_host = r
            .top_url
            .and_then(|s| host_range(s).map(|h| lower(&s[h.0..h.1])))
            .unwrap_or(Cow::Borrowed(""));
        Some(Ctx {
            top_host,
            url: r.url,
            src_host: src.unwrap_or_else(|| host.clone()),
            host,
            hr,
            has_source,
            source_url: r.source_url,
            rt: r.resource_type.bit(),
            method: r.method,
            popup: r.opened_as_popup,
            popunder: r.popunder,
            popup_check: r.popup_check,
            third: Cell::new(r.third_party),
            ip: None,
            cname: false,
            ip_any: false,
            shared: r.budget,
            own,
        })
    }

    /// The allowance this evaluation spends (only rules that can give up ever reach it).
    #[inline]
    fn budget(&self) -> &crate::re::SharedBudget {
        match self.shared {
            Some(b) => b,
            None => self
                .own
                .get_or_init(|| crate::re::SharedBudget::new(Budget::new())),
        }
    }

    fn third_party(&self) -> bool {
        if let Some(t) = self.third.get() {
            return t;
        }
        let t = match (self.has_source, self.source_url) {
            (true, Some(s)) => match (
                adblock::url_parser::parse_url(self.url),
                adblock::url_parser::parse_url(s),
            ) {
                (Some(a), Some(b)) => a.domain() != b.domain(),
                _ => *self.host != *self.src_host,
            },
            _ => false,
        };
        self.third.set(Some(t));
        t
    }

    /// What the party condition says without parsing either URL: `false` proves it fails. The
    /// exact answer (which needs the registrable domains) comes later, only if everything else
    /// has passed.
    fn party_may_hold(&self, p: Party) -> bool {
        match p {
            Party::Any => true,
            Party::StrictFirst => self.host == self.src_host,
            Party::StrictThird => self.has_source && self.host != self.src_host,
            // The same host is the same site.
            Party::Third => self.third.get().unwrap_or(self.host != self.src_host),
            Party::First => self.third.get().is_none_or(|t| !t),
        }
    }

    /// A pop-up check is answered only by rules carrying `$popup` / `$popunder`; exceptions keep
    /// their reach.
    fn kind_ok(&self, r: &ParsedRule, n: &NetMatch) -> bool {
        !self.popup_check || r.exception || n.popup || n.popunder
    }

    fn matches(&self, n: &NetMatch) -> bool {
        #[cfg(test)]
        difftest::MATCH_CALLS.with(|c| c.set(c.get() + 1));
        if n.special {
            return self.matches_special(n);
        }
        n.types & self.rt != 0
            && n.cname == self.cname
            && n.ip
                .as_ref()
                .is_none_or(|c| self.ip_any || self.ip.is_some_and(|ip| c.matches(ip)))
            && (!n.popup || self.popup)
            && n.popunder == self.popunder
            && n.method_ok(self.method)
            && n.pat.matches(self.url, self.hr)
            && (n.src.is_unrestricted() || n.src.matches_plain_set(&self.src_host))
            && (n.top.is_unrestricted() || n.top.matches_plain_set(&self.top_host))
            && ((n.to.is_unrestricted() && n.deny.is_empty()) || n.host_ok(&self.host))
            && match n.party {
                Party::Any => true,
                Party::Third => self.third_party(),
                Party::First => !self.third_party(),
                Party::StrictFirst => self.host == self.src_host,
                Party::StrictThird => self.has_source && self.host != self.src_host,
            }
    }

    /// [`Self::matches`] for a rule that can run a backtracking regex or give up: the cheap
    /// conditions first, the regex last, every give-up spending the request's allowance.
    #[inline(never)]
    fn matches_special(&self, n: &NetMatch) -> bool {
        n.types & self.rt != 0
            && n.cname == self.cname
            && n.ip
                .as_ref()
                .is_none_or(|c| self.ip_any || self.ip.is_some_and(|ip| c.matches(ip)))
            && (!n.popup || self.popup)
            && n.popunder == self.popunder
            && n.method_ok(self.method)
            && (n.pat_last || n.pat.matches(self.url, self.hr))
            && (!n.pat_last
                || (self.url.len() >= n.min_url as usize && self.party_may_hold(n.party)))
            && (n.src.is_unrestricted() || n.src.matches_cell(&self.src_host, self.budget()))
            && (n.top.is_unrestricted() || n.top.matches_cell(&self.top_host, self.budget()))
            && ((n.to.is_unrestricted() && n.deny.is_empty())
                || n.host_ok_cell(&self.host, self.budget()))
            && (!n.pat_last || n.pat.may_match(self.url))
            && match n.party {
                Party::Any => true,
                Party::Third => self.third_party(),
                Party::First => !self.third_party(),
                Party::StrictFirst => self.host == self.src_host,
                Party::StrictThird => self.has_source && self.host != self.src_host,
            }
            // A backtracking regex runs only for requests every other condition (and its own
            // linear prefilter) accepted.
            && (!n.pat_last
                || n.pat
                    .matches_with(self.url, self.hr, &mut crate::re::lock(self.budget()), true))
    }
}

/// Verdict of [`ExtIndex::cname_decision`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CnameDecision {
    /// A `$cname` blocking rule applies to the uncloaked request.
    pub block: Option<RuleId>,
    /// An `@@...$cname` exception covers the uncloaked request.
    pub exempt: Option<RuleId>,
}

/// What `$network` rules say about a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkVerdict {
    None,
    /// A blocking rule matches: drop the connection.
    Block(RuleId),
    /// An exception matches: carry the connection through without filtering it.
    Bypass(RuleId),
}

/// Immutable, shareable index of extended rules.
pub struct ExtIndex {
    rules: Vec<ParsedRule>,
    /// Per rule id, the request types its network part accepts (0 for page-scoped rules): a
    /// compact array that lets candidate scans skip most rules without loading them.
    net_types: Vec<u16>,
    req: NetIdx,
    resp: NetIdx,
    dom: DomIdx,
    present: u32,
    /// Active rules with an `$ipaddress` / `$cname` condition.
    ip_rules: usize,
    cname_rules: usize,
    needs_req_headers: bool,
    /// Active rules with a `top=` condition.
    top_rules: usize,
    /// Ids (in `rules`) of the active `$network` rules, blocks and exceptions alike.
    network: Vec<u32>,
    /// Input indices of the same rules; they read as not enforced while the origin address is
    /// unknown (see [`set_origin_ip_unknown`]).
    network_ids: Vec<usize>,
    network_blind: RuleState,
    stats: ExtStats,
    /// Fate of every input rule, in input order.
    states: Vec<RuleState>,
    /// Indices (as handed to `build_with`) of the active `$ipaddress` blocking rules; they read
    /// as not enforced while the origin address is unknown (see [`set_origin_ip_unknown`]).
    ip_ids: Vec<usize>,
    ip_blind: RuleState,
    /// Rules with a pattern on the backtracking engine, in input order.
    fallbacks: Vec<FbRule>,
    /// Rules with a lazily compiled regex whose compile size is over half the cache cap.
    heavy: Vec<HeavyRegex>,
}

/// A rule whose regular expression compiles to more than half of [`crate::cache_cap`]: two such
/// patterns cannot both stay resident, so a page that reaches both recompiles them on every hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeavyRegex {
    pub rule: String,
    pub list: String,
    /// Compile size, in bytes.
    pub bytes: usize,
}

/// A rule that runs on the backtracking regex engine, and how often its matches were given up.
struct FbRule {
    /// Input rule index (as handed to `build_with`).
    ri: usize,
    raw: String,
    list: String,
    trips: Vec<std::sync::Arc<std::sync::atomic::AtomicU32>>,
    /// Trips already handed out by [`ExtIndex::drain_regex_trips`].
    reported: std::sync::atomic::AtomicU32,
}

impl FbRule {
    fn total(&self) -> u32 {
        self.trips
            .iter()
            .map(|t| t.load(std::sync::atomic::Ordering::Relaxed))
            .fold(0, u32::saturating_add)
    }
}

impl std::fmt::Debug for ExtIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtIndex")
            .field("rules", &self.rules.len())
            .finish()
    }
}

impl ExtIndex {
    /// Build with default options (trust only from [`ExtRule::trusted`]).
    pub fn build(rules: &[ExtRule]) -> Self {
        Self::build_with(rules, &BuildOptions::default())
    }

    pub fn build_with(rules: &[ExtRule], opts: &BuildOptions) -> Self {
        let mut stats = ExtStats {
            total: rules.len(),
            ..Default::default()
        };
        let mut parsed: Vec<(usize, ParsedRule)> = Vec::with_capacity(rules.len());
        let mut states: Vec<RuleState> = vec![RuleState::Active; rules.len()];
        let mut fallbacks: Vec<FbRule> = Vec::new();
        let mut heavy: Vec<HeavyRegex> = Vec::new();
        for (ri, r) in rules.iter().enumerate() {
            let k = stats
                .per_kind
                .entry(r.kind.as_str().to_string())
                .or_default();
            let (parsed_rule, got) = crate::re::collecting(|| parse_rule(r));
            if !got.trips.is_empty() {
                fallbacks.push(FbRule {
                    ri,
                    raw: r.raw.clone(),
                    list: r.list.clone(),
                    trips: got.trips,
                    reported: Default::default(),
                });
            }
            if let Some(&bytes) = got.heavy.iter().max() {
                heavy.push(HeavyRegex {
                    rule: r.raw.clone(),
                    list: r.list.clone(),
                    bytes,
                });
            }
            match parsed_rule {
                Ok(mut p) => {
                    k.parsed += 1;
                    if opts.trusted_lists.contains(&p.list) {
                        p.trusted = true;
                    }
                    parsed.push((ri, p));
                }
                Err(RuleError::NotApplicable(why)) => {
                    k.not_applicable += 1;
                    states[ri] = RuleState::NotApplicable(why);
                }
                Err(e) => {
                    let unsupported = matches!(e, RuleError::Unsupported(_));
                    states[ri] = if unsupported {
                        RuleState::Unsupported(e.reason().to_string())
                    } else {
                        RuleState::Invalid(e.reason().to_string())
                    };
                    if unsupported {
                        k.unsupported += 1
                    } else {
                        k.parse_errors += 1
                    }
                    if matches!(e, RuleError::Unsafe(_)) {
                        k.rejected_unsafe_style += 1
                    }
                    if stats.issues.len() < opts.max_issues {
                        stats.issues.push(RuleIssue {
                            kind: r.kind.as_str().into(),
                            list: r.list.clone(),
                            raw: r.raw.clone(),
                            reason: e.reason().to_string(),
                            unsupported,
                        });
                    } else {
                        stats.issues_truncated += 1;
                    }
                }
            }
        }
        let bad: HashSet<String> = parsed
            .iter()
            .filter(|(_, p)| p.badfilter)
            .map(|(_, p)| p.key.clone())
            .collect();
        let mut idx = ExtIndex {
            rules: Vec::new(),
            net_types: Vec::new(),
            req: NetIdx::default(),
            resp: NetIdx::default(),
            dom: DomIdx::default(),
            present: 0,
            ip_rules: 0,
            cname_rules: 0,
            needs_req_headers: false,
            top_rules: 0,
            network: Vec::new(),
            network_ids: Vec::new(),
            network_blind: RuleState::NotEnforced(NETWORK_BLIND_WHY.to_string()),
            stats: ExtStats::default(),
            states: Vec::new(),
            ip_ids: Vec::new(),
            ip_blind: RuleState::NotEnforced(IP_BLIND_WHY.to_string()),
            fallbacks,
            heavy,
        };
        // A `$header` exception also has to cancel `$requestheader` blocks (uBO keeps both in one
        // realm): it joins the request stage, but only when such a block exists.
        let any_request_header = parsed.iter().any(|(_, p)| {
            !p.badfilter && !p.exception && matches!(&p.action, Action::Header(h) if h.request)
        });
        for (ri, p) in parsed {
            let mut p = p;
            if any_request_header && p.exception && is_header_exception(&p) {
                p.stage |= crate::parse::STAGE_REQ;
            }
            let k = stats
                .per_kind
                .get_mut(p.src_kind.as_str())
                .expect("counted above");
            if p.badfilter {
                states[ri] = RuleState::Badfilter;
                continue;
            }
            if bad.contains(&p.key) {
                states[ri] = RuleState::Badfiltered;
                k.badfiltered += 1;
                continue;
            }
            if needs_trust(&p) && !p.trusted {
                k.dropped_untrusted += 1;
                *stats
                    .dropped_untrusted_by_list
                    .entry(p.list.clone())
                    .or_default() += 1;
                states[ri] = RuleState::DroppedUntrusted;
                continue;
            }
            if let Some(why) = not_enforced(&p) {
                // A rule that cannot be enforced must not act either: it is not indexed.
                k.not_enforced += 1;
                states[ri] = RuleState::NotEnforced(why.to_string());
                continue;
            } else {
                k.active += 1;
                if matches!(p.action, Action::Block)
                    && p.net.as_ref().is_some_and(|n| n.ip.is_some())
                {
                    idx.ip_ids.push(ri);
                }
                if matches!(p.action, Action::Network(_)) {
                    idx.network_ids.push(ri);
                }
            }
            let mut p = p;
            if let Action::Cookie(c) = &mut p.action {
                c.trusted = p.trusted;
            }
            idx.insert(p);
        }
        idx.stats = stats;
        idx.states = states;
        idx.order_buckets();
        idx
    }

    /// Within every bucket, rules that cannot run a backtracker go before the ones that can, so
    /// an earlier, costlier rule cannot starve a later, cheaper one of the request's allowance
    /// (a lazy compile, a `domain=` regex). Done once here: the lookup does nothing for it. The
    /// answer is the union of the matches in any order; only an exhausted allowance reads
    /// differently. Across buckets the order is the lookup's own (host, page, token, generic,
    /// then the unkeyed gated regexes).
    fn order_buckets(&mut self) {
        let rules = &self.rules;
        let late = |i: &u32| {
            rules[*i as usize]
                .net
                .as_ref()
                .is_some_and(|n| n.pat.is_fallback())
        };
        for nx in [&mut self.req, &mut self.resp] {
            let NetIdx {
                by_host,
                by_src,
                by_tok,
                generic,
                rx,
                ..
            } = nx;
            by_host.values_mut().for_each(|v| v.sort_by_key(late));
            by_src.values_mut().for_each(|v| v.sort_by_key(late));
            by_tok.values_mut().for_each(|v| v.sort_by_key(late));
            generic.sort_by_key(late);
            rx.sort_by_key(|&(_, i)| late(&i));
        }
    }

    fn insert(&mut self, p: ParsedRule) {
        let id = self.rules.len() as u32;
        self.present |= p.target_mask();
        if let Some(n) = &p.net {
            self.top_rules += !n.top.is_unrestricted() as usize;
            self.ip_rules += n.ip.is_some() as usize;
            self.cname_rules += n.cname as usize;
            if p.stage & crate::parse::STAGE_REQ != 0 {
                self.req.add(id, &p, n);
                if matches!(p.action, Action::Cookie(_))
                    || matches!(p.action, Action::RemoveHeader { request: true, .. })
                    || matches!(&p.action, Action::Header(h) if h.request)
                {
                    self.needs_req_headers = true;
                }
            }
            if p.stage & crate::parse::STAGE_RESP != 0 {
                self.resp.add(id, &p, n);
            }
        } else if let Some(d) = &p.dom {
            self.dom.len += 1;
            let (keys, entities, generic) = d.bucket_plan();
            keys.into_iter()
                .for_each(|k| self.dom.by_dom.entry(k.into()).or_default().push(id));
            entities
                .into_iter()
                .for_each(|k| self.dom.by_entity.entry(k.into()).or_default().push(id));
            if generic {
                self.dom.generic.push(id);
            }
        }
        if matches!(p.action, Action::Network(_)) {
            self.network.push(id);
        }
        self.net_types.push(p.net.as_ref().map_or(0, |n| n.types));
        self.rules.push(p);
    }

    /// No active rules at all: callers can skip every evaluation.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
    /// Any rule that [`Self::request_decision`] could act on?
    pub fn has_request_rules(&self) -> bool {
        self.req.len > 0
    }
    /// Any rule that [`Self::response_plan`] could act on?
    pub fn has_response_rules(&self) -> bool {
        self.resp.len > 0 || self.dom.len > 0
    }
    /// Any HTML-removal / injection rule?
    pub fn has_html_rules(&self) -> bool {
        self.dom.len > 0
    }
    /// Union of [`target`] bits present among active rules.
    pub fn kinds_present(&self) -> u32 {
        self.present
    }
    /// Does any request-side rule read request headers (`$cookie`, `$removeheader=request:`,
    /// `$requestheader`)?
    pub fn needs_request_headers(&self) -> bool {
        self.needs_req_headers
    }
    pub fn len(&self) -> usize {
        self.rules.len()
    }
    /// Fate of the `i`-th rule handed to [`Self::build_with`].
    pub fn state_of(&self, i: usize) -> Option<&RuleState> {
        if !self.network_ids.is_empty()
            && ORIGIN_IP_UNKNOWN.load(std::sync::atomic::Ordering::Relaxed)
            && self.network_ids.binary_search(&i).is_ok()
        {
            return Some(&self.network_blind);
        }
        if !self.ip_ids.is_empty()
            && ORIGIN_IP_UNKNOWN.load(std::sync::atomic::Ordering::Relaxed)
            && self.ip_ids.binary_search(&i).is_ok()
        {
            return Some(&self.ip_blind);
        }
        self.states.get(i)
    }
    /// Any live `$ipaddress` blocking rule? (The proxy then checks connected addresses.)
    pub fn has_ip_rules(&self) -> bool {
        self.ip_rules > 0
    }
    /// Any `top=` rule? (The proxy then resolves each request's top page and keeps its frame
    /// bookkeeping.)
    pub fn has_top_rules(&self) -> bool {
        self.top_rules > 0
    }
    /// Any active `$network` rule (block or bypass)?
    pub fn has_network_rules(&self) -> bool {
        !self.network.is_empty()
    }
    /// The `$network` verdict for a connection to `ip:port`. An exception ("bypass data to the
    /// endpoint", AdGuard KB) beats a block, unless the block is `$important` and no matching
    /// exception is.
    pub fn network_decision(&self, ip: IpAddr, port: u16) -> NetworkVerdict {
        let (mut block, mut exc): (Option<u32>, Option<u32>) = (None, None);
        for &i in &self.network {
            let r = &self.rules[i as usize];
            let Action::Network(ep) = &r.action else {
                continue;
            };
            if !ep.matches(ip, port) {
                continue;
            }
            let slot = if r.exception { &mut exc } else { &mut block };
            // `$important` ones are the strongest of their kind.
            if slot.is_none_or(|c| r.important && !self.rules[c as usize].important) {
                *slot = Some(i);
            }
        }
        match (block, exc) {
            (Some(b), Some(e))
                if self.rules[b as usize].important && !self.rules[e as usize].important =>
            {
                NetworkVerdict::Block(b)
            }
            (_, Some(e)) => NetworkVerdict::Bypass(e),
            (Some(b), None) => NetworkVerdict::Block(b),
            (None, None) => NetworkVerdict::None,
        }
    }
    /// Any `$cname` rule?
    pub fn has_cname_rules(&self) -> bool {
        self.cname_rules > 0
    }
    /// Any `$redirect` / `$redirect-rule` rule?
    pub fn has_redirect_rules(&self) -> bool {
        self.present & target::REDIRECT != 0
    }
    /// Any `$urlskip` rule?
    pub fn has_urlskip_rules(&self) -> bool {
        self.present & target::URLSKIP != 0
    }
    /// Could a live `$ipaddress` blocking rule apply to `req` once its address is known? A
    /// superset test (the address is not looked at), so the proxy only arms its connect-time
    /// check for requests that can possibly be judged.
    pub fn ip_candidate(&self, req: &RequestInfo<'_>) -> bool {
        if self.ip_rules == 0 {
            return false;
        }
        let own = std::cell::OnceCell::new();
        let Some(mut ctx) = Ctx::new(req, &own) else {
            return false;
        };
        ctx.ip_any = true;
        let mut hit = false;
        self.req.candidates(&ctx, |i| {
            if !hit {
                let r = &self.rules[i as usize];
                hit = matches!(r.action, Action::Block)
                    && !r.exception
                    && r.net
                        .as_ref()
                        .is_some_and(|n| n.ip.is_some() && ctx.matches(n));
            }
        });
        hit
    }
    /// Does a `$generichide` exception cover the page at `url` (`$domain=` judged against the
    /// page itself)? What the response plan reports in `disabled`, for callers without a response.
    pub fn generichide(&self, url: &str) -> bool {
        if self.present & target::GENERICHIDE == 0 {
            return false;
        }
        let info = RequestInfo::new(url, "GET", ResourceType::Document);
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(&info, &own) else {
            return false;
        };
        self.net_ids(&self.resp, &ctx).into_iter().any(|i| {
            let r = &self.rules[i as usize];
            r.exception
                && r.value.is_empty()
                && r.target_mask() & target::GENERICHIDE != 0
                && matches!(r.action, Action::Disable { .. })
        })
    }
    /// Does a `$genericblock` exception cover the page at `url` (`$domain=` judged against the
    /// page itself)? Then the generic blocking rules (no permitted `$domain=`) do not apply to
    /// the requests the page makes; the caller leaves them out of its engines and passes the
    /// reach as [`RequestInfo::generic_block_off`] here: [`GenericOff::Important`] when a covering
    /// exception is `$important` (it outranks generic `$important` blocks too), else
    /// [`GenericOff::Normal`]. One bit test when no such exception exists.
    pub fn genericblock(&self, url: &str) -> Option<GenericOff> {
        if self.present & target::GENERICBLOCK == 0 {
            return None;
        }
        let info = RequestInfo::new(url, "GET", ResourceType::Document);
        let own = std::cell::OnceCell::new();
        let ctx = Ctx::new(&info, &own)?;
        self.net_ids(&self.resp, &ctx)
            .into_iter()
            .filter_map(|i| {
                let r = &self.rules[i as usize];
                r.is_genericblock_exception().then(|| r.generic_off())
            })
            .max()
    }
    /// Does the index hold any `$genericblock` exception (a page can need the second engine)?
    pub fn has_genericblock(&self) -> bool {
        self.present & target::GENERICBLOCK != 0
    }
    /// For input rule `i`: `("backtracking", times a match was given up)` when one of its
    /// regular expressions runs on the backtracking engine (look-around, back-references).
    pub fn regex_info(&self, i: usize) -> Option<(&'static str, u32)> {
        let k = self.fallbacks.binary_search_by_key(&i, |f| f.ri).ok()?;
        Some(("backtracking", self.fallbacks[k].total()))
    }

    /// Rules whose regex compiles to over half the cache cap (checked when the index was built).
    pub fn heavy_regexes(&self) -> &[HeavyRegex] {
        &self.heavy
    }

    /// Rules whose backtracking regex gave up a match since the last call, as
    /// `(rule text, list id, new trips)`. The hot path only counts; a caller logs on a timer.
    pub fn drain_regex_trips(&self) -> Vec<(String, String, u32)> {
        use std::sync::atomic::Ordering::Relaxed;
        self.fallbacks
            .iter()
            .filter_map(|f| {
                let now = f.total();
                let n = now.saturating_sub(f.reported.swap(now, Relaxed));
                (n > 0).then(|| (f.raw.clone(), f.list.clone(), n))
            })
            .collect()
    }

    pub fn stats(&self) -> &ExtStats {
        &self.stats
    }
    pub fn rule(&self, id: RuleId) -> Option<&ParsedRule> {
        self.rules.get(id as usize)
    }

    /// Ids of the network rules of `idx` matching `ctx`, ascending and unique. Exact-name cookie
    /// rules are not included (see [`Self::net_ids_named`]); nothing but `$cookie` acts on them.
    fn net_ids(&self, idx: &NetIdx, ctx: &Ctx<'_>) -> Vec<u32> {
        self.net_ids_named(idx, ctx, |_| {})
    }

    /// [`Self::net_ids`] plus the exact-name cookie rules for the cookie names `names` reports
    /// (called once, only when the index has such rules).
    fn net_ids_named(
        &self,
        idx: &NetIdx,
        ctx: &Ctx<'_>,
        names: impl FnOnce(&mut dyn FnMut(&str)),
    ) -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        if idx.len == 0 {
            return out;
        }
        let mut test = |i: u32| {
            cand!(0);
            if self.net_types[i as usize] & ctx.rt == 0 {
                return;
            }
            cand!(1);
            let r = &self.rules[i as usize];
            if let Some(n) = &r.net {
                if n.pat_last {
                    cand!(3);
                }
                if ctx.kind_ok(r, n) && ctx.matches(n) {
                    if out.capacity() == 0 {
                        out.reserve_exact(16);
                    }
                    out.push(i);
                }
            }
        };
        idx.candidates(ctx, &mut test);
        if !idx.cookie.is_empty() {
            names(&mut |name| idx.cookie_candidates(name, &mut test));
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Page-scoped rules (cosmetics, scriptlets, HTML filters) that apply to the document at
    /// `url` (host `host`, `pq` its path plus query).
    fn dom_ids(&self, url: &str, host: &str, pq: &str) -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        if self.dom.len == 0 {
            return out;
        }
        let mut check = |i: u32| {
            if self.rules[i as usize].applies_to_page(url, host, pq) {
                out.push(i)
            }
        };
        for s in suffixes(host) {
            if let Some(v) = self.dom.by_dom.get(s) {
                v.iter().for_each(|&i| check(i));
            }
        }
        if !self.dom.by_entity.is_empty() {
            // `base.*` matches a suffix `base.<1-3 labels>`: `base` is the part of some suffix
            // before one of its dots.
            for s in suffixes(host) {
                for (p, _) in s.match_indices('.') {
                    if let Some(v) = p
                        .checked_sub(1)
                        .and_then(|_| self.dom.by_entity.get(&s[..p]))
                    {
                        v.iter().for_each(|&i| check(i));
                    }
                }
            }
        }
        self.dom.generic.iter().for_each(|&i| check(i));
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Positive rules in `ids` covered by `mask` and not disabled by an exception in `ids`.
    ///
    /// `hdrs`: the headers of the stage being judged (the request's for `$requestheader`, the
    /// response's for `$header`) and the request's budget. A uBO `@@...$header=` exception then
    /// cancels a header rule when the exception's own condition holds on them, whatever the
    /// rule's value (uBO `matchHeaders`: the allow-realm `FilterOnHeaders` filters are run on
    /// the same header list as the block ones); an AdGuard one pairs by value text.
    fn survivors(
        &self,
        ids: &[u32],
        mask: u32,
        hdrs: Option<(&[(&str, &str)], &Ctx<'_>)>,
    ) -> Vec<u32> {
        // Exceptions are few: collect them once and test each positive only against those.
        let n_exc = ids
            .iter()
            .filter(|&&j| self.rules[j as usize].exception)
            .count();
        let mut excs: Vec<&ParsedRule> = Vec::with_capacity(n_exc);
        excs.extend(
            ids.iter()
                .map(|&j| &self.rules[j as usize])
                .filter(|e| e.exception),
        );
        let mut out: Vec<u32> = Vec::new();
        for &i in ids {
            let r = &self.rules[i as usize];
            if r.exception || r.target_mask() & mask == 0 {
                continue;
            }
            let off = excs.iter().any(|e| match (&e.exc_header, hdrs) {
                (Some(h), Some((headers, ctx))) => {
                    e.target_mask() & r.target_mask() != 0
                        && h.matches_with(headers, &mut crate::re::lock(ctx.budget()))
                        && (!r.important || e.important || document_level_for(e, r))
                }
                _ => cancels(e, r),
            });
            if !off {
                if out.capacity() == 0 {
                    out.reserve_exact(ids.len() - n_exc);
                }
                out.push(i);
            }
        }
        out
    }

    /// Does an exception that could cancel a block match the request? `Some(important)`: one
    /// does, `important` when any matching exception is `$important` (only those beat an
    /// `$important` block). For judging a block held by another index.
    pub fn block_exception(&self, req: &RequestInfo<'_>) -> Option<bool> {
        if self.req.len == 0 {
            return None;
        }
        let own = std::cell::OnceCell::new();
        let ctx = Ctx::new(req, &own)?;
        let mut out: Option<bool> = None;
        for i in self.net_ids(&self.req, &ctx) {
            let r = &self.rules[i as usize];
            if r.exception && r.target_mask() & target::BLOCK != 0 {
                out = Some(out.unwrap_or(false) || r.important);
            }
        }
        out
    }

    /// Stealth options turned off for a request by `$stealth` exceptions (a [`crate::stealth`]
    /// bit set; 0 when none match). Judged like any network rule: the request's URL and type, and
    /// `$domain=` against the page that issued it.
    pub fn stealth_off(&self, req: &RequestInfo<'_>) -> u32 {
        if self.present & target::STEALTH == 0 || self.req.len == 0 {
            return 0;
        }
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(req, &own) else {
            return 0;
        };
        self.net_ids(&self.req, &ctx)
            .into_iter()
            .map(|i| &self.rules[i as usize])
            .filter(|r| r.exception && r.target_mask() & target::STEALTH != 0)
            .fold(0, |m, r| {
                m | crate::stealth::parse_value(&r.value).unwrap_or(0)
            })
    }

    /// Extra network verdict for a request. Pure; allocation-free when no rule matches.
    pub fn request_decision(&self, req: &RequestInfo<'_>) -> RequestDecision {
        let mut d = RequestDecision::default();
        if self.req.len == 0 {
            return d;
        }
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(req, &own) else {
            return d;
        };
        let ids = self.net_ids_named(&self.req, &ctx, |f| request_cookie_names(req.headers, f));
        if ids.is_empty() {
            return d;
        }
        let live = self.survivors(
            &ids,
            target::BLOCK
                | target::URLTRANSFORM
                | target::COOKIE
                | target::REMOVEHEADER
                | target::REMOVEPARAM
                | target::REDIRECT
                | target::HEADER,
            Some((req.headers, &ctx)),
        );
        let mut cur: Cow<'_, str> = Cow::Borrowed(req.url);
        // `$removeparam` first (so `$urltransform` sees the cleaned URL); all rules in one pass.
        let rp: Vec<(u32, &crate::RemoveParam)> = live
            .iter()
            .filter_map(|&id| match &self.rules[id as usize].action {
                Action::RemoveParam(s) => Some((id, s)),
                _ => None,
            })
            .collect();
        if !rp.is_empty() {
            let specs: Vec<&crate::RemoveParam> = rp.iter().map(|(_, s)| *s).collect();
            if let Some(n) =
                crate::removeparam::apply_with(&cur, &specs, &mut crate::re::lock(ctx.budget()))
            {
                d.cleaned_url = Some((n.clone(), rp[0].0));
                d.rewrite_url = Some((n.clone(), rp[0].0));
                d.matched.extend(rp.iter().map(|(i, _)| *i));
                cur = Cow::Owned(n);
            }
        }
        let mut cookies: Vec<&CookieSpec> = Vec::new();
        let mut cookie_ids: Vec<u32> = Vec::new();
        let n_live = live.len();
        for id in live {
            if req
                .generic_block_off
                .is_some_and(|l| self.rules[id as usize].is_generic_block(l))
            {
                continue;
            }
            match &self.rules[id as usize].action {
                Action::Block => {
                    d.block.get_or_insert(id);
                }
                // `$requestheader`: the request's own headers, judged before it is sent.
                Action::Header(h) if h.request => {
                    if h.matches_with(req.headers, &mut crate::re::lock(ctx.budget())) {
                        d.block.get_or_insert(id);
                    } else {
                        continue;
                    }
                }
                Action::Redirect {
                    resource,
                    rule_only,
                    priority,
                } => {
                    let slot = if *rule_only {
                        &mut d.redirect_rule
                    } else {
                        &mut d.redirect
                    };
                    // The highest priority wins, the first of equals.
                    let better = slot.as_ref().is_none_or(|(_, cur)| {
                        matches!(&self.rules[*cur as usize].action,
                            Action::Redirect { priority: p, .. } if priority > p)
                    });
                    if better {
                        *slot = Some((resource.clone(), id));
                    }
                }
                Action::UrlTransform(spec) => {
                    if let Some(n) = transform_url(&cur, spec) {
                        d.rewrite_url = Some((n.clone(), id));
                        cur = Cow::Owned(n);
                    }
                }
                Action::Cookie(c) if !c.modifies() => {
                    cookies.push(c);
                    if req.want_cookie_drops {
                        cookie_ids.push(id);
                    }
                }
                Action::RemoveHeader {
                    name,
                    request: true,
                } => {
                    d.header_edits.push(HeaderEdit::Remove(name.clone()));
                }
                _ => continue,
            }
            if d.matched.capacity() == 0 {
                d.matched.reserve_exact(n_live);
            }
            d.matched.push(id);
        }
        if !cookies.is_empty() {
            let joined: Vec<&str> = req
                .headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
                .map(|(_, v)| *v)
                .collect();
            if !joined.is_empty() {
                let joined = joined.join("; ");
                let filtered = filter_request_cookie_with(
                    &joined,
                    &cookies,
                    &mut crate::re::lock(ctx.budget()),
                );
                if let Some(new) = filtered {
                    if req.want_cookie_drops {
                        d.cookie_drops = removed_request_cookies_with(
                            &joined,
                            &cookies,
                            &mut crate::re::lock(ctx.budget()),
                        )
                        .into_iter()
                        .map(|(n, i)| (n, cookie_ids[i]))
                        .collect();
                    }
                    d.header_edits.push(if new.is_empty() {
                        HeaderEdit::Remove("cookie".into())
                    } else {
                        HeaderEdit::SetAll("cookie".into(), vec![new])
                    });
                }
            }
        }
        d
    }

    /// Destination of a `$urlskip=` redirector URL for a navigation `req`: the extracted URL and
    /// the rule. `None` when no live rule matches or every matching rule's steps fail. The caller
    /// performs the navigation redirect. `blocked` says another rule blocks the request (only
    /// `-blocked` rules then apply).
    pub fn urlskip_target(&self, req: &RequestInfo<'_>, blocked: bool) -> Option<(String, RuleId)> {
        if self.present & target::URLSKIP == 0 {
            return None;
        }
        let own = std::cell::OnceCell::new();
        let ctx = Ctx::new(req, &own)?;
        let ids = self.net_ids(&self.req, &ctx);
        self.survivors(&ids, target::URLSKIP, None)
            .into_iter()
            .find_map(|id| match &self.rules[id as usize].action {
                Action::UrlSkip(u) if !blocked || u.allow_blocked => {
                    u.apply(req.url).map(|t| (t, id))
                }
                _ => None,
            })
    }

    /// `$ipaddress=` verdict once the upstream address of `req` is known: the blocking rule, if
    /// a live rule with an address condition matches `ip` and no exception covers it.
    pub fn ip_decision(&self, req: &RequestInfo<'_>, ip: IpAddr) -> Option<RuleId> {
        if self.ip_rules == 0 {
            return None;
        }
        let own = std::cell::OnceCell::new();
        let mut ctx = Ctx::new(req, &own)?;
        ctx.ip = Some(ip);
        let ids = self.net_ids(&self.req, &ctx);
        self.survivors(&ids, target::BLOCK, None)
            .into_iter()
            .find(|&i| {
                let r = &self.rules[i as usize];
                matches!(r.action, Action::Block) && r.net.as_ref().is_some_and(|n| n.ip.is_some())
            })
    }

    /// `$cname` verdict for a request whose host CNAME-resolves to `cname_host`: the pattern is
    /// matched against `req.url` with its host replaced. `block` is a live `$cname` blocking rule;
    /// `exempt` an `@@...$cname` exception that matched (it bypasses blocking of uncloaked
    /// requests, including the network engine's own).
    pub fn cname_decision(&self, req: &RequestInfo<'_>, cname_host: &str) -> CnameDecision {
        let mut out = CnameDecision::default();
        if self.cname_rules == 0 {
            return out;
        }
        let Some((a, b)) = host_range(req.url) else {
            return out;
        };
        let url = format!("{}{}{}", &req.url[..a], cname_host, &req.url[b..]);
        let info = RequestInfo { url: &url, ..*req };
        let own = std::cell::OnceCell::new();
        let Some(mut ctx) = Ctx::new(&info, &own) else {
            return out;
        };
        ctx.cname = true;
        let ids = self.net_ids(&self.req, &ctx);
        out.exempt = ids.iter().copied().find(|&i| {
            let r = &self.rules[i as usize];
            r.exception && r.value.is_empty() && r.target_mask() & target::BLOCK != 0
        });
        out.block = self.survivors(&ids, target::BLOCK, None).into_iter().next();
        out
    }

    /// What request-side `$removeparam` exceptions matching `req` exempt from the network
    /// engine's own (plain-name) removal: `(all, names)`. `None` when no exception matches.
    pub fn removeparam_exemption(&self, req: &RequestInfo<'_>) -> Option<(bool, Vec<String>)> {
        if self.present & target::REMOVEPARAM == 0 {
            return None;
        }
        let own = std::cell::OnceCell::new();
        let ctx = Ctx::new(req, &own)?;
        let mut out: Option<(bool, Vec<String>)> = None;
        for id in self.net_ids(&self.req, &ctx) {
            let r = &self.rules[id as usize];
            if r.exception && r.target_mask() & target::REMOVEPARAM != 0 {
                let o = out.get_or_insert((false, Vec::new()));
                if r.value.is_empty() {
                    o.0 = true;
                } else {
                    o.1.push(r.value.clone());
                }
            }
        }
        out
    }

    /// Does a bare exception that switches off page-level behaviour (`@@||host^$document`,
    /// `$elemhide`, `$jsinject`) match `req`?
    pub fn page_exempt(&self, req: &RequestInfo<'_>) -> bool {
        let mask = target::PCSS | target::JS;
        if self.present & mask == 0 {
            return false;
        }
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(req, &own) else {
            return false;
        };
        self.net_ids(&self.req, &ctx).into_iter().any(|id| {
            let r = &self.rules[id as usize];
            r.exception && r.value.is_empty() && r.target_mask() & mask != 0
        })
    }

    /// The body transforms among `ids` (rule ids from [`ResponsePlan::matched`]), grouped like
    /// [`Self::response_plan`] groups them, so a caller can keep owned ids instead of borrows.
    pub fn body_transforms_for(&self, ids: &[RuleId]) -> Vec<BodyTransform<'_>> {
        let mut out: Vec<BodyTransform<'_>> = Vec::new();
        for &id in ids {
            let Some(r) = self.rules.get(id as usize) else {
                continue;
            };
            match &r.action {
                Action::Replace(s) => out.push(BodyTransform::Replace(s)),
                Action::JsonPrune(s) => match out.iter_mut().find_map(|t| match t {
                    BodyTransform::JsonPrune(v) => Some(v),
                    _ => None,
                }) {
                    Some(v) => v.push(s),
                    None => out.push(BodyTransform::JsonPrune(vec![s])),
                },
                Action::XmlPrune(s) => match out.iter_mut().find_map(|t| match t {
                    BodyTransform::XmlPrune(v) => Some(v),
                    _ => None,
                }) {
                    Some(v) => v.push(s),
                    None => out.push(BodyTransform::XmlPrune(vec![s])),
                },
                Action::Hls(s) => match out.iter_mut().find_map(|t| match t {
                    BodyTransform::Hls(v) => Some(v),
                    _ => None,
                }) {
                    Some(v) => v.push(s),
                    None => out.push(BodyTransform::Hls(vec![s])),
                },
                _ => {}
            }
        }
        out
    }

    /// Is `id` a body-rewriting rule (`$replace`, `$jsonprune`, `$xmlprune`, `$hls`)?
    pub fn is_body_rule(&self, id: RuleId) -> bool {
        self.rules.get(id as usize).is_some_and(|r| {
            matches!(
                r.action,
                Action::Replace(_) | Action::JsonPrune(_) | Action::XmlPrune(_) | Action::Hls(_)
            )
        })
    }

    /// uBO judges `$inline-script` on the frame itself, never on the page that embeds it (its
    /// `fctxt2.setDocOriginFromURL(fctxt.url)`, uBlock-issues #422): for a sub-frame the rules
    /// and exceptions of that type are looked up again as for a top-level document. `lookup`
    /// finds the ids that match a context.
    fn rehome_inline_script(
        &self,
        req: &RequestInfo<'_>,
        ids: &mut Vec<u32>,
        lookup: impl FnOnce(&Ctx<'_>) -> Vec<u32>,
    ) {
        if req.resource_type != ResourceType::Subdocument || self.present & target::INLINE == 0 {
            return;
        }
        let own = std::cell::OnceCell::new();
        let top = RequestInfo {
            resource_type: ResourceType::Document,
            source_url: None,
            third_party: None,
            ..*req
        };
        let Some(ctx) = Ctx::new(&top, &own) else {
            return;
        };
        ids.retain(|&i| !inline_script_rule(&self.rules[i as usize]));
        ids.extend(
            lookup(&ctx)
                .into_iter()
                .filter(|&i| inline_script_rule(&self.rules[i as usize])),
        );
        ids.sort_unstable();
        ids.dedup();
    }

    /// Everything to do to a response. Compute once per response.
    pub fn response_plan<'a>(
        &'a self,
        req: &RequestInfo<'_>,
        resp: &ResponseInfo<'_>,
    ) -> ResponsePlan<'a> {
        let mut plan = ResponsePlan::default();
        if !self.has_response_rules() {
            return plan;
        }
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(req, &own) else {
            return plan;
        };
        let mime_raw = resp
            .content_type()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let is_doc = matches!(
            req.resource_type,
            ResourceType::Document | ResourceType::Subdocument
        );
        let is_html = is_doc
            && (mime_raw.eq_ignore_ascii_case("text/html")
                || mime_raw.eq_ignore_ascii_case("application/xhtml+xml"));
        let mut ids =
            self.net_ids_named(&self.resp, &ctx, |f| response_cookie_names(resp.headers, f));
        self.rehome_inline_script(req, &mut ids, |c| self.net_ids_named(&self.resp, c, |_| {}));
        plan.disabled = ids
            .iter()
            .map(|&i| &self.rules[i as usize])
            .filter(|r| r.exception && r.value.is_empty())
            .filter(|r| matches!(r.action, Action::Disable { .. }))
            .fold(0, |m, r| m | r.target_mask());
        plan.userscripts_off = userscripts_off(&self.rules, &ids);
        if is_html {
            let pq = crate::util::path_and_query(ctx.url);
            ids.extend(self.dom_ids(ctx.url, &ctx.host, &pq));
        }
        if ids.is_empty() {
            return plan;
        }
        let mime = mime_raw.to_ascii_lowercase();
        let mut live = self.survivors(&ids, target::ALL, Some((resp.headers, &ctx)));
        if plan.disabled & target::GENERICHIDE != 0 {
            live.retain(|&i| !self.rules[i as usize].is_generic_cosmetic());
        }
        let clen = resp.content_length();
        let mut set_cookies: Vec<&CookieSpec> = Vec::new();
        let mut set_cookie_ids: Vec<u32> = Vec::new();
        let (mut perm_restrict, mut perm_trusted): (Vec<&str>, Vec<&str>) =
            (Vec::new(), Vec::new());
        let mut referrer: Option<(bool, String, bool)> = None;
        for id in live {
            let r = &self.rules[id as usize];
            let mut used = true;
            match &r.action {
                Action::Header(h) => {
                    if h.matches_with(resp.headers, &mut crate::re::lock(ctx.budget())) {
                        plan.block.get_or_insert(id);
                    } else {
                        used = false
                    }
                }
                Action::RemoveHeader {
                    name,
                    request: false,
                } => plan.header_edits.push(HeaderEdit::Remove(name.clone())),
                Action::Cookie(c) => {
                    set_cookies.push(c);
                    set_cookie_ids.push(id);
                }
                Action::Permissions(v) if is_doc => {
                    if r.trusted && !crate::permissions::is_restrictive(v) {
                        perm_trusted.push(v)
                    } else {
                        perm_restrict.push(v)
                    }
                }
                Action::Replace(s)
                    if is_textual_content_type(&mime)
                        && fits(clen, crate::replace::MAX_REPLACE_BYTES) =>
                {
                    plan.body.push(BodyTransform::Replace(s))
                }
                Action::JsonPrune(s)
                    if mime.contains("json") && fits(clen, crate::jsonprune::MAX_JSON_BYTES) =>
                {
                    match plan.body.iter_mut().find_map(|t| {
                        if let BodyTransform::JsonPrune(v) = t {
                            Some(v)
                        } else {
                            None
                        }
                    }) {
                        Some(v) => v.push(s),
                        None => plan.body.push(BodyTransform::JsonPrune(vec![s])),
                    }
                }
                Action::XmlPrune(s)
                    if mime.contains("xml") && fits(clen, crate::xmlprune::MAX_XML_BYTES) =>
                {
                    match plan.body.iter_mut().find_map(|t| {
                        if let BodyTransform::XmlPrune(v) = t {
                            Some(v)
                        } else {
                            None
                        }
                    }) {
                        Some(v) => v.push(s),
                        None => plan.body.push(BodyTransform::XmlPrune(vec![s])),
                    }
                }
                Action::Hls(s)
                    if mime.contains("mpegurl") && fits(clen, crate::hls::MAX_HLS_BYTES) =>
                {
                    match plan.body.iter_mut().find_map(|t| {
                        if let BodyTransform::Hls(v) = t {
                            Some(v)
                        } else {
                            None
                        }
                    }) {
                        Some(v) => v.push(s),
                        None => plan.body.push(BodyTransform::Hls(vec![s])),
                    }
                }
                Action::HtmlRemove(h) => plan.html_removals.push(h),
                Action::Inject(i) => {
                    if matches!(i, Injection::ProceduralCss { .. })
                        && !r.is_generic_cosmetic()
                        && !plan.site_procedural.contains(&i)
                    {
                        plan.site_procedural.push(i);
                    }
                    if !plan.injections.contains(&i) {
                        plan.injections.push(i)
                    }
                }
                Action::Csp(_) | Action::Inline { .. } | Action::ReferrerPolicy(_) if is_doc => {
                    used = crate::index::collect_header_policy(r, &mut plan, &mut referrer)
                }
                _ => used = false,
            }
            if used {
                plan.matched.push(id);
            }
        }
        if let Some((_, v, tighten)) = referrer {
            crate::index::finish_referrer(&mut plan, resp.headers.iter(), v, tighten);
        }
        if !perm_restrict.is_empty() || !perm_trusted.is_empty() {
            let site: Vec<&str> = resp
                .headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("permissions-policy"))
                .map(|(_, v)| *v)
                .collect();
            plan.header_edits.push(HeaderEdit::SetAll(
                "permissions-policy".into(),
                vec![crate::permissions::merge(
                    &site,
                    &perm_restrict,
                    &perm_trusted,
                )],
            ));
        }
        if !set_cookies.is_empty() {
            let old: Vec<&str> = resp
                .headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
                .map(|(_, v)| *v)
                .collect();
            let mut changed = false;
            let mut new: Vec<String> = Vec::with_capacity(old.len());
            for (index, line) in old.into_iter().enumerate() {
                let ap = apply_set_cookie_traced_with(
                    line,
                    &set_cookies,
                    &mut crate::re::lock(ctx.budget()),
                );
                let id = |i: usize| set_cookie_ids[i];
                let touch = |stripped| {
                    let max_age = ap.max_age.map(|(m, i)| (m, id(i)));
                    let same_site = ap.same_site.map(|(s, i)| (s, id(i)));
                    let rule = ap
                        .by
                        .map(id)
                        .or(max_age.map(|x| x.1))
                        .or(same_site.map(|x| x.1))?;
                    Some(crate::types::CookieTouch {
                        index,
                        stripped,
                        rule,
                        max_age,
                        same_site,
                    })
                };
                match ap.action {
                    SetCookie::Keep => new.push(line.to_string()),
                    SetCookie::Remove => {
                        changed = true;
                        plan.cookie_touches.extend(touch(true));
                    }
                    SetCookie::Replace(s) => {
                        changed = true;
                        plan.cookie_touches.extend(touch(false));
                        new.push(s)
                    }
                }
            }
            if changed {
                plan.header_edits
                    .push(HeaderEdit::SetAll("set-cookie".into(), new));
            }
        }
        plan.requires_decoded_body = !plan.body.is_empty() && resp.is_encoded();
        plan
    }

    /// Test hook: ids matching a request, via the index or by scanning every rule. Both must agree.
    #[doc(hidden)]
    pub fn debug_net_matches(
        &self,
        req: &RequestInfo<'_>,
        response_stage: bool,
        indexed: bool,
    ) -> Vec<RuleId> {
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(req, &own) else {
            return vec![];
        };
        let (idx, bit) = if response_stage {
            (&self.resp, crate::parse::STAGE_RESP)
        } else {
            (&self.req, crate::parse::STAGE_REQ)
        };
        if indexed {
            return self.net_ids_named(idx, &ctx, |f| idx.cookie.keys().for_each(|k| f(k)));
        }
        (0..self.rules.len() as u32)
            .filter(|&i| {
                let r = &self.rules[i as usize];
                r.stage & bit != 0
                    && r.net
                        .as_ref()
                        .is_some_and(|n| ctx.kind_ok(r, n) && ctx.matches(n))
            })
            .collect()
    }

    /// Test hook: cosmetic-rule ids matching a page host, indexed or by scan.
    #[doc(hidden)]
    pub fn debug_dom_matches(&self, host: &str, indexed: bool) -> Vec<RuleId> {
        self.debug_dom_matches_at(host, "/", indexed)
    }

    /// Like [`Self::debug_dom_matches`] for a document whose path plus query is `pq`.
    #[doc(hidden)]
    pub fn debug_dom_matches_at(&self, host: &str, pq: &str, indexed: bool) -> Vec<RuleId> {
        self.debug_dom_matches_url(&format!("https://{host}{pq}"), indexed)
    }

    /// Like [`Self::debug_dom_matches`] for the document at `url`.
    #[doc(hidden)]
    pub fn debug_dom_matches_url(&self, url: &str, indexed: bool) -> Vec<RuleId> {
        let Some(hr) = host_range(url) else {
            return Vec::new();
        };
        let host = url[hr.0..hr.1].to_ascii_lowercase();
        let pq = crate::util::path_and_query(url);
        if indexed {
            return self.dom_ids(url, &host, &pq);
        }
        (0..self.rules.len() as u32)
            .filter(|&i| self.rules[i as usize].applies_to_page(url, &host, &pq))
            .collect()
    }
}

/// The userscripts the `$extension` exceptions among `ids` switch off.
pub(crate) fn userscripts_off(
    rules: &[ParsedRule],
    ids: &[u32],
) -> crate::extension::UserscriptOff {
    let mut off = crate::extension::UserscriptOff::default();
    for &i in ids {
        let r = &rules[i as usize];
        if r.exception
            && matches!(&r.action, Action::Disable { mask } if mask & target::USERSCRIPT != 0)
        {
            if let Ok(spec) = crate::extension::UserscriptSpec::parse(Some(&r.value)) {
                off.add(&spec);
            }
        }
    }
    off
}

/// Does the exception `e` cancel the rule `r`? Same kind of rule, the same value or none, and an
/// `$important` rule only to an `$important` exception or a document-level one.
fn cancels(e: &ParsedRule, r: &ParsedRule) -> bool {
    e.target_mask() & r.target_mask() != 0
        && (e.value.is_empty() || same_value(e, r))
        && (!r.important || e.important || document_level_for(e, r))
}

const HEADER_POLICY: u32 = target::CSP | target::INLINE | target::REFERRERPOLICY;

impl ExtIndex {
    /// Does this index hold a `$csp`, `$inline-*` or `$referrerpolicy` rule or exception?
    pub fn has_header_policy_rules(&self) -> bool {
        self.present & HEADER_POLICY != 0
    }

    /// The rules and exceptions about header policies that match a document or frame response.
    fn header_policy_rules(&self, req: &RequestInfo<'_>) -> Vec<&ParsedRule> {
        if self.present & HEADER_POLICY == 0 {
            return Vec::new();
        }
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(req, &own) else {
            return Vec::new();
        };
        let mut ids = self.net_ids_named(&self.resp, &ctx, |_| {});
        self.rehome_inline_script(req, &mut ids, |c| self.net_ids_named(&self.resp, c, |_| {}));
        ids.into_iter()
            .map(|i| &self.rules[i as usize])
            .filter(|r| r.target_mask() & HEADER_POLICY != 0)
            .collect()
    }
}

/// What `$csp`, `$inline-*` and `$referrerpolicy` rules ask of a document or frame response when
/// they come from several indexes that judge as one set (the lists' and a profile's own rules,
/// in that order): an exception of any layer cancels the rules of every layer, `$important` and
/// the document-level exceptions work across them as they do inside one index. Only the plan's
/// `csp`, `referrer_policy`, `referrer_tighten` and the `Referrer-Policy` edit are filled.
pub fn layered_header_plan(
    layers: &[&ExtIndex],
    req: &RequestInfo<'_>,
    resp: &ResponseInfo<'_>,
) -> ResponsePlan<'static> {
    let mut plan = ResponsePlan::default();
    if !matches!(
        req.resource_type,
        ResourceType::Document | ResourceType::Subdocument
    ) {
        return plan;
    }
    let all: Vec<&ParsedRule> = layers
        .iter()
        .flat_map(|l| l.header_policy_rules(req))
        .collect();
    let excs: Vec<&ParsedRule> = all.iter().copied().filter(|r| r.exception).collect();
    let mut referrer: Option<(bool, String, bool)> = None;
    for r in all.iter().filter(|r| !r.exception) {
        if !excs.iter().any(|e| cancels(e, r)) {
            collect_header_policy(r, &mut plan, &mut referrer);
        }
    }
    if let Some((_, v, tighten)) = referrer {
        finish_referrer(&mut plan, resp.headers.iter(), v, tighten);
    }
    plan
}

/// Does the exception `e` switch off the header policy `r` even though `r` is `$important`? A
/// document-level exception (`@@$document`, `@@$urlblock`) does: AdGuard's KB says it "disables
/// all the `$csp` rules" on the page, with no carve-out for `$important`, and uBO treats the
/// document exception as switching filtering off for the page (so no policy is sent). A plain
/// `@@$csp` / `@@$referrerpolicy` is not document-level and, as in uBO, never beats `$important`.
/// The engine-held `@@$document` clears the policies in the proxy, important or not, so both
/// holders agree.
pub(crate) fn document_level_for(e: &ParsedRule, r: &ParsedRule) -> bool {
    const HEADER: u32 = target::CSP | target::INLINE | target::REFERRERPOLICY;
    e.value.is_empty() && e.target_mask() & target::BLOCK != 0 && r.target_mask() & !HEADER == 0
}

/// A `$inline-script` rule or exception (told apart from `$inline-font` by its policy).
fn inline_script_rule(r: &ParsedRule) -> bool {
    r.target_mask() & target::INLINE != 0 && r.value.starts_with("script-src")
}

/// Record what a surviving `$csp`, `$inline-*` or `$referrerpolicy` rule asks of a document
/// response. `referrer` is the `$referrerpolicy` chosen so far: AdGuard applies one of several
/// matching rules and does not say which, so the first `$important` one wins, else the first in
/// list order. Returns whether the rule acted.
pub(crate) fn collect_header_policy(
    r: &ParsedRule,
    plan: &mut ResponsePlan<'_>,
    referrer: &mut Option<(bool, String, bool)>,
) -> bool {
    match &r.action {
        // One header per policy: the browser enforces the intersection of them all.
        Action::Csp(v) => {
            if !plan.csp.contains(v) {
                plan.csp.push(v.clone());
            }
        }
        Action::Inline { script, font } => {
            for (on, v) in [
                (*script, crate::parse::INLINE_SCRIPT_CSP),
                (*font, crate::parse::INLINE_FONT_CSP),
            ] {
                if on && !plan.csp.iter().any(|x| x == v) {
                    plan.csp.push(v.to_string());
                }
            }
        }
        Action::ReferrerPolicy(v) => match referrer {
            None => *referrer = Some((r.important, v.clone(), !r.trusted)),
            Some((false, _, _)) if r.important => *referrer = Some((true, v.clone(), !r.trusted)),
            _ => {}
        },
        _ => return false,
    }
    true
}

/// Set the plan's `$referrerpolicy` outcome. `tighten`: the rule's list is untrusted, so the
/// header keeps the stricter of the site's own policy and the rule's value (a trusted rule
/// replaces it). `plan.referrer_policy` stays the rule's own value, for `<meta name="referrer">`.
pub(crate) fn finish_referrer<'a>(
    plan: &mut ResponsePlan<'_>,
    headers: impl Iterator<Item = &'a (&'a str, &'a str)>,
    rule: String,
    tighten: bool,
) {
    let header = if tighten {
        let site = crate::referrer::effective(
            headers
                .filter(|(n, _)| n.eq_ignore_ascii_case("referrer-policy"))
                .map(|(_, v)| *v),
        );
        crate::referrer::stricter(site.as_deref(), &rule)
    } else {
        rule.clone()
    };
    plan.header_edits
        .push(HeaderEdit::SetAll("referrer-policy".into(), vec![header]));
    plan.referrer_policy = Some(rule);
    plan.referrer_tighten = tighten;
}

/// The names in the `Cookie` request headers of `headers`, as the cookie filters read them.
fn request_cookie_names(headers: &[(&str, &str)], f: &mut dyn FnMut(&str)) {
    for (n, v) in headers {
        if n.eq_ignore_ascii_case("cookie") {
            for pair in v.split(';').map(str::trim).filter(|c| !c.is_empty()) {
                f(pair.split_once('=').map_or(pair, |x| x.0).trim());
            }
        }
    }
}

/// The names in the `Set-Cookie` response headers of `headers`, as the cookie rules read them.
fn response_cookie_names(headers: &[(&str, &str)], f: &mut dyn FnMut(&str)) {
    for (n, v) in headers {
        if n.eq_ignore_ascii_case("set-cookie") {
            let first = v.split(';').next().unwrap_or("");
            f(first.split_once('=').map_or(first, |x| x.0).trim());
        }
    }
}

fn fits(len: Option<u64>, cap: usize) -> bool {
    len.is_none_or(|l| l <= cap as u64)
}

/// `$urltransform`: rewrite path+query only (uBO "urltransform="); the result must stay an
/// absolute path on the same origin and contain no control characters or whitespace.
fn transform_url(url: &str, spec: &crate::replace::ReplaceSpec) -> Option<String> {
    let (_, e) = host_range(url)?;
    let rest_start = url[e..].find(['/', '?', '#']).map_or(url.len(), |p| e + p);
    let (origin, rest) = url.split_at(rest_start);
    let rest = if rest.is_empty() { "/" } else { rest };
    let new = spec.apply_str(rest);
    if new == rest
        || !new.starts_with('/')
        || new.starts_with("//")
        || new.bytes().any(|c| c <= b' ' || c == 0x7f)
    {
        return None;
    }
    Some(format!("{origin}{new}"))
}
