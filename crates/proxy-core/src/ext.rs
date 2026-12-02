//! Extended (uBO / AdGuard) rules on the wire.
//!
//! The index lives in the engine's [`filter_engine::Generation`] (built and swapped with the
//! engine, so a request never pairs an engine from one build with ext rules from another).
//!
//! # Precedence against the network engine
//!
//! * An engine **block** is final: the ext index is not consulted (nothing is sent upstream).
//! * An engine **exception** (`@@||host^`) suppresses ext *blocks* (`request_decision`'s
//!   `engine_exception`), but does *not* switch the other ext behaviours off. Like uBO and AdGuard,
//!   every modifier-based behaviour (`$replace`, `$removeheader`, `$cookie`, `$denyallow`,
//!   `$urltransform`, HTML filters, ...) is disabled only by an exception that names that
//!   modifier (`@@||host^$replace`), or by a bare ext exception that carries no value; those
//!   pairings are resolved inside the index (see `ext_rules::ExtIndex`), where `$important`
//!   wins over a plain exception.
//! * The engine's `$removeparam` rewrite is applied first, then `$urltransform` sees the
//!   rewritten URL.
//! * The master switch (`SharedEngine::is_enabled`) turns ext rules off with the engine.
//!
//! # Behaviours the proxy enforces for the index's matchers
//!
//! (uBlock Origin wiki, "Static filter syntax": `redirect` / `redirect-rule`, `urlskip`,
//! `ipaddress`, `cname`, `generichide`.)
//!
//! * `$redirect` / `$redirect-rule`: the named resource is served exactly as the engine's own
//!   `$redirect` (same table, `SharedEngine::redirect_uri`); a missing resource leaves a plain
//!   block with one warning. `redirect` blocks by itself, `redirect-rule` only answers a request
//!   something else (the engine or an ext rule) blocks; the highest `:priority` wins.
//! * `$urlskip`: only for top-level GET / HEAD navigations, and only from a *trusted* list (uBO:
//!   "Can only be used in a trusted-source origin"; the rule is otherwise an open redirect on the
//!   user's behalf). The destination must be an absolute http(s) URL; chained skips are followed
//!   here (at most [`MAX_SKIPS`], never revisiting a URL) so the browser gets one 307 and no loop
//!   can form. A blocked navigation is skipped only by a `-blocked` rule.
//! * `$ipaddress`: judged on the address the request's connection really uses (fresh or pooled),
//!   before anything is sent, through a connect gate in the vendored client; plain requests and
//!   WebSocket handshakes alike. A connection through an upstream proxy (HTTP, CONNECT tunnel or
//!   SOCKS) is never judged, whatever the rule: its address is the proxy's, and the gate itself
//!   skips it, so a request armed just before the proxy is switched on cannot be judged on the
//!   proxy's address either. Such rules report `not_enforced` while a proxy is set (see
//!   `ext_rules::set_origin_ip_unknown`). Argus never speaks HTTP/3 upstream (the client has no
//!   QUIC transport, and `Alt-Svc` is stripped so browsers stay on TCP), so there is no QUIC
//!   path to gate.
//! * `$network` (AdGuard KB "$network"): an IP, `IP:port` or `/regex/` judged on the connection's
//!   real endpoint. A block drops the connection: before the 200 of a CONNECT / SOCKS reply (the
//!   host is resolved through the destination policy), on a transparent connection's original
//!   destination, on the address a tunnel dialled, and through the same connect gate as
//!   `$ipaddress` for every upstream connection of a decrypted or plain request and WebSocket
//!   handshake. An `@@` exception ("bypass data") tunnels the connection without decrypting it
//!   (plain HTTP to it is forwarded unfiltered like a `full` bypass); only a trusted list may
//!   carry one. The tunnel resolves the name, judges that address and dials exactly it (an
//!   address the exception does not cover is refused); plain HTTP resolves once, judges, and is
//!   sent to that address. With an upstream proxy set
//!   the endpoint is the proxy's, so nothing is judged and the rules report `not_enforced`.
//! * `top=` (uBO): the rule sees the tab's top page: a navigation is its own, a request of the top
//!   document is judged by its `Referer`, a frame's requests by the page that framed it (the
//!   `PageTracker` map the `$genericblock` support keeps; it is kept, and looked up, only while
//!   the profile has a `$genericblock` exception or a `top=` rule). An unknown top is uBO's empty
//!   `$topHostname`.
//! * `requestheader=` (uBO): judged on the browser's request headers before the request goes
//!   upstream; the headers are collected only while such a rule (or `$cookie`, request
//!   `$removeheader`) exists. WebSocket handshakes are judged by the extended blocks (`top=` by
//!   the `Origin`, `requestheader=` by the handshake's headers); `$redirect`, `$removeparam`,
//!   `$urltransform`, `$cookie` and request `$removeheader` do not apply to them.
//! * A profile's own rules (the overlay) get an index of their own (`index_overlay`), judged
//!   together with the lists' as two layers (`ExtGens`, `ext_rules::ExtLayers`): every kind above,
//!   and every response and page kind below, applies to them as it does to a list's rule. Own rules
//!   override the lists, as the network engine's overlay does: an own exception cancels a list rule
//!   (even `$important`), a list's exception never cancels an own rule, and an own `$badfilter`
//!   switches off the list rules it names. A response is judged by the builds its request was
//!   (`ExtGens::response_layers`); the own layer joins a side only when its index can act on it
//!   (`ExtIndex::acts_on_requests` / `acts_on_responses`, decided once when the index is built).
//! * `$cname`: judged on the canonical name the resolver already returned for the dial (no extra
//!   lookup), only while CNAME uncloaking is on; `@@...$cname` exempts the request even from the
//!   network engine's block of the uncloaked name.
//! * `$generichide`: the engine's generic hides (and the class / id observer) are switched off
//!   for the page.
//! * `$genericblock` (AdGuard; uBO does not know it): on a page a `$genericblock` exception covers
//!   (a request's own URL for a navigation, else the page that issued it; `$domain=` is judged
//!   against that page), the generic blocking rules (no permitted `$domain=`; `~domain` alone
//!   still counts as generic) are left out: the request is judged again by the build's second
//!   engine, which has every other rule (see `filter_engine::SharedEngine::check_gen_deferred_gb_q`),
//!   and the index leaves out its own generic `Block` rules (`RequestInfo::generic_block_off`).
//!   As in AdGuard's `MatchingResult`, only the basic blocking slot is affected: `$important`
//!   blocks, `$redirect` / `$redirect-rule`, `$csp`, `$removeparam`, `$header`, `$popup`, the
//!   exceptions and every modifier edit keep applying. The IP-range pre-check list is not a filter
//!   rule and stays on. The exception may come from the lists, the custom rules or the profile's
//!   own rules; it switches the generic rules of both engines off.

use crate::request_type::RequestType;
use crate::rewrite::{
    ElementFilter, HeaderEdit as RwEdit, ResponseInfo, ResponseTransforms, TransformSource,
};
use ext_rules::{
    Excepted, ExtIndex, ExtLayers, HeaderEdit, RequestDecision, RequestInfo, ResourceType, RuleId,
};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use std::sync::Arc;

/// Map the proxy's request type to the ext-rule one.
pub fn resource_type(t: RequestType) -> ResourceType {
    match t {
        RequestType::Document => ResourceType::Document,
        RequestType::Subdocument => ResourceType::Subdocument,
        RequestType::Script => ResourceType::Script,
        RequestType::Stylesheet => ResourceType::Stylesheet,
        RequestType::Image => ResourceType::Image,
        RequestType::Font => ResourceType::Font,
        RequestType::Media => ResourceType::Media,
        RequestType::Xhr => ResourceType::Xhr,
        RequestType::Websocket => ResourceType::WebSocket,
        RequestType::Ping => ResourceType::Ping,
        RequestType::Object => ResourceType::Object,
        RequestType::Other => ResourceType::Other,
    }
}

/// The URL as rules see it: the default port of the scheme is dropped (`https://a.test:443/x` ->
/// `https://a.test/x`), because patterns like `||example.com/path` are written against that form
/// and the engines match them literally. Other ports stay: like uBO, `||example.com/path` does
/// not match `https://example.com:8443/path` (`||example.com^` does).
pub fn rule_url(url: &str) -> std::borrow::Cow<'_, str> {
    for (scheme, port) in [
        ("https://", ":443"),
        ("http://", ":80"),
        ("wss://", ":443"),
        ("ws://", ":80"),
    ] {
        if let Some(rest) = url.strip_prefix(scheme) {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            if let Some(host) = rest[..end].strip_suffix(port) {
                return std::borrow::Cow::Owned(format!("{scheme}{host}{}", &rest[end..]));
            }
        }
    }
    std::borrow::Cow::Borrowed(url)
}

/// What the proxy knows beyond the request itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct DecisionCtx<'a> {
    /// The network engine answered with an `@@` exception (and whose): ext blocks it outranks are
    /// suppressed.
    pub engine_exception: Excepted,
    /// The request is a popup navigation; the opener's URL (`""`: unknown).
    pub popup: Option<&'a str>,
    /// Cookie provenance wants the names of cookies `$cookie` rules remove from the request
    /// (the setting is on and the connection is bound to an extension session).
    pub cookie_drops: bool,
    /// The request's allowance of regex work, shared by every ext evaluation of it (see
    /// [`ext_rules::RequestInfo::budget`]); `None`: this call gets its own.
    pub budget: Option<&'a ext_rules::SharedBudget>,
    /// A `$genericblock` exception covers the page that issued the request (and how far it
    /// reaches): the index leaves its generic `Block` rules out.
    pub generic_block_off: Option<filter_engine::GenericOff>,
    /// A page-level `$urlblock` / `$document` exception covers the page that issued the request:
    /// the blocks, redirects, `$removeparam` and `$urltransform` rules it reaches do not apply,
    /// `$important` ones included.
    pub page_off: ext_rules::PageOff,
    /// The tab's top pages the request may belong to, when the proxy resolved them (only needed
    /// while the index has `top=` rules); a navigation is its own top page. Several when the
    /// request is a shared frame's and the proxy cannot tell its tabs apart: it is judged under
    /// each (see [`ExtLayers::request_decision_tops`]). Empty: none is known (never the page's
    /// own URL in its place).
    pub tops: &'a [&'a str],
}

/// The extended-rule indexes one request and its response are judged by: the lists' generation
/// and, when the profile's own rules hold something that acts on requests or responses, the
/// overlay's. Both come from the same profile snapshot, so a request never mixes two builds, and
/// its response is judged by the builds its request was.
///
/// Without own extended rules (or with own rules the side being judged cannot act on) the view of
/// that side is a single index, and nothing is allocated or looked up twice. Which sides the own
/// index acts on is decided when it is built (`ExtIndex::acts_on_requests` / `acts_on_responses`).
#[derive(Clone)]
pub struct ExtGens {
    pub base: Arc<filter_engine::Generation>,
    own: Option<Arc<filter_engine::Generation>>,
    /// The own index acts on requests / on responses.
    own_req: bool,
    own_resp: bool,
    /// The request's final network verdict came from the own engine (it was the one that matched).
    own_verdict: bool,
    /// The client's browser variant (see `filter_engine::variant`; 0: unknown).
    variant: u8,
}

impl ExtGens {
    pub fn new(
        base: Arc<filter_engine::Generation>,
        own: Option<Arc<filter_engine::Generation>>,
        own_verdict: bool,
    ) -> Self {
        let flags = own
            .as_ref()
            .and_then(|g| g.aux::<ExtIndex>())
            .map(|i| (i.acts_on_requests(), i.acts_on_responses()));
        let (own_req, own_resp) = flags.unwrap_or((false, false));
        Self {
            base,
            own: own.filter(|_| own_req || own_resp),
            own_req,
            own_resp,
            own_verdict,
            variant: 0,
        }
    }

    /// The same snapshot for a client of browser `variant`: every layer view it gives judges the
    /// client's requests with it.
    #[must_use]
    pub fn with_variant(mut self, variant: u8) -> Self {
        self.variant = variant;
        self
    }

    fn own_index(&self) -> Option<&ExtIndex> {
        self.own.as_ref().and_then(|g| g.aux::<ExtIndex>())
    }

    /// The lists' index and the own one, as one set, for judging a request.
    pub fn layers(&self) -> ExtLayers<'_> {
        ExtLayers::pair(
            self.base.aux::<ExtIndex>(),
            self.own_index().filter(|_| self.own_req),
        )
        .with_variant(self.variant)
    }

    /// The own index alone (when it acts on requests), for what only the own layer's exceptions
    /// decide.
    pub fn own_layers(&self) -> ExtLayers<'_> {
        ExtLayers::pair(None, self.own_index().filter(|_| self.own_req)).with_variant(self.variant)
    }

    /// The lists' index alone.
    pub fn lists_layers(&self) -> ExtLayers<'_> {
        ExtLayers::pair(self.base.aux::<ExtIndex>(), None).with_variant(self.variant)
    }

    /// The same for judging a response (and the page it carries).
    pub fn response_layers(&self) -> ExtLayers<'_> {
        ExtLayers::pair(
            self.base.aux::<ExtIndex>(),
            self.own_index().filter(|_| self.own_resp),
        )
        .with_variant(self.variant)
    }

    /// Whose `@@` exception `verdict` holds, if any.
    pub fn excepted(&self, verdict: &filter_engine::MatchResult) -> Excepted {
        match (verdict.exception_rule.is_some(), self.own_verdict) {
            (false, _) => Excepted::No,
            (true, false) => Excepted::Base,
            (true, true) => Excepted::Own,
        }
    }

    /// Did the own engine give the final network verdict?
    pub fn own_verdict(&self) -> bool {
        self.own_verdict
    }
}

/// Request-side verdict from the ext index. `None` (without building anything) when the index
/// has no request rules; request headers are only collected when a rule reads them.
pub fn request_decision(
    idx: ExtLayers<'_>,
    url: &str,
    method: &str,
    source: &str,
    rtype: RequestType,
    headers: &HeaderMap,
    ctx: DecisionCtx<'_>,
) -> Option<RequestDecision> {
    let DecisionCtx {
        engine_exception,
        popup,
        cookie_drops,
        budget,
        generic_block_off,
        page_off,
        tops,
    } = ctx;
    if !idx.has_request_rules() {
        return None;
    }
    let pairs: Vec<(&str, &str)> = if idx.needs_request_headers() {
        headers
            .iter()
            .filter_map(|(n, v)| Some((n.as_str(), v.to_str().ok()?)))
            .collect()
    } else {
        Vec::new()
    };
    let url = rule_url(url);
    let mut info = RequestInfo::new(&url, method, resource_type(rtype));
    info.source_url = (rtype != RequestType::Document && !source.is_empty()).then_some(source);
    if let Some(opener) = popup {
        // A popup navigation: `$popup` rules match, and `$domain` / `$third-party` are judged
        // against the opener.
        info.opened_as_popup = true;
        if !opener.is_empty() {
            info.source_url = Some(opener);
        }
    }
    info.headers = &pairs;
    info.want_cookie_drops = cookie_drops;
    info.budget = budget;
    info.generic_block_off = generic_block_off;
    info.page_off = page_off;
    info.top_url = (rtype == RequestType::Document).then_some(&*url);
    let tops: &[&str] = if rtype == RequestType::Document {
        &[]
    } else {
        tops
    };
    // The network engine's `@@` exception wins over an ext block or `$redirect` it outranks (as
    // uBO does for `$denyallow`, `$to`, `$method`); modifier edits are paired with their own
    // exceptions in the index.
    let d = idx.request_decision_tops(&info, tops, engine_exception);
    (!d.is_noop()).then_some(d)
}

/// Give a profile's own rules (the overlay engine) an index of their extended rules, so they apply
/// like a list's do: the request side as the lists' rules (see the module docs), header policies on
/// responses. Nothing is built when the rules hold no extended rule. Called before the overlay is
/// published to any reader.
pub fn index_overlay(overlay: &filter_engine::SharedEngine) {
    let rules = overlay.ext_rules();
    if !rules.is_empty() {
        overlay.set_aux(Some(Arc::new(ExtIndex::build(&rules))));
    }
}

/// Which tab a `popcheck` is about (see `docs/USERSCRIPT-PROTOCOL.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PopKind {
    /// A new tab the page opened: the rule's pattern is matched against the new tab's URL and
    /// `$domain` / `$third-party` against the opener's.
    Popup,
    /// The page navigated itself to an ad and left the content in the new tab: the roles are
    /// swapped, the pattern is matched against the opener's new URL and `$domain` /
    /// `$third-party` against the new tab's.
    Popunder,
}

impl PopKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Popup => "popup",
            Self::Popunder => "popunder",
        }
    }
}

fn pop_info<'a>(kind: PopKind, target: &'a str, opener: &'a str) -> RequestInfo<'a> {
    let mut info = match kind {
        PopKind::Popup => RequestInfo::new(target, "GET", ResourceType::Document),
        PopKind::Popunder => RequestInfo::new(opener, "GET", ResourceType::Document),
    };
    info.popup_check = true;
    match kind {
        PopKind::Popup => {
            info.source_url = Some(opener);
            info.opened_as_popup = true;
        }
        PopKind::Popunder => {
            info.source_url = Some(target);
            info.popunder = true;
        }
    }
    info
}

/// The rule that blocks a pop-up or pop-under (`None`: nothing does, or an exception wins). Only
/// `$popup` rules answer a pop-up and only `$popunder` rules a pop-under; `$important`, exceptions
/// and the layers work as for any request. `exc`: the network engines' `@@` exception, if any.
pub fn pop_verdict(
    idx: ExtLayers<'_>,
    kind: PopKind,
    target: &str,
    opener: &str,
    exc: Excepted,
) -> Option<ext_rules::RuleId> {
    if !idx.has_request_rules() {
        return None;
    }
    idx.request_decision(&pop_info(kind, target, opener), exc)
        .block
}

/// The redirect resource that answers a request judged blocked, with the rule that named it:
/// `$redirect` and (because the request is blocked) `$redirect-rule`, the higher priority first
/// and `$redirect` on a tie. `blocked` says something else blocks the request; without it only a
/// `$redirect` rule can apply (it blocks by itself; `$redirect-rule` never does).
pub fn best_redirect(
    idx: ExtLayers<'_>,
    d: &RequestDecision,
    blocked: bool,
) -> Option<(String, RuleId)> {
    let prio = |id: RuleId| match idx.rule(id).map(|r| &r.action) {
        Some(ext_rules::Action::Redirect { priority, .. }) => *priority,
        _ => 0,
    };
    // A tie goes to the own layer, as inside the index.
    let own = ExtLayers::is_own;
    let rule_redirect = if blocked {
        d.redirect_rule.as_ref()
    } else {
        None
    };
    match (&d.redirect, rule_redirect) {
        (Some(a), Some(b)) => Some(
            if prio(b.1) > prio(a.1) || (prio(b.1) == prio(a.1) && own(b.1) && !own(a.1)) {
                b.clone()
            } else {
                a.clone()
            },
        ),
        (Some(a), None) => Some(a.clone()),
        (None, Some(b)) => Some(b.clone()),
        (None, None) => None,
    }
}

/// How many `$urlskip` hops are followed internally before giving up.
const MAX_SKIPS: usize = 8;

/// The final destination of a navigation to `url` that `$urlskip` rules skip, with the rule of
/// the first hop. `blocked`: something else blocks the request (only `-blocked` rules apply to the
/// first hop). Skips chain (a destination may itself be a redirector) and are followed here, so
/// the browser gets one redirect: a chain longer than [`MAX_SKIPS`], one that revisits a URL, or a
/// destination that is not a valid absolute `http(s)` URL yields no skip at all (the page loads
/// as it would without the rule), so no sequence of rules can loop.
pub fn skip_target(
    idx: ExtLayers<'_>,
    url: &str,
    method: &str,
    blocked: bool,
    budget: Option<&ext_rules::SharedBudget>,
) -> Option<(String, RuleId)> {
    let hop = |u: &str, blocked: bool| {
        let u = rule_url(u);
        let mut info = RequestInfo::new(&u, method, ResourceType::Document);
        info.budget = budget;
        idx.urlskip_target(&info, blocked)
    };
    let (mut cur, id) = hop(url, blocked)?;
    let mut seen = vec![url.to_string()];
    for _ in 0..MAX_SKIPS {
        let valid = url::Url::parse(&cur)
            .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some());
        if !valid || seen.contains(&cur) {
            return None;
        }
        seen.push(cur.clone());
        match hop(&cur, false) {
            None => return Some((cur, id)),
            Some((next, _)) => cur = next,
        }
    }
    None
}

/// `$cname` verdict for `url` whose host resolves to `cname` (see [`ExtIndex::cname_decision`]).
pub fn cname_decision(
    idx: ExtLayers<'_>,
    url: &str,
    method: &str,
    source: &str,
    rtype: RequestType,
    cname: &str,
    budget: Option<&ext_rules::SharedBudget>,
) -> ext_rules::CnameDecision {
    if !idx.has_cname_rules() {
        return Default::default();
    }
    let url = rule_url(url);
    let mut info = RequestInfo::new(&url, method, resource_type(rtype));
    info.source_url = (rtype != RequestType::Document && !source.is_empty()).then_some(source);
    info.budget = budget;
    idx.cname_decision(&info, cname)
}

/// What the connect-time `$ipaddress` check needs, owned so it can outlive the request borrow.
pub struct IpCheck {
    pub gens: ExtGens,
    pub url: String,
    pub method: String,
    pub source: String,
    pub rtype: RequestType,
    /// The network engine's `@@` exception matched the request (and whose): ext blocks it
    /// outranks are suppressed.
    pub exception: Excepted,
    /// Is an `$ipaddress` block of this request lifted by a page-level `$urlblock` / `$document`
    /// exception of the page that made it? Asked (with `true` when the block is the own layer's)
    /// only when such a rule blocks the connection; `$network` rules judge the endpoint alone,
    /// whatever page asks, and are not lifted.
    page_lift: Option<IpLift>,
}

/// See [`IpCheck::page_lift`]: `own_only` says the block that is to be lifted is an own rule.
pub type IpLift = Arc<dyn Fn(bool) -> bool + Send + Sync>;

impl IpCheck {
    /// Arm a check when a live `$ipaddress` rule can apply to this request at all; `None` (and
    /// nothing allocated) otherwise. `lift` makes the page-level lookup of the request; it is
    /// called only when an `$ipaddress` rule can apply.
    #[allow(clippy::too_many_arguments)]
    pub fn arm(
        gens: &ExtGens,
        url: &str,
        method: &str,
        source: &str,
        rtype: RequestType,
        exception: Excepted,
        lift: &dyn Fn() -> IpLift,
    ) -> Option<Self> {
        let idx = gens.layers();
        if !(idx.has_ip_rules() || idx.has_network_rules()) {
            return None;
        }
        let u = rule_url(url);
        let mut info = RequestInfo::new(&u, method, resource_type(rtype));
        info.source_url = (rtype != RequestType::Document && !source.is_empty()).then_some(source);
        // `$network` rules judge the endpoint alone: any request can meet one.
        let ip_candidate = idx.ip_candidate(&info);
        (idx.has_network_rules() || ip_candidate).then(|| Self {
            gens: gens.clone(),
            url: url.to_string(),
            method: method.to_string(),
            source: source.to_string(),
            rtype,
            exception,
            page_lift: (ip_candidate && rtype != RequestType::Document).then(lift),
        })
    }

    /// The rule that blocks the request when it connects to `addr`: a `$network` block, unless a
    /// `$network` exception covers the endpoint (no filtering at all), then `$ipaddress`.
    pub fn verdict(&self, addr: std::net::SocketAddr) -> Option<RuleId> {
        let idx = self.gens.layers();
        if idx.has_network_rules() {
            match idx.network_decision(addr.ip(), addr.port()) {
                ext_rules::NetworkVerdict::Block(id) => return Some(id),
                ext_rules::NetworkVerdict::Bypass(_) => return None,
                ext_rules::NetworkVerdict::None => {}
            }
        }
        if !idx.has_ip_rules() {
            return None;
        }
        let ip = addr.ip();
        let u = rule_url(&self.url);
        let mut info = RequestInfo::new(&u, &self.method, resource_type(self.rtype));
        info.source_url = (self.rtype != RequestType::Document && !self.source.is_empty())
            .then_some(&*self.source);
        let id = idx.ip_decision(&info, ip, self.exception)?;
        match &self.page_lift {
            Some(lift) if lift(ExtLayers::is_own(id)) => None,
            _ => Some(id),
        }
    }
}

/// Re-admit parameters the engine's `$removeparam` dropped but an ext `@@$removeparam`
/// exception exempts. Returns `rewritten` untouched when no exception matches. `own_engine`: the
/// rewrite is the profile's own engine's, which only an own exception can undo; the lists'
/// engine's rewrite is undone by an exception of either layer.
#[allow(clippy::too_many_arguments)]
pub fn exempt_engine_rewrite(
    idx: ExtLayers<'_>,
    own_engine: bool,
    original: &str,
    rewritten: String,
    method: &str,
    source: &str,
    rtype: RequestType,
    budget: Option<&ext_rules::SharedBudget>,
) -> String {
    let orig = rule_url(original);
    let mut info = RequestInfo::new(&orig, method, resource_type(rtype));
    info.source_url = (rtype != RequestType::Document && !source.is_empty()).then_some(source);
    info.budget = budget;
    match idx.removeparam_exemption(&info, own_engine) {
        Some((all, names)) => ext_rules::restore_exempt(original, &rewritten, &names, all),
        None => rewritten,
    }
}

/// Stealth options a `$stealth` exception turns off for this request (0 without any).
pub fn stealth_off(
    idx: ExtLayers<'_>,
    url: &str,
    source: &str,
    rtype: RequestType,
    budget: Option<&ext_rules::SharedBudget>,
) -> u32 {
    let url = rule_url(url);
    let mut info = RequestInfo::new(&url, "GET", resource_type(rtype));
    info.source_url = (rtype != RequestType::Document && !source.is_empty()).then_some(source);
    info.budget = budget;
    idx.stealth_off(&info)
}

/// Apply ext header edits to a request's header map.
pub fn apply_request_edits(headers: &mut HeaderMap, edits: &[HeaderEdit]) {
    for e in edits {
        let Ok(name) = HeaderName::from_bytes(e.name().as_bytes()) else {
            continue;
        };
        match e {
            HeaderEdit::Remove(_) => {
                headers.remove(&name);
            }
            HeaderEdit::SetAll(_, vals) => {
                headers.remove(&name);
                for v in vals {
                    if let Ok(v) = HeaderValue::from_str(v) {
                        headers.append(name.clone(), v);
                    }
                }
            }
            HeaderEdit::Append(_, v) => {
                if let Ok(v) = HeaderValue::from_str(v) {
                    headers.append(name, v);
                }
            }
        }
    }
}

fn response_edits(edits: &[HeaderEdit], out: &mut Vec<RwEdit>) {
    for e in edits {
        let Ok(name) = HeaderName::from_bytes(e.name().as_bytes()) else {
            continue;
        };
        match e {
            HeaderEdit::Remove(_) => out.push(RwEdit::Remove(name)),
            HeaderEdit::SetAll(_, vals) => {
                out.push(RwEdit::Remove(name.clone()));
                for v in vals {
                    if let Ok(v) = HeaderValue::from_str(v) {
                        out.push(RwEdit::Append(name.clone(), v));
                    }
                }
            }
            HeaderEdit::Append(_, v) => {
                if let Ok(v) = HeaderValue::from_str(v) {
                    out.push(RwEdit::Append(name, v));
                }
            }
        }
    }
}

/// Body transform backed by the index: keeps owned rule ids and re-derives the borrowed
/// transforms on use. Each transform runs only when the body is within its own size cap.
struct ExtBody {
    /// The builds the response was judged by (the ids are theirs).
    gens: ExtGens,
    ids: Vec<RuleId>,
    cap: usize,
    /// The response's allowance, the one its plan and its HTML filters draw on too.
    budget: Arc<ext_rules::SharedBudget>,
}

impl crate::rewrite::BodyTransform for ExtBody {
    fn max_body_bytes(&self) -> usize {
        self.cap
    }
    fn applies_to(&self, _media_type: &str) -> bool {
        true // the plan already matched on the response's type
    }
    fn apply(&self, body: &[u8]) -> Option<Vec<u8>> {
        let idx = self.gens.response_layers();
        let mut cur: std::borrow::Cow<'_, [u8]> = std::borrow::Cow::Borrowed(body);
        let mut changed = false;
        // One allowance of regex work for the whole response: its plan, every body rule and
        // every HTML-filter text test draw on the same one.
        for t in idx.body_transforms_for(&self.ids) {
            if cur.len() > t.limit() {
                continue;
            }
            let applied = {
                let mut b = self.budget.lock().unwrap_or_else(|e| e.into_inner());
                t.apply_with(&cur, &mut b)
            };
            if let std::borrow::Cow::Owned(v) = applied {
                cur = std::borrow::Cow::Owned(v);
                changed = true;
            }
        }
        changed.then(|| cur.into_owned())
    }
}

/// Does the streaming rewriter decide this rule? Not when it needs ancestor, sibling or
/// whole-document context, or CSS `lol_html` cannot parse (`:has()`, `:is()`, sibling
/// combinators...): those take the parsed-document path instead of being silently dropped. The
/// answer was fixed when the rule was parsed.
fn streams(r: &ext_rules::HtmlRemoval) -> bool {
    !r.needs_document
}

/// The built-in [`TransformSource`]: turns [`ExtIndex::response_plan`] into pipeline work.
pub struct ExtTransformSource;

impl TransformSource for ExtTransformSource {
    fn transforms_for(&self, info: &ResponseInfo<'_>) -> Option<ResponseTransforms> {
        let gens = info.gens?;
        // The lists' rules and the profile's own, judged as one set (see `ExtLayers`).
        let idx = gens.response_layers();
        if !idx.has_response_rules() {
            return None;
        }
        let url = rule_url(info.url);
        let mut req = RequestInfo::new(&url, info.method, resource_type(info.request_type));
        req.source_url = (info.request_type != RequestType::Document
            && !info.source_url.is_empty())
        .then_some(info.source_url);
        req.top_url = (info.request_type == RequestType::Document).then_some(&*url);
        let tops: &[&str] = if info.request_type == RequestType::Document {
            &[]
        } else {
            info.top_urls
        };
        let headers: Vec<(&str, &str)> = info
            .response_headers
            .iter()
            .filter_map(|(n, v)| Some((n.as_str(), v.to_str().ok()?)))
            .collect();
        // The response's one allowance (a clock read and an allocation only if a rule uses it).
        let budget = ext_rules::SharedBudget::default();
        req.budget = Some(&budget);
        req.page_mask = info.page_mask;
        let resp = ext_rules::ResponseInfo {
            status: info.status.as_u16(),
            headers: &headers,
        };
        let plan = idx.response_plan_tops(&req, tops, &resp);
        if plan.is_noop() && plan.disabled == 0 && plan.userscripts_off.is_empty() {
            return None;
        }
        let mut t = ResponseTransforms {
            disabled: plan.disabled,
            disabled_own: plan.disabled_own,
            userscripts_off: plan.userscripts_off.clone(),
            block: plan.block.map(|id| {
                idx.rule(id)
                    .map_or_else(|| "$header".to_string(), |r| r.raw.clone())
            }),
            block_own: plan.block.is_some_and(ExtLayers::is_own),
            csp_own: plan.csp_own,
            referrer_own: plan.referrer_own,
            ..Default::default()
        };
        // The `$referrerpolicy` header is held apart, so an `@@$document` can cancel it alone.
        let (rp, other): (Vec<_>, Vec<_>) = plan.header_edits.iter().cloned().partition(
            |e| matches!(e, ext_rules::HeaderEdit::SetAll(n, _) if n == "referrer-policy"),
        );
        response_edits(&other, &mut t.header_edits);
        t.referrer_header = rp.iter().find_map(|e| match e {
            ext_rules::HeaderEdit::SetAll(_, v) => {
                v.first().and_then(|v| HeaderValue::from_str(v).ok())
            }
            _ => None,
        });
        t.csp = plan.csp.clone();
        t.referrer_policy = plan.referrer_policy.clone();
        t.referrer_tighten = plan.referrer_tighten;
        t.cookie_touches = plan
            .cookie_touches
            .iter()
            .filter_map(|c| {
                let src = |id| {
                    let r = idx.rule(id)?;
                    Some(crate::rewrite::CookieSource {
                        rule: r.raw.clone(),
                        list_id: (!r.list.is_empty()).then(|| r.list.clone()),
                    })
                };
                let main = src(c.rule)?;
                Some(crate::rewrite::CookieTouch {
                    index: c.index,
                    stripped: c.stripped,
                    max_age: c.max_age.and_then(|(m, id)| Some((m, src(id)?))),
                    same_site: c.same_site.and_then(|(s, id)| Some((s, src(id)?))),
                    rule: main.rule,
                    list_id: main.list_id,
                })
            })
            .collect();
        let budget = Arc::new(budget);
        if plan.needs_body() {
            let ids: Vec<RuleId> = plan
                .matched
                .iter()
                .copied()
                .filter(|&i| idx.is_body_rule(i))
                .collect();
            t.body = Some(Arc::new(ExtBody {
                gens: gens.clone(),
                ids,
                cap: plan.body_limit(),
                budget: budget.clone(),
            }));
        }
        // The same allowance serves every element of this response.
        let text_budget = budget;
        let dom_rules: Vec<ext_rules::HtmlRemoval> = plan
            .html_removals
            .iter()
            .filter(|r| !streams(r))
            .map(|r| (*r).clone())
            .collect();
        if !dom_rules.is_empty() {
            t.dom_filters = Some(crate::rewrite::DomFilters {
                rules: dom_rules,
                budget: text_budget.clone(),
            });
        }
        for r in plan.html_removals.iter().filter(|r| streams(r)) {
            if r.is_plain() {
                t.remove_selectors.push(r.css.clone());
            } else {
                let r2 = (*r).clone();
                let budget = text_budget.clone();
                t.element_filters.push(ElementFilter {
                    selector: r.css.clone(),
                    min_len: r.min_len,
                    max_len: r.max_len,
                    accept: Arc::new(move |s: &str| {
                        let mut b = budget.lock().unwrap_or_else(|e| e.into_inner());
                        b.allow_bytes(s.len());
                        r2.text_matches_with(s, &mut b)
                    }),
                });
            }
        }
        let own_from = plan.injections.len() - plan.injections_own;
        for (n, inj) in plan.injections.iter().enumerate() {
            let own = n >= own_from;
            match inj {
                ext_rules::Injection::ProceduralCss {
                    selector,
                    style,
                    media,
                } => {
                    let item = (selector.clone(), style.clone(), media.clone());
                    if plan.site_procedural.contains(inj) {
                        t.procedural_site.push(item.clone());
                    }
                    t.procedural.push(item);
                    t.procedural_own += own as usize;
                }
                ext_rules::Injection::Scriptlet {
                    name,
                    args,
                    trusted,
                } => {
                    t.scriptlets.push((name.clone(), args.clone(), *trusted));
                    t.scriptlets_own += own as usize;
                }
                other => {
                    if let Some(js) = other.script_body() {
                        t.scripts.push(js);
                        t.scripts_own += own as usize;
                    }
                }
            }
        }
        Some(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ext_rules::{ExtKind, ExtRule};

    fn idx(rules: &[&str]) -> ExtIndex {
        let rs: Vec<ExtRule> = rules
            .iter()
            .map(|r| {
                let mut x = ExtRule::new(ExtKind::Other, r);
                x.trusted = true;
                x.list = "L".into();
                x
            })
            .collect();
        ExtIndex::build(&rs)
    }

    fn decide(
        i: &ExtIndex,
        url: &str,
        src: &str,
        ty: RequestType,
        exc: bool,
        popup: Option<&str>,
    ) -> bool {
        request_decision(
            ExtLayers::one(i),
            url,
            "GET",
            src,
            ty,
            &HeaderMap::new(),
            DecisionCtx {
                engine_exception: if exc { Excepted::Base } else { Excepted::No },
                popup,
                ..Default::default()
            },
        )
        .is_some_and(|d| d.block.is_some())
    }

    #[test]
    fn cookie_drop_names_are_computed_only_when_provenance_wants_them() {
        let i = idx(&["||site.test^$cookie"]);
        let mut h = HeaderMap::new();
        h.insert(
            "cookie",
            "tracker=SECRETVALUE; NAMELESSVALUE".parse().unwrap(),
        );
        let ask = |cookie_drops| {
            request_decision(
                ExtLayers::one(&i),
                "https://site.test/",
                "GET",
                "",
                RequestType::Document,
                &h,
                DecisionCtx {
                    cookie_drops,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let (off, on) = (ask(false), ask(true));
        // The header edit is the same either way; only the names differ.
        assert_eq!(
            format!("{:?}", off.header_edits),
            format!("{:?}", on.header_edits)
        );
        assert!(off.cookie_drops.is_empty());
        let names: Vec<&str> = on.cookie_drops.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["tracker", ""]);
        assert!(!format!("{:?}", on.cookie_drops).contains("VALUE"));
    }

    #[test]
    fn engine_exception_suppresses_ext_blocks() {
        let i = idx(&["||ads.test^$denyallow=ok.test", "/track$method=get"]);
        let (u, s) = ("https://ads.test/x", "https://page.test/");
        assert!(decide(&i, u, s, RequestType::Xhr, false, None));
        assert!(!decide(&i, u, s, RequestType::Xhr, true, None));
        let u = "https://cdn.test/track";
        assert!(decide(&i, u, s, RequestType::Xhr, false, None));
        assert!(!decide(&i, u, s, RequestType::Xhr, true, None));
    }

    #[test]
    fn important_ext_blocks_survive_engine_exceptions() {
        let i = idx(&["||ads.test^$important,method=get"]);
        let (u, s) = ("https://ads.test/x", "https://page.test/");
        assert!(decide(&i, u, s, RequestType::Xhr, true, None));
    }

    #[test]
    fn popup_rules_fire_only_for_popups() {
        let i = idx(&["||pop.test^$popup"]);
        let u = "https://pop.test/";
        let d = RequestType::Document;
        assert!(!decide(&i, u, u, d, false, None));
        assert!(decide(&i, u, u, d, false, Some("https://opener.test/")));
        assert!(decide(&i, u, u, d, false, Some("")));
        // an engine exception still wins
        assert!(!decide(&i, u, u, d, true, Some("https://opener.test/")));
        // `$domain` is judged against the opener
        let i = idx(&["||pop.test^$popup,domain=opener.test"]);
        assert!(decide(&i, u, u, d, false, Some("https://opener.test/")));
        assert!(!decide(&i, u, u, d, false, Some("https://other.test/")));
    }

    #[test]
    fn pop_verdict_popunder_roles_swapped() {
        let i = idx(&[
            "||ads.test^$popunder,domain=site.test",
            "@@||fine.test^$popunder,domain=site.test",
        ]);
        let p = |t: &str, o: &str| {
            pop_verdict(ExtLayers::one(&i), PopKind::Popunder, t, o, Excepted::No)
        };
        // the pattern is the opener's NEW url, `domain=` the new tab's
        assert!(p("https://site.test/c", "https://ads.test/x").is_some());
        assert!(p("https://ads.test/x", "https://site.test/c").is_none());
        assert!(p("https://other.test/c", "https://ads.test/x").is_none());
        assert!(p("https://site.test/c", "https://fine.test/x").is_none());
        // a pop-under check never fires pop-up rules
        let i = idx(&["||ads.test^$popup"]);
        assert!(pop_verdict(
            ExtLayers::one(&i),
            PopKind::Popunder,
            "https://site.test/",
            "https://ads.test/",
            Excepted::No,
        )
        .is_none());
    }

    #[test]
    fn pop_verdict_popup_matches_late_report() {
        let i = idx(&["||pop.test^$popup,domain=opener.test"]);
        let p =
            |t: &str, o: &str| pop_verdict(ExtLayers::one(&i), PopKind::Popup, t, o, Excepted::No);
        assert!(p("https://pop.test/a", "https://opener.test/").is_some());
        assert!(p("https://pop.test/a", "https://elsewhere.test/").is_none());
        assert!(p("https://x.test/a", "https://opener.test/").is_none());
        // the same verdict the request path gives a reported popup
        assert!(decide(
            &i,
            "https://pop.test/a",
            "https://pop.test/a",
            RequestType::Document,
            false,
            Some("https://opener.test/")
        ));
        // `$popunder` rules never fire for a pop-up
        let i = idx(&["||pop.test^$popunder"]);
        assert!(pop_verdict(
            ExtLayers::one(&i),
            PopKind::Popup,
            "https://pop.test/a",
            "https://opener.test/",
            Excepted::No,
        )
        .is_none());
    }

    #[test]
    fn third_party_follows_the_resolved_source() {
        let i = idx(&["||t.test^$third-party"]);
        let u = "https://t.test/p.gif";
        // page on the same registrable domain: first party
        assert!(!decide(
            &i,
            u,
            "https://www.t.test/",
            RequestType::Image,
            false,
            None
        ));
        assert!(decide(
            &i,
            u,
            "https://page.test/",
            RequestType::Image,
            false,
            None
        ));
        // no Referer, `Sec-Fetch-Site: same-site`: source = the request URL itself
        let h = HeaderMap::new();
        let src = crate::request_type::source_url(&h, u, RequestType::Image);
        assert!(!decide(&i, u, src, RequestType::Image, false, None));
    }

    #[test]
    fn default_ports_are_dropped_for_rule_matching() {
        assert_eq!(rule_url("https://a.test:443/x?y=1"), "https://a.test/x?y=1");
        assert_eq!(rule_url("http://a.test:80/"), "http://a.test/");
        assert_eq!(rule_url("https://a.test:443"), "https://a.test");
        assert_eq!(rule_url("https://a.test:8443/x"), "https://a.test:8443/x");
        assert_eq!(rule_url("wss://a.test:443/s"), "wss://a.test/s");
        assert_eq!(rule_url("ws://[::1]:80/s"), "ws://[::1]/s");
        assert_eq!(rule_url("https://[::1]:443/s"), "https://[::1]/s");
        assert_eq!(rule_url("http://a.test:443/x"), "http://a.test:443/x");
        assert_eq!(rule_url("https://a.test/x:443/"), "https://a.test/x:443/");
    }
}

#[cfg(test)]
mod enforce_tests {
    use super::*;
    use ext_rules::{ExtKind, ExtRule};

    fn idx(rules: &[&str], trusted: bool) -> ExtIndex {
        let rs: Vec<ExtRule> = rules
            .iter()
            .map(|r| {
                let mut x = ExtRule::new(ExtKind::Other, r);
                x.trusted = trusted;
                x.list = "L".into();
                x
            })
            .collect();
        ExtIndex::build(&rs)
    }

    fn enc(u: &str) -> String {
        url::form_urlencoded::byte_serialize(u.as_bytes()).collect()
    }

    #[test]
    fn skips_chain_to_the_final_destination_and_cap_the_depth() {
        let i = idx(&["||r.test/s?$doc,urlskip=?u"], true);
        let mut u = "https://dest.example/end".to_string();
        for _ in 0..3 {
            u = format!("https://r.test/s?u={}", enc(&u));
        }
        let (t, _) = skip_target(ExtLayers::one(&i), &u, "GET", false, None).unwrap();
        assert_eq!(t, "https://dest.example/end", "three hops, one redirect");
        let mut deep = "https://dest.example/end".to_string();
        for _ in 0..(MAX_SKIPS + 2) {
            deep = format!("https://r.test/s?u={}", enc(&deep));
        }
        assert!(
            skip_target(ExtLayers::one(&i), &deep, "GET", false, None).is_none(),
            "cap"
        );
        assert!(skip_target(
            ExtLayers::one(&i),
            "https://r.test/s?u=ftp%3A%2F%2Fx",
            "GET",
            false,
            None
        )
        .is_none());
        assert!(skip_target(
            ExtLayers::one(&i),
            "https://r.test/s?u=nothing",
            "GET",
            false,
            None
        )
        .is_none());
    }

    #[test]
    fn untrusted_urlskip_is_inert() {
        let i = idx(&["||r.test/s?$doc,urlskip=?u"], false);
        assert!(skip_target(
            ExtLayers::one(&i),
            "https://r.test/s?u=https%3A%2F%2Fd.example%2F",
            "GET",
            false,
            None
        )
        .is_none());
    }

    #[test]
    fn the_better_redirect_wins_and_rule_only_needs_a_block() {
        let i = idx(
            &[
                "*$script,redirect=noopjs:1,to=a.example",
                "*$script,redirect-rule=nooptext:5,to=a.example",
            ],
            false,
        );
        let decide = |exc: bool| {
            request_decision(
                ExtLayers::one(&i),
                "https://a.example/x.js",
                "GET",
                "",
                RequestType::Script,
                &HeaderMap::new(),
                DecisionCtx {
                    engine_exception: if exc { Excepted::Base } else { Excepted::No },
                    ..Default::default()
                },
            )
        };
        let d = decide(false).unwrap();
        assert_eq!(
            best_redirect(ExtLayers::one(&i), &d, true)
                .map(|r| r.0)
                .as_deref(),
            Some("nooptext")
        );
        assert_eq!(
            best_redirect(ExtLayers::one(&i), &d, false)
                .map(|r| r.0)
                .as_deref(),
            Some("noopjs")
        );
        // An engine `@@` exception covers a `$redirect` rule like any ext block.
        assert!(decide(true).is_none_or(|d| d.redirect.is_none() && d.block.is_none()));
    }

    #[test]
    fn ip_check_arms_only_for_requests_a_rule_can_match() {
        let index = Arc::new(idx(&["||a.example/x^$ipaddress=10.0.0.1"], false));
        let eng = filter_engine::SharedEngine::new();
        eng.install_set_with(
            Arc::new(Vec::new()),
            filter_engine::build_engine(&[], &[]),
            Some(index),
            Arc::new(Vec::new()),
            Default::default(),
            Default::default(),
            Default::default(),
        );
        let g = ExtGens::new(eng.generation(), None, false);
        let arm = |u: &str, exc| {
            IpCheck::arm(&g, u, "GET", "", RequestType::Script, exc, &|| {
                std::sync::Arc::new(|_| false)
            })
        };
        assert!(arm("https://b.example/y", Excepted::No).is_none());
        let c = arm("https://a.example/x", Excepted::No).unwrap();
        let at = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        assert!(c.verdict(at("10.0.0.1:443")).is_some());
        assert!(c.verdict(at("[::ffff:10.0.0.1]:443")).is_some());
        assert!(c.verdict(at("10.0.0.2:443")).is_none());
        let c = arm("https://a.example/x", Excepted::Base).unwrap();
        assert!(c.verdict(at("10.0.0.1:443")).is_none(), "engine exception");
    }

    /// The page-level lookup of an `$ipaddress` request is made only when a rule blocks the
    /// connection: not at arming, and not for an address no rule matches.
    #[test]
    fn the_page_lookup_of_an_ip_check_waits_for_a_block() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let index = Arc::new(idx(&["||a.example/x^$ipaddress=10.0.0.1"], false));
        let eng = filter_engine::SharedEngine::new();
        eng.install_set_with(
            Arc::new(Vec::new()),
            filter_engine::build_engine(&[], &[]),
            Some(index),
            Arc::new(Vec::new()),
            Default::default(),
            Default::default(),
            Default::default(),
        );
        let g = ExtGens::new(eng.generation(), None, false);
        let (made, asked) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let lifted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (m, a, l) = (made.clone(), asked.clone(), lifted.clone());
        let c = IpCheck::arm(
            &g,
            "https://a.example/x",
            "GET",
            "https://p.example/",
            RequestType::Script,
            Excepted::No,
            &move || {
                m.fetch_add(1, Ordering::Relaxed);
                let (a, l) = (a.clone(), l.clone());
                Arc::new(move |_| {
                    a.fetch_add(1, Ordering::Relaxed);
                    l.load(Ordering::Relaxed)
                })
            },
        )
        .unwrap();
        let at = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        // An address no rule matches never asks the page.
        assert!(c.verdict(at("10.0.0.2:443")).is_none());
        assert_eq!(asked.load(Ordering::Relaxed), 0);
        // A blocking address asks once; a page exception that lifts the block lets it through.
        assert!(c.verdict(at("10.0.0.1:443")).is_some());
        assert_eq!(asked.load(Ordering::Relaxed), 1);
        lifted.store(true, Ordering::Relaxed);
        assert!(c.verdict(at("10.0.0.1:443")).is_none());
        assert_eq!(asked.load(Ordering::Relaxed), 2);
        // A request no `$ipaddress` rule can meet makes no lookup at all.
        let before = made.load(Ordering::Relaxed);
        assert!(IpCheck::arm(
            &g,
            "https://b.example/y",
            "GET",
            "https://p.example/",
            RequestType::Script,
            Excepted::No,
            &|| panic!("no rule can match"),
        )
        .is_none());
        assert_eq!(made.load(Ordering::Relaxed), before);
    }

    /// The network engines' exception by layer: the own engine's outranks the lists' `$ipaddress`
    /// rule (even `$important`) and not its own `$important` one; the lists' never touches an
    /// own rule.
    #[test]
    fn an_own_engine_exception_reaches_the_ip_check_by_layer() {
        let gens = |base_rule: &str, own_rule: &str| {
            let eng = filter_engine::SharedEngine::new();
            eng.install_set_with(
                Arc::new(Vec::new()),
                filter_engine::build_engine(&[], &[]),
                Some(Arc::new(idx(&[base_rule], false))),
                Arc::new(Vec::new()),
                Default::default(),
                Default::default(),
                Default::default(),
            );
            let ov = filter_engine::overlay_from_rules(&format!("{own_rule}\n"))
                .unwrap()
                .unwrap();
            index_overlay(&ov);
            ExtGens::new(eng.generation(), Some(ov.generation()), true)
        };
        let at = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        let hit = |g: &ExtGens, exc| {
            IpCheck::arm(
                g,
                "https://a.example/x",
                "GET",
                "",
                RequestType::Script,
                exc,
                &|| Arc::new(|_| false),
            )
            .and_then(|c| c.verdict(at("10.0.0.1:443")))
        };
        let (list, own) = (
            "||a.example/x^$ipaddress=10.0.0.1,important",
            "||a.example/x^$ipaddress=10.0.0.1",
        );
        // List rule only matters: own rule is for another path.
        let g = gens(list, "||other.example/y^$ipaddress=10.0.0.9");
        assert!(hit(&g, Excepted::No).is_some());
        assert!(hit(&g, Excepted::Base).is_some(), "important list rule");
        assert!(
            hit(&g, Excepted::Own).is_none(),
            "own exception outranks it"
        );
        // An own rule survives the lists' exception, and the own one when it is `$important`.
        let g = gens("||b.example/z^$ipaddress=10.0.0.9", own);
        assert!(hit(&g, Excepted::Base).is_some());
        assert!(hit(&g, Excepted::Own).is_none());
        let g = gens(
            "||b.example/z^$ipaddress=10.0.0.9",
            &format!("{own},important"),
        );
        assert!(hit(&g, Excepted::Own).is_some());
    }
}

#[cfg(test)]
mod cname_wiring_tests {
    use super::*;
    use ext_rules::{ExtKind, ExtRule};

    fn idx(rules: &[&str]) -> ExtIndex {
        let rs: Vec<ExtRule> = rules
            .iter()
            .map(|r| {
                let mut x = ExtRule::new(ExtKind::Other, r);
                x.trusted = false;
                x.list = "L".into();
                x
            })
            .collect();
        ExtIndex::build(&rs)
    }

    #[test]
    fn cname_rules_judge_the_uncloaked_name_and_exceptions_exempt_it() {
        let i = idx(&[
            "||tracker.example^$cname",
            "@@||crackle.example^$cname",
            "||crackle.example^$cname",
        ]);
        let d = |cn: &str| {
            cname_decision(
                ExtLayers::one(&i),
                "https://metrics.site.example/p.js",
                "GET",
                "https://site.example/",
                RequestType::Script,
                cn,
                None,
            )
        };
        assert!(d("tracker.example").block.is_some());
        assert!(d("tracker.example").exempt.is_none());
        assert!(d("crackle.example").exempt.is_some());
        assert!(d("crackle.example").block.is_none(), "the exception wins");
        assert_eq!(d("other.example"), Default::default());
        // No `$cname` rule at all: nothing is evaluated.
        let none = idx(&["||x.example^"]);
        assert_eq!(
            cname_decision(
                ExtLayers::one(&none),
                "https://a.example/",
                "GET",
                "",
                RequestType::Other,
                "x.example",
                None
            ),
            Default::default()
        );
    }
}

/// Build the second engines (`$genericblock` pages) a profile's pair of engines can need, off the
/// async workers: when either layer's index has a `$genericblock` exception, both layers' generic
/// blocking rules are left out on a covered page, so both need theirs.
pub async fn warm_genericblock(
    base: &Arc<filter_engine::SharedEngine>,
    overlay: Option<&Arc<filter_engine::SharedEngine>>,
) {
    let has = ext_rules::generation_has_genericblock;
    if !(base.with_generation(has) || overlay.is_some_and(|o| o.with_generation(has))) {
        return;
    }
    let engines: Vec<_> = std::iter::once(base).chain(overlay).cloned().collect();
    // A failed task only leaves the engines to be built by the request that needs them.
    let _ = tokio::task::spawn_blocking(move || {
        for e in engines {
            e.warm_specific(&|_| true);
        }
    })
    .await;
}

#[cfg(test)]
mod overlay_index_tests {
    use super::{index_overlay, ExtGens};
    use ext_rules::ExtIndex;

    fn overlay(rules: &str) -> std::sync::Arc<filter_engine::SharedEngine> {
        let ov = filter_engine::overlay_from_rules(rules).unwrap().unwrap();
        index_overlay(&ov);
        ov
    }

    fn index_of(rules: &str) -> bool {
        overlay(rules).generation().aux::<ExtIndex>().is_some()
    }

    /// Whether the own layer is part of a request's view of a profile with these own rules.
    fn acts(rules: &str) -> bool {
        let ov = overlay(rules);
        let base = filter_engine::SharedEngine::new().generation();
        ExtGens::new(base, Some(ov.generation()), false)
            .layers()
            .has_own()
    }

    /// Whether the own layer is part of a response's view of a profile with these own rules.
    fn acts_on_response(rules: &str) -> bool {
        let ov = overlay(rules);
        let base = filter_engine::SharedEngine::new().generation();
        ExtGens::new(base, Some(ov.generation()), false)
            .response_layers()
            .has_own()
    }

    /// Every extended rule of the own text gets an index (not just `$genericblock` and header
    /// policies), and plain rules, or rules that merely have a word in their host, get none.
    #[test]
    fn the_overlay_index_is_made_by_the_option_not_the_word() {
        for r in [
            "@@||site.test^$genericblock",
            "||site.test^$csp=script-src 'none'",
            "||site.test^$replace=/a/b/",
            "||site.test^$removeheader=x",
            "||site.test^$requestheader=x-a",
            "||site.test^$denyallow=a.test",
            "1.2.3.4$network",
            "##^script:has-text(x)",
        ] {
            assert!(index_of(r), "{r}");
        }
        assert!(!index_of("||genericblock.test^"));
        assert!(!index_of("||site.test^$script"));
    }

    /// The own layer joins a request's view only when its rules can act on requests (a response's
    /// only when they can act on responses): a profile whose own rules only rewrite responses
    /// keeps the single-index path for requests.
    #[test]
    fn only_request_side_own_rules_join_the_view() {
        for r in [
            "||site.test^$denyallow=a.test",
            "||site.test^$removeparam=x",
            "||site.test^$requestheader=x-a",
            "1.2.3.4$network",
            "@@||site.test^$genericblock",
            "||site.test^$cname",
            "||site.test^$badfilter",
        ] {
            let ov = overlay(&format!("{r}\n"));
            if ov.generation().aux::<ExtIndex>().is_some() {
                assert!(acts(r), "{r}");
            }
        }
        for r in [
            "||site.test^$replace=/a/b/",
            "##^script:has-text(x)",
            "||site.test^$removeheader=etag",
            "||site.test^$referrerpolicy=origin",
        ] {
            assert!(index_of(r), "{r}");
            assert!(!acts(r), "{r}");
            // ... and they do join a response's view.
            assert!(acts_on_response(r), "{r}");
        }
        // Request-side rules leave the response view alone, except a `$badfilter` (it switches
        // off the lists' rules of any kind).
        for r in [
            "||site.test^$denyallow=a.test",
            "||site.test^$removeparam=x",
            "||site.test^$requestheader=x-a",
            "1.2.3.4$network",
            "||site.test^$cname",
        ] {
            assert!(!acts_on_response(r), "{r}");
        }
        assert!(acts_on_response("||site.test^$replace=/a/b/,badfilter"));
        let ov = filter_engine::overlay_from_rules(
            "||s.test^$csp=img-src 'none'\n||s.test^$replace=/a/b/\n",
        )
        .unwrap()
        .unwrap();
        index_overlay(&ov);
        let g = ov.generation();
        let idx = g.aux::<ExtIndex>().unwrap();
        assert_eq!(idx.len(), 2);
        assert!(idx.has_response_rules());
        assert!(
            idx.rule(0).unwrap().trusted,
            "the profile's text is trusted"
        );
    }
}
