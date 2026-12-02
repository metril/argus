//! Plain-data request / response descriptions and the evaluation results.

use std::borrow::Cow;

use crate::headers::{find, HeaderEdit};
use crate::hls::{apply_hls_with, HlsPrune};
use crate::jsonprune::{apply_jsonprune, JsonPrune};
use crate::parse::{HtmlRemoval, Injection};
use crate::re::Budget;
use crate::replace::{apply_replace_with, ReplaceSpec};
use crate::xmlprune::{apply_xmlprune, XmlPrune};

/// Index of an active rule inside an [`crate::ExtIndex`].
pub type RuleId = u32;

/// Request destination class (the `$script`, `$image`, ... option types).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceType {
    Document,
    Subdocument,
    Stylesheet,
    Script,
    Image,
    Font,
    Media,
    Xhr,
    WebSocket,
    Ping,
    Object,
    Other,
}

impl ResourceType {
    pub(crate) fn bit(self) -> u16 {
        1 << (self as u16)
    }

    /// Map a `Sec-Fetch-Dest` value to a type (`empty` is XHR/fetch).
    pub fn from_fetch_dest(d: &str) -> Self {
        match d {
            "document" => Self::Document,
            "iframe" | "frame" | "fencedframe" => Self::Subdocument,
            "style" => Self::Stylesheet,
            "script" | "worker" | "sharedworker" | "serviceworker" => Self::Script,
            "image" => Self::Image,
            "font" => Self::Font,
            "audio" | "video" | "track" => Self::Media,
            "empty" => Self::Xhr,
            "object" | "embed" => Self::Object,
            "report" => Self::Ping,
            _ => Self::Other,
        }
    }
}

/// How far a page-level `@@...$urlblock` / `@@...$document` exception reaches over the rules that
/// act on the requests the page makes (see [`crate::ExtIndex::page_exceptions`]). The lists'
/// exception lifts the lists' rules only; the profile's own exception lifts both layers'.
/// `$important` rules do not outrank it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum PageOff {
    /// No page-level exception covers the page.
    #[default]
    No,
    /// The lists' (or custom rules') exception: lifts the lists' rules.
    Base,
    /// The profile's own exception: lifts the lists' rules and its own.
    Own,
}

impl PageOff {
    /// Does an exception of this reach lift a rule of `layer` (0 the lists', 1 the own layer)?
    #[inline]
    pub fn suppresses(self, layer: u8) -> bool {
        match self {
            PageOff::No => false,
            PageOff::Base => layer == 0,
            PageOff::Own => true,
        }
    }
}

/// The page-level exceptions that cover one page, per layer (ids as the view that found them
/// resolves them, see [`crate::ExtLayers::rule`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PageExceptions {
    /// A `$urlblock` / `$document` exception of the lists' layer.
    pub base: Option<RuleId>,
    /// A `$urlblock` / `$document` exception of the profile's own layer.
    pub own: Option<RuleId>,
    /// The first page-level exception of the lists' layer of either kind (`$urlblock`,
    /// `$content`, `$document`), to name in a log.
    pub base_any: Option<RuleId>,
    /// The same for the profile's own.
    pub own_any: Option<RuleId>,
    /// What the lists' page-level exceptions (`$urlblock`, `$content`, `$document`) switch off
    /// ([`crate::target`] bits).
    pub base_mask: u32,
    /// The same for the profile's own.
    pub own_mask: u32,
}

impl PageExceptions {
    pub fn is_none(&self) -> bool {
        self.base_any.is_none()
            && self.own_any.is_none()
            && self.base_mask == 0
            && self.own_mask == 0
    }

    /// The reach of the `$urlblock` / `$document` exceptions over the request-side rules.
    pub fn level(&self) -> PageOff {
        if self.own.is_some() {
            PageOff::Own
        } else if self.base.is_some() {
            PageOff::Base
        } else {
            PageOff::No
        }
    }

    /// What both `self` and `other` say: a layer's exception stays only where `other` has one of
    /// the same kind too (what covers the page and a probe URL of its origin covers the origin).
    pub fn both(self, other: Self) -> Self {
        Self {
            base: self.base.filter(|_| other.base.is_some()),
            own: self.own.filter(|_| other.own.is_some()),
            base_any: self.base_any.filter(|_| other.base_any.is_some()),
            own_any: self.own_any.filter(|_| other.own_any.is_some()),
            base_mask: self.base_mask & other.base_mask,
            own_mask: self.own_mask & other.own_mask,
        }
    }

    /// What the exceptions switch off for a rule of each layer (index 0 the lists', 1 the own):
    /// the own exception reaches both layers, the lists' only the lists'.
    pub fn masks(&self) -> [u32; 2] {
        [self.base_mask | self.own_mask, self.own_mask]
    }
}

/// What the proxy knows about a request.
#[derive(Debug, Clone, Copy)]
pub struct RequestInfo<'a> {
    /// Absolute URL (`scheme://host[:port]/path?query`).
    pub url: &'a str,
    pub method: &'a str,
    /// URL of the page that issued the request (`Referer`/initiator); `None` for top-level
    /// navigations (then the request counts as first-party and domain options match its own host).
    pub source_url: Option<&'a str>,
    /// URL of the top document of the tab the request belongs to (uBO `top=` reads its host):
    /// the request's own URL for a navigation, else a top page the caller knows the request
    /// belongs to. `None` when none is known (never the page's own URL in its place): no
    /// positive `top=` entry matches, every `~` entry of a blocking rule does (uBO's empty
    /// `$topHostname`), and an exception with a `top=` condition does not apply. A request that
    /// may belong to several tabs is judged once per top (see
    /// [`crate::ExtLayers::request_decision_tops`]).
    pub top_url: Option<&'a str>,
    pub resource_type: ResourceType,
    /// Precomputed third-party flag (e.g. from the network engine); computed lazily when `None`.
    pub third_party: Option<bool>,
    /// The caller detected that this navigation opens a popup. Browsers send no reliable popup
    /// signal in request headers (`Sec-Fetch-*` does not mention openers), so this is `false`
    /// unless the caller has out-of-band knowledge; `$popup` rules are then simply inert.
    pub opened_as_popup: bool,
    /// The caller is judging a pop-under: `url` is the opener's new URL and `source_url` the new
    /// tab's. Only `$popunder` rules match such a request, and `$popunder` rules match nothing else.
    pub popunder: bool,
    /// The caller is judging a pop-up check (not a request): blocking rules must carry `$popup`
    /// (with `popunder`: `$popunder`), so a `$document` block never answers it. Exceptions keep
    /// their usual reach.
    pub popup_check: bool,
    /// Request headers (any case); only read when a cookie / header rule matched. Check
    /// [`crate::ExtIndex::needs_request_headers`] to skip building it.
    pub headers: &'a [(&'a str, &'a str)],
    /// The caller wants [`RequestDecision::cookie_drops`] (cookie provenance). Off: the names of
    /// removed cookies are never computed.
    pub want_cookie_drops: bool,
    /// A `$genericblock` exception covers the page that issued the request (see
    /// [`crate::ExtIndex::genericblock`], which gives the reach): generic blocking rules do not
    /// apply; generic `$important` ones too at [`filter_engine::GenericOff::Important`].
    pub generic_block_off: Option<filter_engine::GenericOff>,
    /// A page-level `$urlblock` / `$document` exception covers the page that issued the request
    /// (see [`crate::ExtLayers::page_exceptions`]): the blocks, redirects, `$removeparam` and
    /// `$urltransform` rules it reaches do not apply, `$important` ones included.
    pub page_off: PageOff,
    /// What the page-level exceptions that cover the page switch off for a rule of each layer
    /// (see [`PageExceptions::masks`]); the response plan leaves out the rules they reach.
    pub page_mask: [u32; 2],
    /// The allowance of backtracking-regex and lazy-compile work to spend. Every evaluation of one
    /// request that is handed the same [`crate::SharedBudget`] draws on one time and attempt
    /// bound, not one each; `None`: this evaluation gets its own.
    pub budget: Option<&'a crate::SharedBudget>,
    /// The browser variant of the client (one bit of `filter_engine::variant`; 0: unknown, taken
    /// for Chromium on desktop). A rule written for some variants only (`!#if env_firefox`)
    /// applies to a request of a variant it holds.
    pub variant: u8,
}

impl<'a> RequestInfo<'a> {
    pub fn new(url: &'a str, method: &'a str, resource_type: ResourceType) -> Self {
        Self {
            url,
            method,
            source_url: None,
            top_url: None,
            resource_type,
            third_party: None,
            opened_as_popup: false,
            popunder: false,
            popup_check: false,
            headers: &[],
            want_cookie_drops: false,
            generic_block_off: None,
            page_off: PageOff::No,
            page_mask: [0; 2],
            budget: None,
            variant: 0,
        }
    }
}

/// What the proxy knows about a response.
#[derive(Debug, Clone, Copy)]
pub struct ResponseInfo<'a> {
    pub status: u16,
    /// Response headers (any case; repeated headers appear repeatedly).
    pub headers: &'a [(&'a str, &'a str)],
}

impl<'a> ResponseInfo<'a> {
    pub fn header(&self, name: &str) -> Option<&'a str> {
        find(self.headers, name)
    }
    pub fn content_type(&self) -> Option<&'a str> {
        self.header("content-type")
    }
    pub fn content_length(&self) -> Option<u64> {
        self.header("content-length")
            .and_then(|v| v.trim().parse().ok())
    }
    pub fn is_encoded(&self) -> bool {
        self.header("content-encoding")
            .is_some_and(|e| !e.trim().is_empty() && !e.trim().eq_ignore_ascii_case("identity"))
    }
}

/// Extra network verdict for a request (before it is sent upstream).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RequestDecision {
    /// Block the request.
    pub block: Option<RuleId>,
    /// Send the request to this URL instead (`$urltransform`; same origin, path/query only).
    pub rewrite_url: Option<(String, RuleId)>,
    /// The URL after `$removeparam` alone (before any `$urltransform`): what a top-level
    /// navigation is redirected to. Set only when a `$removeparam` rule changed the URL.
    pub cleaned_url: Option<(String, RuleId)>,
    /// Edits to the *request* headers (`$cookie`, `$removeheader=request:`).
    pub header_edits: Vec<HeaderEdit>,
    /// `$redirect=name`: answer with the named redirect resource instead of the network.
    pub redirect: Option<(String, RuleId)>,
    /// `$redirect-rule=name`: use this resource only if something else blocks the request.
    pub redirect_rule: Option<(String, RuleId)>,
    /// For logging: the rules that matched and could act. Exact-name `$cookie` rules whose
    /// cookie is absent from the request's `Cookie` / the response's `Set-Cookie` headers are
    /// not listed.
    pub matched: Vec<RuleId>,
    /// Names (never values) of the cookies `$cookie` rules removed from the `Cookie` header, with
    /// the rule that did.
    pub cookie_drops: Vec<(String, RuleId)>,
}

impl RequestDecision {
    /// How much a decision does to the request: a block, a redirect, a rewrite or edit, nothing.
    fn strength(&self) -> u8 {
        if self.block.is_some() {
            3
        } else if self.redirect.is_some() {
            2
        } else if !self.is_noop() {
            1
        } else {
            0
        }
    }

    /// The decision a request gets when it may belong to any of several tabs (one decision per
    /// top page): what uBO would do in the tab where it does the most: a block beats a redirect,
    /// which beats a rewrite or an edit, which beats nothing; the first of equals (callers list
    /// the tops newest first, so a tie goes to the most recently seen top).
    pub fn strongest(decisions: Vec<RequestDecision>) -> RequestDecision {
        let mut best: Option<RequestDecision> = None;
        for d in decisions {
            if best.as_ref().is_none_or(|b| d.strength() > b.strength()) {
                best = Some(d);
            }
        }
        best.unwrap_or_default()
    }

    pub fn is_noop(&self) -> bool {
        self.block.is_none()
            && self.rewrite_url.is_none()
            && self.cleaned_url.is_none()
            && self.header_edits.is_empty()
            && self.redirect.is_none()
            && self.redirect_rule.is_none()
    }

    /// The rules that decided to block, redirect or rewrite the request (what a page-level
    /// exception lifts, see [`PageOff`]).
    pub fn deciding(&self) -> impl Iterator<Item = RuleId> + '_ {
        self.block
            .into_iter()
            .chain(self.redirect.iter().map(|(_, id)| *id))
            .chain(self.cleaned_url.iter().map(|(_, id)| *id))
            .chain(self.rewrite_url.iter().map(|(_, id)| *id))
    }
}

/// One body rewrite, applicable to the buffered, decoded response body.
#[derive(Debug, Clone)]
pub enum BodyTransform<'a> {
    Replace(&'a ReplaceSpec),
    JsonPrune(Vec<&'a JsonPrune>),
    XmlPrune(Vec<&'a XmlPrune>),
    Hls(Vec<&'a HlsPrune>),
}

impl BodyTransform<'_> {
    /// Largest body this transform will touch.
    pub fn limit(&self) -> usize {
        match self {
            Self::Replace(_) => crate::limits::body_cap(),
            Self::JsonPrune(_) => crate::limits::body_cap(),
            Self::XmlPrune(_) => crate::limits::body_cap(),
            Self::Hls(_) => crate::limits::body_cap(),
        }
    }
    pub fn apply<'b>(&self, body: &'b [u8]) -> Cow<'b, [u8]> {
        self.apply_with(body, &mut Budget::new())
    }
    /// [`Self::apply`] sharing the response's backtracking budget between its rules.
    pub fn apply_with<'b>(&self, body: &'b [u8], budget: &mut Budget) -> Cow<'b, [u8]> {
        match self {
            Self::Replace(s) => apply_replace_with(body, s, budget),
            Self::JsonPrune(s) => apply_jsonprune(body, s),
            Self::XmlPrune(s) => apply_xmlprune(body, s),
            Self::Hls(s) => apply_hls_with(body, s, budget),
        }
    }
}

/// Everything to do to one response, computed once.
#[derive(Debug, Default, Clone)]
pub struct ResponsePlan<'a> {
    /// Block the response (`$header` matched).
    pub block: Option<RuleId>,
    /// Edits to the response headers, in order.
    pub header_edits: Vec<HeaderEdit>,
    /// Body rewrites in application order (list order).
    pub body: Vec<BodyTransform<'a>>,
    /// The body is content-encoded: decode before [`Self::apply_body`] (and drop
    /// `Content-Encoding` / fix `Content-Length` afterwards).
    pub requires_decoded_body: bool,
    /// Element removals for the streaming HTML rewriter.
    pub html_removals: Vec<&'a HtmlRemoval>,
    /// Script / procedural-CSS injections for the page.
    pub injections: Vec<&'a Injection>,
    /// How many of the last entries of [`Self::injections`] come from a profile's own rules.
    pub injections_own: usize,
    /// The procedural-CSS injections of `injections` that some rule with a host or location of its
    /// own gave (the others are generic): a page's own rule counts as site-specific even when a
    /// generic rule has the same text.
    pub site_procedural: Vec<&'a Injection>,
    /// For logging: the rules that matched and could act. Exact-name `$cookie` rules whose
    /// cookie is absent from the request's `Cookie` / the response's `Set-Cookie` headers are
    /// not listed.
    pub matched: Vec<RuleId>,
    /// [`crate::target`] bits switched off for this page by matching URL-scoped exceptions
    /// (`@@||x^$elemhide`, `$specifichide`, `$jsinject`, `$content`, `$document`...). Besides
    /// masking this index's own rules, a caller applies them to other engines' output.
    pub disabled: u32,
    /// The part of [`Self::disabled`] that exceptions of a profile's own rules gave: what reaches
    /// the own layer's output (a list's exceptions never cancel an own rule).
    pub disabled_own: u32,
    /// Userscripts the page's `$extension` exceptions switch off (all, or by name).
    pub userscripts_off: crate::extension::UserscriptOff,
    /// Which `Set-Cookie` lines `$cookie` rules removed or changed, and by which rule.
    pub cookie_touches: Vec<CookieTouch>,
    /// `$csp` and `$inline-*` policies to add, one `Content-Security-Policy` header each, after
    /// the site's own. Not a [`HeaderEdit`]: the caller adapts them so that its own injected
    /// scripts survive (a `script-src 'none'` would otherwise stop them too).
    pub csp: Vec<String>,
    /// How many of the last entries of [`Self::csp`] come from a profile's own rules (they follow
    /// the lists'); a list's `@@$document` held by the engine cancels the others only.
    pub csp_own: usize,
    /// `$referrerpolicy`: the one policy the response's `Referrer-Policy` becomes (also set in
    /// [`Self::header_edits`]; kept apart for `<meta name="referrer">`).
    pub referrer_policy: Option<String>,
    /// The `$referrerpolicy` rule is untrusted: it may only tighten, so the header already holds
    /// the stricter of the site's policy and the rule's, and a `<meta name="referrer">` must be
    /// merged the same way ([`crate::referrer::stricter`]).
    pub referrer_tighten: bool,
    /// The `$referrerpolicy` comes from a profile's own rules (see [`Self::csp_own`]).
    pub referrer_own: bool,
}

/// One `Set-Cookie` header line a `$cookie` rule touched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieTouch {
    /// Position among the response's `Set-Cookie` lines that are valid UTF-8 (the ones rules see).
    pub index: usize,
    /// Removed outright (otherwise an attribute was changed).
    pub stripped: bool,
    /// The rule that removed the line; for a changed line the rule of its first changed attribute.
    pub rule: RuleId,
    /// The `Max-Age` (seconds) the rewritten line carries and the rule whose value won.
    pub max_age: Option<(u64, RuleId)>,
    /// The `SameSite` the rewritten line carries and the rule whose value won.
    pub same_site: Option<(crate::SameSite, RuleId)>,
}

impl ResponsePlan<'_> {
    pub fn is_noop(&self) -> bool {
        self.block.is_none()
            && self.header_edits.is_empty()
            && self.body.is_empty()
            && self.html_removals.is_empty()
            && self.injections.is_empty()
            && self.csp.is_empty()
            && self.referrer_policy.is_none()
    }
    /// Must the body be buffered (and bounded by [`Self::body_limit`])?
    pub fn needs_body(&self) -> bool {
        !self.body.is_empty()
    }
    /// Needs the HTML rewriter (removals or injections)?
    pub fn needs_html_rewrite(&self) -> bool {
        !self.html_removals.is_empty() || !self.injections.is_empty()
    }
    /// Maximum body size worth buffering: larger bodies must be streamed through untouched.
    pub fn body_limit(&self) -> usize {
        self.body.iter().map(|t| t.limit()).max().unwrap_or(0)
    }
    /// Apply all body transforms in order. Borrowed when nothing changed.
    pub fn apply_body<'b>(&self, body: &'b [u8]) -> Cow<'b, [u8]> {
        let mut cur = Cow::Borrowed(body);
        let mut budget = Budget::new();
        for t in &self.body {
            if let Cow::Owned(v) = t.apply_with(&cur, &mut budget) {
                cur = Cow::Owned(v);
            }
        }
        cur
    }
}
