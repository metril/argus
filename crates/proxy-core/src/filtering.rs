//! Request filtering and upstream forwarding.
//!
//! [`ProxyContext`] carries the shared, `Send + Sync` handles every connection needs: the
//! [`SharedEngine`] (one `Arc<Engine>` behind an `ArcSwap`) for block/allow decisions and a single
//! pooled [`UpstreamClient`] for forwarding requests upstream over real TLS.
//!
//! Per request the pipeline is: classify (resource type + source URL) -> engine check ->
//! block / `$redirect` resource / `$removeparam` rewrite -> stream upstream -> `$csp` header and
//! cosmetic injection on the way back.

use crate::authority;
use crate::csp;
use crate::ext;
use crate::inject::{build_head, full_body, passthrough_body, PageSpec, ProxyBody};
use crate::internal::Internal;
use crate::policy::{is_refusal, DestPolicy};
use crate::profiles::Profiles;
use crate::redirect::{
    block_outcome, log_outcome, policy_block_outcome, redirect_response, rewrite_redirect,
};
use crate::request_ctx::{default_profile_slot, Profile, ProfileSlot, RequestCtx};
use crate::request_type::{classify, page_source, source_url_hinted, RequestType};
use crate::rewrite::codec::{choose_encoding, response_codings};
use crate::rewrite::pipeline::{transform_html, transform_text, Outcome};
use crate::rewrite::{
    classify_body, media_type, BodyKind, HeaderEdit, HtmlPlan, ResponseInfo, ResponseTransforms,
    TransformSource,
};
use crate::stealth;
use crate::upstream::{
    build_strict_upstream_client, build_strict_upstream_client_via, build_upstream_client,
    build_upstream_client_via, UpstreamClient, UpstreamOptions,
};
use crate::{Error, Result};
use bytes::Bytes;
use filter_engine::ArcSwap;
use filter_engine::SharedEngine;
use futures_util::TryStreamExt;
use http_body_util::BodyExt;
use hyper::body::{Body, Incoming};
use hyper::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, HOST};
use hyper::{Request, Response, StatusCode};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tracing::{debug, warn};

/// Hop-by-hop headers that must not be forwarded (RFC 7230 §6.1), plus framing headers we
/// reconstruct ourselves.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Default cap on time-to-response-headers for an upstream call (includes uploading the body).
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 60_000;

fn is_hop_by_hop(name: &HeaderName) -> bool {
    HOP_BY_HOP
        .iter()
        .any(|h| name.as_str().eq_ignore_ascii_case(h))
}

/// Headers named by the `Connection` header (hop-by-hop for this hop only, RFC 9110 §7.6.1).
fn connection_listed(headers: &HeaderMap) -> Vec<HeaderName> {
    headers
        .get_all(hyper::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect()
}

/// The 403 answer for a destination the policy refuses.
pub fn refused_response() -> Response<ProxyBody> {
    Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header("x-adblock", "destination-refused")
        .header("cache-control", "no-store")
        .body(full_body(Bytes::from_static(b"Destination refused")))
        .expect("static response")
}

/// `Origin`-header form of an authority: scheme, host, and the port unless it is the default.
/// The page a request came from, for logs: the Referer as the browser sent it, even when
/// Stealth Mode replaced it on the way out.
/// The path of an absolute URL without its query or fragment (`/` when it has none).
fn url_path(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |x| x.1);
    let from = rest.find('/').map_or("", |i| &rest[i..]);
    let end = from.find(['?', '#']).unwrap_or(from.len());
    match &from[..end] {
        "" => "/",
        p => p,
    }
}

fn src_of<'a>(
    orig_referer: &'a Option<String>,
    headers: &'a hyper::HeaderMap,
    url: &'a str,
    rtype: RequestType,
    hint: Option<&'a str>,
) -> &'a str {
    orig_referer
        .as_deref()
        .filter(|_| rtype != RequestType::Document)
        .unwrap_or_else(|| source_url_hinted(headers, url, rtype, hint))
}

fn origin_of(scheme: &str, url_host: &str, port: u16) -> String {
    let scheme = if scheme == "http" { "http" } else { "https" };
    let default = if scheme == "http" { 80 } else { 443 };
    if port == default {
        format!("{scheme}://{url_host}")
    } else {
        format!("{scheme}://{url_host}:{port}")
    }
}

/// Combine the base verdict with the profile's overlay engine, if any: an overlay exception or
/// block wins over the base verdict (so an overlay block beats a base allow and an overlay
/// exception beats a base block). Also says whether the result is the overlay engine's own
/// verdict (a block or an exception it holds) rather than the base's.
pub(crate) fn apply_overlay_from(
    profile: &Profile,
    base: filter_engine::MatchResult,
    q: &filter_engine::Query<'_>,
) -> (filter_engine::MatchResult, bool) {
    let Some(ov) = profile.overlay.as_ref().filter(|o| o.is_enabled()) else {
        return (base, false);
    };
    overlay_tail(ov, base, q, ov.check_deferred_q(q))
}

/// Does any of the profile's own indexes hold a `$genericblock` exception?
#[cfg(test)]
fn profile_has_genericblock(profile: &Profile) -> bool {
    let has = ext_rules::generation_has_genericblock;
    profile.engine.with_generation(has)
        || profile
            .overlay
            .as_ref()
            .is_some_and(|o| o.is_enabled() && o.with_generation(has))
}

/// A matching `$network` rule: refuse the connection (`block`) or carry it through unfiltered.
pub(crate) struct NetworkHit {
    pub block: bool,
    pub rule: String,
    pub list: Option<String>,
}

/// Does the profile need the top page of requests: a `$genericblock` exception in any of its
/// indexes, or a `top=` rule (uBO) in its engine's? Without either nothing is kept or looked up.
fn profile_tracks_pages(profile: &Profile) -> bool {
    let needs = |g: &filter_engine::Generation| {
        ext_rules::generation_has_genericblock(g)
            || ext_rules::generation_has_top_rules(g)
            || has_page_exceptions(g)
    };
    profile.engine.with_generation(needs)
        || profile
            .overlay
            .as_ref()
            .is_some_and(|o| o.is_enabled() && o.with_generation(needs))
}

/// Does the build hold a page-level exception (`@@...$urlblock` or `@@...$document`, in the
/// extended-rule index or the engine)? Without one a block is never lifted by the page that made
/// the request, and nothing about the page is looked up.
fn has_page_exceptions(g: &filter_engine::Generation) -> bool {
    ext_rules::generation_has_page_exceptions(g) || g.has_document_exceptions()
}

/// The exception that lifted a request's block: its rule text and the list it came from.
#[derive(Clone)]
struct PageHit {
    rule: String,
    list: Option<String>,
}

/// The page-level exceptions that cover the page a request was made from, one per layer.
#[derive(Default)]
struct PageExc {
    /// The lists' (or custom rules') `$urlblock` / `$document` exception.
    base: Option<PageHit>,
    /// The profile's own.
    own: Option<PageHit>,
    /// The first page-level exception of either kind (`$urlblock`, `$content`, `$document`) of
    /// each layer, to name in the log.
    base_any: Option<PageHit>,
    own_any: Option<PageHit>,
    /// What the layers' page-level exceptions switch off ([`ext_rules::target`] bits).
    base_mask: u32,
    own_mask: u32,
}

impl PageExc {
    /// How far the exceptions reach over the rules that act on the page's requests.
    fn level(&self) -> ext_rules::PageOff {
        if self.own.is_some() {
            ext_rules::PageOff::Own
        } else if self.base.is_some() {
            ext_rules::PageOff::Base
        } else {
            ext_rules::PageOff::No
        }
    }

    /// The exception that lifts what a rule of the own layer (`own_only`: nothing of the lists')
    /// did: the profile's own lifts everything, a list's the lists' rules only.
    fn lifting(&self, own_only: bool) -> Option<&PageHit> {
        if own_only {
            self.own.as_ref()
        } else {
            self.base.as_ref().or(self.own.as_ref())
        }
    }

    /// What covers a request that may belong to any of several tabs, one per entry of `list`:
    /// a layer's exception counts only when every one of them has it, and the masks are what
    /// every one of them switches off (no entries: nothing).
    fn all(list: Vec<PageExc>) -> PageExc {
        let mut it = list.into_iter();
        let Some(mut acc) = it.next() else {
            return PageExc::default();
        };
        for e in it {
            acc.base = acc.base.filter(|_| e.base.is_some());
            acc.own = acc.own.filter(|_| e.own.is_some());
            acc.base_any = acc.base_any.filter(|_| e.base_any.is_some());
            acc.own_any = acc.own_any.filter(|_| e.own_any.is_some());
            acc.base_mask &= e.base_mask;
            acc.own_mask &= e.own_mask;
        }
        acc
    }

    /// What `self` or `other` covers.
    fn or(self, other: PageExc) -> PageExc {
        PageExc {
            base: self.base.or(other.base),
            own: self.own.or(other.own),
            base_any: self.base_any.or(other.base_any),
            own_any: self.own_any.or(other.own_any),
            base_mask: self.base_mask | other.base_mask,
            own_mask: self.own_mask | other.own_mask,
        }
    }

    /// What they switch off for a rule of each layer (see
    /// [`ext_rules::PageExceptions::masks`]).
    fn masks(&self) -> [u32; 2] {
        [self.base_mask | self.own_mask, self.own_mask]
    }

    /// The exception, of any kind, that switched `mask` off for a rule of the own layer
    /// (`own_only`) or of the lists'.
    fn naming(&self, own_only: bool, mask: u32) -> Option<&PageHit> {
        let own = (self.own_mask & mask != 0)
            .then_some(self.own_any.as_ref())
            .flatten();
        if own_only {
            own
        } else {
            (self.base_mask & mask != 0)
                .then_some(self.base_any.as_ref())
                .flatten()
                .or(own)
        }
    }
}

/// Log a request a page-level exception let through (a WebSocket handshake, which has no
/// response row of its own): an allowed event naming the exception.
fn log_page_lift(
    rctx: &RequestCtx,
    method: &str,
    url: &str,
    source: &str,
    rtype: RequestType,
    hit: &PageHit,
) {
    let profile = rctx.profile.load();
    profile.engine.record_request(&filter_engine::EventRef {
        action: filter_engine::EventAction::Allowed,
        method,
        url,
        source_host: filter_engine::RequestMatcher::host_of(source),
        request_type: rtype.as_str(),
        rule: &hit.rule,
        list_id: hit.list.as_deref(),
        client: Some(profile.label.as_ref()),
        status: None,
        mode: event_mode(rctx),
        error_kind: None,
        cert_fp: None,
        outcome: None,
        session: rctx.ext,
    });
}

/// The page-level exceptions covering the page of one request, resolved at most once. It borrows
/// nothing from the request, so the URL stays free to be rewritten while it is kept.
#[derive(Default)]
struct PageLift {
    exc: std::sync::OnceLock<PageExc>,
}

/// What resolves [`PageLift`] for a request of a device and its profile.
#[derive(Clone, Copy)]
struct PageCtx<'a> {
    pages: &'a crate::pages::PageTracker,
    dev: &'a str,
    profile: &'a Profile,
    lift: &'a PageLift,
}

/// The URL used to ask whether an exception covers a whole origin.
fn origin_probe(origin_page: &str) -> Option<String> {
    Some(format!(
        "{}argus-origin-probe/",
        crate::pages::origin_url(origin_page)?
    ))
}

impl<'a> PageCtx<'a> {
    /// The page-level exceptions (`$urlblock`, `$content`, `$document`) that cover the page that
    /// made a request, per layer: the extended-rule indexes' (`layers`) and the engines' own.
    ///
    /// The page is the one the request names (`page_src`: its `Referer` / `Origin`; empty when
    /// the request names none, which lifts nothing) and the tab's top page when the tracker
    /// knows it unambiguously; for a navigation (`rtype` Document) it is the document itself
    /// (`url`). A cross-origin `Referer` carries only the origin: when the tracker knows the full
    /// URL of the page that origin shows that is used, else only an exception that covers the
    /// whole origin counts (it must also cover a probe URL of the origin), so `@@|https://x/|` or
    /// a path rule never covers every page of x.
    ///
    /// Looked up on first use only, and not at all for a profile with no such exception: callers
    /// ask after something blocked or rewrote the request.
    fn exceptions(
        &self,
        layers: ext_rules::ExtLayers<'_>,
        page_src: &str,
        url: &str,
        rtype: RequestType,
    ) -> &'a PageExc {
        let profile = self.profile;
        self.lift.exc.get_or_init(|| {
            let in_engine = profile
                .engine
                .with_generation(filter_engine::Generation::has_document_exceptions);
            let overlay = profile.overlay.as_ref().filter(|o| o.is_enabled());
            let own_engine = overlay.is_some_and(|o| {
                o.with_generation(filter_engine::Generation::has_document_exceptions)
            });
            let hit_of = |id| {
                layers.rule(id).map(|r| PageHit {
                    rule: r.raw.clone(),
                    list: (!r.list.is_empty()).then(|| r.list.clone()),
                })
            };
            // The exception of an engine that covers `page` (and, for an origin-only page, the
            // same rule `probe`).
            let engine_hit = |e: &SharedEngine, page: &str, probe: Option<&str>| {
                let h = e.document_exception(page).0?;
                if let Some(p) = probe {
                    if e.document_exception(p).0.map(|x| x.0) != Some(h.0.clone()) {
                        return None;
                    }
                }
                Some(PageHit {
                    rule: h.0,
                    list: h.1,
                })
            };
            // What covers one page (a navigation's own URL, a `Referer`, a top page).
            let eval_page = |page: &str| -> PageExc {
                let mut exc = PageExc::default();
                if page.is_empty() {
                    return exc;
                }
                // A cross-origin `Referer` names only the origin: the page the tracker knows
                // the origin shows, else only a rule that covers the whole origin counts.
                let (target, origin_only) =
                    if rtype != RequestType::Document && crate::pages::is_origin_form(page) {
                        match self.pages.page_of(self.dev, page) {
                            Some(full) => (full, false),
                            None => (page.to_string(), true),
                        }
                    } else {
                        (page.to_string(), false)
                    };
                let probe = origin_only.then(|| origin_probe(&target)).flatten();
                let e = if origin_only {
                    match probe.as_deref() {
                        Some(p) => layers.page_exceptions_covering(&[&target, p]),
                        None => return exc,
                    }
                } else {
                    layers.page_exceptions(&target)
                };
                exc.base = e.base.and_then(hit_of);
                exc.own = e.own.and_then(hit_of);
                exc.base_any = e.base_any.and_then(hit_of);
                exc.own_any = e.own_any.and_then(hit_of);
                exc.base_mask = e.base_mask;
                exc.own_mask = e.own_mask;
                // An engine-held `@@...$document` is every page-level kind at once.
                if in_engine {
                    if let Some(h) = engine_hit(&profile.engine, &target, probe.as_deref()) {
                        exc.base_mask |= ext_rules::target::ALL;
                        exc.base_any.get_or_insert_with(|| h.clone());
                        exc.base.get_or_insert(h);
                    }
                }
                if own_engine {
                    if let Some(h) = overlay.and_then(|o| engine_hit(o, &target, probe.as_deref()))
                    {
                        exc.own_mask |= ext_rules::target::ALL;
                        exc.own_any.get_or_insert_with(|| h.clone());
                        exc.own.get_or_insert(h);
                    }
                }
                exc
            };
            let exc = if rtype == RequestType::Document {
                eval_page(url)
            } else {
                // The page that made the request lifts it on its own. The tab's top page may be
                // several (one per tab the proxy cannot tell apart): then the request is lifted
                // only when every one of them is covered.
                let gb = GbPage::lookup(self.pages, self.dev, profile, page_src, rtype);
                let tops = gb.tops();
                let from_tops = if tops.is_empty() {
                    PageExc::default()
                } else {
                    PageExc::all(tops.iter().map(|t| eval_page(t)).collect())
                };
                eval_page(page_src).or(from_tops)
            };
            exc
        })
    }
}

/// The connect-time half of a page-level lift: owned, so it can outlive the request. `own_only`
/// is whether the `$ipaddress` block to lift is one of the profile's own rules; when the page's
/// exception lifts it, `slot` receives the exception (for the log row).
#[allow(clippy::too_many_arguments)]
fn ip_lift(
    internal: Arc<Internal>,
    profile: Arc<Profile>,
    gens: ext::ExtGens,
    dev: String,
    page_src: String,
    url: String,
    rtype: RequestType,
    slot: Arc<std::sync::OnceLock<PageHit>>,
) -> ext::IpLift {
    Arc::new(move |own_only| {
        let lift = PageLift::default();
        let pc = PageCtx {
            pages: &internal.pages,
            dev: &dev,
            profile: &profile,
            lift: &lift,
        };
        match pc
            .exceptions(gens.layers(), &page_src, &url, rtype)
            .lifting(own_only)
        {
            Some(h) => {
                let _ = slot.set(h.clone());
                true
            }
            None => false,
        }
    })
}

/// [`ext::request_decision`] with the page-level exceptions applied lazily: the request is judged
/// without them first, and only a decision that blocks, redirects or rewrites it asks which
/// exception covers the page it was made from (once per request, see [`GbPage::exceptions`]) and
/// is judged again under it. The second answer comes with the exception that changed it.
#[allow(clippy::too_many_arguments)]
fn decide_lifted<'g>(
    idx: ext_rules::ExtLayers<'_>,
    url: &str,
    method: &str,
    source: &str,
    rtype: RequestType,
    headers: &HeaderMap,
    ctx: ext::DecisionCtx<'_>,
    pc: PageCtx<'g>,
    page_src: &str,
) -> (Option<ext_rules::RequestDecision>, Option<&'g PageHit>) {
    let first = ext::request_decision(idx, url, method, source, rtype, headers, ctx);
    let Some(d) = first.as_ref().filter(|_| rtype != RequestType::Document) else {
        return (first, None);
    };
    // What a page-level exception lifts: blocks, redirects, URL rewrites, and the cookie and
    // header edits of the request.
    if d.matched.is_empty() {
        return (first, None);
    }
    let exc = pc.exceptions(idx, page_src, url, rtype);
    let level = exc.level();
    if level == ext_rules::PageOff::No {
        return (first, None);
    }
    let own_only = d.matched.iter().copied().all(ext_rules::ExtLayers::is_own);
    let ctx = ext::DecisionCtx {
        page_off: level,
        ..ctx
    };
    let again = ext::request_decision(idx, url, method, source, rtype, headers, ctx);
    let hit = (again != first).then(|| exc.lifting(own_only)).flatten();
    (again, hit)
}

/// The page a request is judged by where the tab's top document matters: generic blocking rules
/// (AdGuard: the tab's top frame) and `top=` rules (uBO: the tab's hostname).
/// That is the top page a frame of the issuing page's origin was seen under, when the proxy
/// knows it, else the issuing page itself (its `Referer`, or for a navigation its own URL).
/// Resolved at most once, and only when a blocked request or a `top=` rule needs it.
struct GbPage<'a> {
    source: &'a str,
    tops: Option<(&'a crate::pages::PageTracker, &'a str)>,
    top: std::sync::OnceLock<Vec<String>>,
    /// The client's browser variant (0: unknown), see [`filter_engine::variant`].
    variant: u8,
}

impl<'a> GbPage<'a> {
    /// Judged by `source` alone.
    fn plain(source: &'a str) -> Self {
        Self {
            source,
            tops: None,
            top: std::sync::OnceLock::new(),
            variant: 0,
        }
    }

    /// The same page for a client of browser `variant`: the lists' browser-variant overlays that
    /// hold it judge the request too.
    #[must_use]
    fn with_variant(mut self, variant: u8) -> Self {
        self.variant = variant;
        self
    }

    /// Judged by the top page `pages` knows of `source` (device `dev`), and keeping that record
    /// up: while the profile has a `$genericblock` exception a frame navigation records its top
    /// page and a top-level one forgets its origin as a frame; with none nothing is kept.
    fn of(
        pages: &'a crate::pages::PageTracker,
        dev: &'a str,
        profile: &Profile,
        url: &str,
        source: &'a str,
        rtype: RequestType,
    ) -> Self {
        Self::tracked(
            profile_tracks_pages(profile),
            pages,
            dev,
            url,
            source,
            rtype,
        )
    }

    /// [`Self::of`] for a caller that already knows whether the profile has a `$genericblock`
    /// exception (`has`); with none this is [`Self::plain`], and `dev` is not looked at.
    fn tracked(
        has: bool,
        pages: &'a crate::pages::PageTracker,
        dev: &'a str,
        url: &str,
        source: &'a str,
        rtype: RequestType,
    ) -> Self {
        if !has {
            return Self::plain(source);
        }
        match rtype {
            RequestType::Document if !source.is_empty() => {
                pages.forget_top(dev, url);
                pages.note_page(dev, url);
            }
            RequestType::Subdocument if !source.is_empty() => {
                pages.note_frame_top(dev, url, source)
            }
            // A frame navigation that names no page (no `Referer`: the ad script may set
            // `referrerpolicy=no-referrer`) must not keep an earlier covered page's record of
            // this origin.
            RequestType::Subdocument => pages.forget_top(dev, url),
            _ => {}
        }
        if source.is_empty() || rtype == RequestType::Document {
            return Self::plain(source);
        }
        Self {
            tops: Some((pages, dev)),
            ..Self::plain(source)
        }
    }

    /// [`Self::of`] without the bookkeeping (the request's frame was recorded already).
    fn lookup(
        pages: &'a crate::pages::PageTracker,
        dev: &'a str,
        profile: &Profile,
        source: &'a str,
        rtype: RequestType,
    ) -> Self {
        if source.is_empty() || rtype == RequestType::Document || !profile_tracks_pages(profile) {
            return Self::plain(source);
        }
        Self {
            tops: Some((pages, dev)),
            ..Self::plain(source)
        }
    }

    /// The tab's top pages this request may belong to: the top pages the proxy saw a frame of
    /// the issuing page's origin under (several when it is a frame shared by tabs it cannot tell
    /// apart, none live when they all lapsed), else the issuing page itself (a top page is its
    /// own top: its `Referer`, or for a navigation its own URL). Empty: nothing is known.
    fn tops(&self) -> &[String] {
        self.top.get_or_init(|| {
            if self.source.is_empty() {
                return Vec::new();
            }
            match self
                .tops
                .and_then(|(pages, dev)| pages.tops_of(dev, self.source))
            {
                Some(t) => t,
                None => vec![self.source.to_string()],
            }
        })
    }

    /// The reach of the `$genericblock` exception of `g` or the profile's overlay on this page.
    fn level(&self, profile: &Profile) -> Option<filter_engine::GenericOff> {
        // Borrowed from the two live generations: no reference counts touched.
        let over =
            |bg: &filter_engine::Generation, og: Option<&filter_engine::Generation>, page: &str| {
                ext_rules::ExtLayers::new(
                    bg.aux::<ext_rules::ExtIndex>(),
                    og.and_then(|g| g.aux::<ext_rules::ExtIndex>()),
                )
                .genericblock(page)
            };
        let at = |page: &str| {
            profile.engine.with_generation(|bg| {
                match profile.overlay.as_ref().filter(|o| o.is_enabled()) {
                    Some(o) => o.with_generation(|og| over(bg, Some(og), page)),
                    None => over(bg, None, page),
                }
            })
        };
        // Generic blocking rules are off only where every top the request may belong to is
        // covered (`None` is the smallest reach); with no top known the page itself is asked.
        match self.tops() {
            [] => at(self.source),
            tops => tops.iter().map(|t| at(t)).min().flatten(),
        }
    }
}

/// A second engine that a request needs and nothing has built yet: the engine (for its loaded
/// resources) and the generation that holds it.
struct NeedSpecific {
    engine: Arc<SharedEngine>,
    generation: Arc<filter_engine::Generation>,
}

impl NeedSpecific {
    /// Build it on the blocking pool, so no async worker waits for the deserialization.
    async fn build(self) {
        // A failed task leaves the engine unbuilt: the caller then builds it itself, still right.
        let _ = tokio::task::spawn_blocking(move || {
            self.engine.ensure_specific(&self.generation);
        })
        .await;
    }
}

/// [`apply_overlay`] for a request made by `page`: `$genericblock` exceptions of either engine
/// (the lists and custom rules, the profile's own rules) switch the generic blocking rules of
/// both off, as one filter set would. `Err`: the overlay's second engine is needed and not built.
fn apply_overlay_on(
    profile: &Profile,
    base: filter_engine::MatchResult,
    q: &filter_engine::Query<'_>,
    page: &GbPage<'_>,
) -> std::result::Result<(filter_engine::MatchResult, bool), NeedSpecific> {
    let Some(ov) = profile.overlay.as_ref().filter(|o| o.is_enabled()) else {
        return Ok((base, false));
    };
    let (o, og) = ov
        .check_gen_deferred_gb_ready_q(q, &|_| page.level(profile))
        .map_err(|generation| NeedSpecific {
            engine: ov.clone(),
            generation,
        })?;
    let o = ov.merge_variants(&og, page.variant, q, o);
    Ok(overlay_tail(ov, base, q, o))
}

/// What the overlay's verdict `o` makes of the base's.
fn overlay_tail(
    ov: &SharedEngine,
    base: filter_engine::MatchResult,
    q: &filter_engine::Query<'_>,
    o: filter_engine::MatchResult,
) -> (filter_engine::MatchResult, bool) {
    if o.blocked || o.exception_rule.is_some() {
        return (o, true);
    }
    // An exception-only overlay rule is only reported by the engine next to a block it
    // overrides, so when the base blocked, ask the overlay for its exceptions explicitly.
    if base.blocked {
        if let Some(req) = q.request() {
            let r = ov.engine().check_network_request_subset(req, false, true);
            if !r.matched {
                if let Some(rule) = r.exception {
                    return (filter_engine::MatchResult::allowed_by_exception(rule), true);
                }
            }
        }
    }
    (base, false)
}

/// The verdict of both of the profile's engines for a request made by `page`, with the generic
/// blocking rules left out when a `$genericblock` exception covers it (see [`apply_overlay_on`]);
/// the extended-rule indexes of both engines come back as an [`ext::ExtGens`] snapshot. A second engine that is not
/// built yet is built on the blocking pool first (never on the worker), and the request is judged
/// again, so the verdict is the same one a warm engine gives.
async fn judge_on(
    profile: &Profile,
    url: &str,
    source: &str,
    rtype: &str,
    page: &GbPage<'_>,
) -> (filter_engine::MatchResult, ext::ExtGens) {
    // Each round builds at least one engine, and a profile has two; the last one builds inline.
    // (The query holds a cell that is not `Sync`, so it lives inside a round, never across the
    // await.)
    for _ in 0..3 {
        let need = {
            let q = filter_engine::Query::new(url, source, rtype);
            match try_judge_on(profile, &q, page) {
                Ok(v) => return v,
                Err(need) => need,
            }
        };
        need.build().await;
    }
    let q = filter_engine::Query::new(url, source, rtype);
    let (base, g) = profile
        .engine
        .check_gen_deferred_gb_q(&q, &|_| page.level(profile));
    let base = profile.engine.merge_variants(&g, page.variant, &q, base);
    let (v, own) = match apply_overlay_on(profile, base.clone(), &q, page) {
        Ok(v) => v,
        Err(need) => {
            need.engine.ensure_specific(&need.generation);
            apply_overlay_on(profile, base.clone(), &q, page).unwrap_or((base, false))
        }
    };
    (v, gens_of(profile, g, own).with_variant(page.variant))
}

/// The extended-rule snapshot of one judgement: the base generation it was made with, the
/// profile's own overlay (when it holds something that acts on requests or responses) and whether the verdict
/// is the overlay engine's. Nothing is looked up for a profile without an overlay.
fn gens_of(
    profile: &Profile,
    base: Arc<filter_engine::Generation>,
    own_verdict: bool,
) -> ext::ExtGens {
    ext::ExtGens::new(
        base,
        profile
            .overlay
            .as_ref()
            .filter(|o| o.is_enabled())
            .map(|o| o.generation()),
        own_verdict,
    )
}

fn try_judge_on(
    profile: &Profile,
    q: &filter_engine::Query<'_>,
    page: &GbPage<'_>,
) -> std::result::Result<(filter_engine::MatchResult, ext::ExtGens), NeedSpecific> {
    let (base, g) = profile
        .engine
        .check_gen_deferred_gb_ready_q(q, &|_| page.level(profile))
        .map_err(|generation| NeedSpecific {
            engine: profile.engine.clone(),
            generation,
        })?;
    let base = profile.engine.merge_variants(&g, page.variant, q, base);
    let (v, own) = apply_overlay_on(profile, base, q, page)?;
    Ok((v, gens_of(profile, g, own).with_variant(page.variant)))
}

/// Merge overlay cosmetic resources into the base's. The overlay wins: its `site#@#selector`
/// exceptions cancel the base's hides of that selector, and its `$generichide` exception makes
/// the page generic-hide free.
///
/// Limits of the engine API, deliberately documented in `docs/PROFILES.md`: only host-scoped
/// overlay exceptions are visible here (a bare `#@#.x` is resolved inside the overlay engine
/// alone), an overlay exception cannot cancel a base *procedural* filter, and `$generichide`
/// cannot strip the non-class/id "misc" generic selectors already in the base's static list;
/// `$elemhide`, `$specifichide` and `$jsinject` are not understood by the engine at all (base or
/// overlay); the caller applies them to the merged result with [`mask_cosmetics`].
fn merge_cosmetics(base: &mut filter_engine::Cosmetics, ov: filter_engine::Cosmetics) {
    if !ov.exceptions.is_empty() {
        base.hide_selectors.retain(|s| !ov.exceptions.contains(s));
    }
    base.hide_selectors.extend(ov.hide_selectors);
    base.procedural_actions.extend(ov.procedural_actions);
    if !ov.injected_script.is_empty() {
        if !base.injected_script.is_empty() {
            base.injected_script.push('\n');
        }
        base.injected_script.push_str(&ov.injected_script);
    }
    base.generichide |= ov.generichide;
    base.exceptions.extend(ov.exceptions);
}

/// Apply the page-scoped exception bits (`ext_rules::target`) to the cosmetic engine's output:
/// `$elemhide` drops every hide and the observer; `$specifichide` keeps only the generic hides
/// (`generic`, evaluated lazily: the selectors a host without rules gets); `$jsinject` drops the
/// scriptlets. (`$content` is HTML filtering and `$replace`, not scriptlets, as in AdGuard.)
pub(crate) fn mask_cosmetics(
    cos: &mut filter_engine::Cosmetics,
    disabled: u32,
    generic: impl FnOnce() -> Vec<String>,
) {
    use ext_rules::target::{GENERICHIDE, JS, PCSS, SCRIPTLET, SNIPPET, SPECIFICHIDE};
    let ghide = disabled & GENERICHIDE != 0;
    if disabled & PCSS != 0 {
        // `$elemhide`: nothing is hidden.
        cos.hide_selectors.clear();
        cos.procedural_actions.clear();
        cos.generichide = true;
    } else if disabled & SPECIFICHIDE != 0 {
        // `$specifichide` keeps the generic hides; together with `$generichide` (which is what
        // `$elemhide` means) nothing is left.
        cos.hide_selectors = if ghide || cos.generichide {
            Vec::new()
        } else {
            let mut g = generic();
            // the page's own `#@#` exceptions still cancel generic hides
            g.retain(|s| !cos.exceptions.contains(s));
            g
        };
        cos.procedural_actions.clear();
        cos.generichide |= ghide;
    } else if ghide {
        // The engine's generic hides go, the page's own stay; no class / id observer either.
        let generic = generic();
        cos.hide_selectors.retain(|s| !generic.contains(s));
        cos.generichide = true;
    }
    if disabled & (JS | SCRIPTLET | SNIPPET) != 0 {
        cos.injected_script.clear();
    }
}

/// Remove the scriptlets the overlay's `#@#+js(...)` exceptions name (`exceptions`: their texts)
/// from the lists' engine output; an empty text removes them all. The scriptlet's call is
/// resolved the way the engine resolves a rule's, so its block can be found in the output (the
/// shared helper functions it pulled in stay, unused).
fn cancel_scriptlets(
    cos: &mut filter_engine::Cosmetics,
    exceptions: &[&str],
    engine: &filter_engine::SharedEngine,
) {
    if cos.injected_script.is_empty() {
        return;
    }
    for text in exceptions {
        if text.is_empty() {
            cos.injected_script.clear();
            return;
        }
        // Parsed by the engine itself, so quoting, escaped commas and aliases read as they do in
        // the lists' rule.
        if let Some(js) = engine.scriptlet_for_text(text) {
            // The call's block is the last `try { ... } catch` of what the engine emits for it.
            if let Some(i) = js.rfind("try {\n") {
                cos.injected_script = cos.injected_script.replace(&js[i..], "");
            }
        }
    }
}

/// Drop a layer's entries from a list the lists' came first in and the own layer's `own` entries
/// close, then, when both layers' entries are left, the repeats (the same text from both layers
/// is applied once). `own` is left as the count of the own entries that remain.
fn clear_layers<T: PartialEq>(v: &mut Vec<T>, own: &mut usize, drop_lists: bool, drop_own: bool) {
    if *own == 0 && !drop_lists && !drop_own {
        return;
    }
    let mut split = v.len() - (*own).min(v.len());
    if drop_own {
        v.truncate(split);
        *own = 0;
    }
    if drop_lists {
        v.drain(..split.min(v.len()));
        split = 0;
    }
    let mut i = split;
    while i < v.len() {
        if v[..i].contains(&v[i]) {
            v.remove(i);
            *own -= 1;
        } else {
            i += 1;
        }
    }
}

/// The hides a host with no rules of its own gets from both of the profile's engines (the generic
/// ones): what `$specifichide` leaves.
fn generic_hides(
    engine: &filter_engine::SharedEngine,
    overlay: Option<&filter_engine::SharedEngine>,
) -> Vec<String> {
    const NO_RULES: &str = "https://argus-generic-hide.invalid/";
    let mut c = engine.cosmetic_for(NO_RULES);
    if let Some(ov) = overlay.filter(|o| o.is_enabled()) {
        merge_cosmetics(&mut c, ov.cosmetic_for(NO_RULES));
    }
    c.hide_selectors
}

/// Selectors one of the profile's engines gives the page through a rule of its own host that the
/// other engine has as a generic rule (a user's `site##div[x]` over a list's `##div[x]`, or the
/// reverse): the page's own, though neither engine's overlap table (built against its own generic
/// rules) can tell.
fn cross_overlap(
    base: &filter_engine::SharedEngine,
    overlay: &filter_engine::SharedEngine,
    url: &str,
) -> Vec<String> {
    let own = |e: &filter_engine::SharedEngine, other: &filter_engine::SharedEngine| {
        let other_g = other.generic_cosmetics();
        if other_g.is_empty() {
            return Vec::new();
        }
        let g = e.generic_cosmetics();
        let c = e.cosmetic_for(url);
        c.hide_selectors
            .into_iter()
            .chain(c.procedural_actions)
            .filter(|s| !g.contains(s) && other_g.contains(s))
            .collect::<Vec<_>>()
    };
    let mut out = own(overlay, base);
    out.extend(own(base, overlay));
    out
}

/// What the engines decided about a request that goes on to a connection of its own.
#[derive(Default)]
pub struct UpgradeVerdict {
    pub blocked: bool,
    /// The `$ipaddress` check to run on the connected address, when a rule can apply.
    pub ip_check: Option<Arc<ext::IpCheck>>,
    /// The engine's verdict held an exception: it cancels a DNS block that is not `$important`.
    pub dns_excepted: bool,
}

/// Is filtering off for the page at `url` in either of the profile's engines: the per-site
/// switch, or an `@@...$document` exception? `$urlskip` then does nothing (as in uBO).
pub(crate) fn urlskip_suppressed(profile: &Profile, url: &str) -> bool {
    let probe = SharedEngine::site_probe(url);
    profile.engine.site_off_with(&probe)
        || document_excepted(&profile.engine, url)
        || profile.overlay.as_ref().is_some_and(|o| {
            o.site_off_with(&probe) || (o.is_enabled() && document_excepted(o, url))
        })
}

/// Does an exception of the profile's engines (the lists', or its own rules) match the request?
/// The engine reports an exception only inside a verdict it would have blocked; this asks alone.
pub(crate) fn engine_excepts(profile: &Profile, url: &str, source: &str, rtype: &str) -> bool {
    let q = filter_engine::Query::new(url, source, rtype);
    profile.engine.request_exception(&q)
        || profile
            .overlay
            .as_ref()
            .is_some_and(|o| o.request_exception(&q))
}

/// Is Argus switched off for the page at `url` (the per-site switch, in either engine)? That, and
/// neither an `@@...$document` exception nor any other exception a list may carry (`@@*$domain=x`),
/// is what outranks a per-site switch (see `switches`).
pub(crate) fn site_off(profile: &Profile, url: &str) -> bool {
    let probe = SharedEngine::site_probe(url);
    profile.engine.site_switched_off_with(&probe)
        || profile
            .overlay
            .as_ref()
            .is_some_and(|o| o.site_switched_off_with(&probe))
}

/// Can the request be shown to be a top-level navigation? Only Fetch Metadata says so reliably
/// (`Sec-Fetch-Dest: document`): `Upgrade-Insecure-Requests` and `Accept` are sent for frames
/// too. Clients without Fetch Metadata (non-browsers, very old browsers) are never skipped.
fn is_top_level_navigation(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|d| d.eq_ignore_ascii_case("document"))
}

/// The lowercase host of a URL (empty when it has none).
fn url_host(u: &str) -> String {
    url::Url::parse(u)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default()
}

/// The pop-up check as the extension hub sees the proxy (held weakly: the proxy owns the hub).
struct ProxyPopJudge(Weak<ProxyContext>);

impl crate::ext_bridge::PopJudge for ProxyPopJudge {
    fn judge(
        &self,
        _session: u64,
        slot: Option<&ProfileSlot>,
        chk: &crate::ext_bridge::PopCheck,
    ) -> crate::ext_bridge::PopJudged {
        self.0
            .upgrade()
            .map(|c| c.judge_popup(slot, chk))
            .unwrap_or_default()
    }

    fn resolve(&self, pinned: Option<u64>) -> Option<ProfileSlot> {
        let c = self.0.upgrade()?;
        let t = c.profiles().table();
        match pinned {
            Some(p) => t.slot(p).cloned(),
            // `slots()` lists the default once more than the table's by-id map does.
            None => t
                .slots()
                .all(|s| Arc::ptr_eq(s, t.default_slot()))
                .then(|| t.default_slot().clone()),
        }
    }

    fn closed(
        &self,
        session: u64,
        p: &crate::ext_bridge::PendingClose,
        outcome: crate::ext_bridge::PopOutcome,
        _why: Option<&str>,
    ) {
        if let Some(c) = self.0.upgrade() {
            c.log_popup_closed(session, p, outcome);
        }
    }
}

fn document_excepted(engine: &filter_engine::SharedEngine, url: &str) -> bool {
    engine.document_excepted(url).0
}

/// Scriptlet names that run arbitrary code and so need a trusted list (also via `ubo-`).
fn is_trusted_name(name: &str) -> bool {
    name.strip_prefix("ubo-")
        .unwrap_or(name)
        .starts_with("trusted-")
}

/// AdGuard's `#$?#sel { remove: true }`: the style block that means "remove the element".
fn is_remove_style(style: &str) -> bool {
    let n: String = style
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ';')
        .collect();
    n.eq_ignore_ascii_case("remove:true")
}

/// Generic hide selectors for the classes and ids a page reports, from both of the profile's
/// engines: the base's minus the overlay's exceptions, plus the overlay's own; nothing when
/// either engine excepts the page from generic hiding.
pub(crate) fn dynamic_selectors(
    profile: &Profile,
    url: &str,
    classes: &[String],
    ids: &[String],
    variant: u8,
) -> Vec<String> {
    // A `$generichide` exception of the profile's own rules switches both engines' generic hides
    // off; one of the lists' only the lists'.
    let gens = profile.ext_gens();
    if gens.own_layers().generichide(url) {
        return Vec::new();
    }
    let mut out = if gens.lists_layers().generichide(url) {
        Vec::new()
    } else {
        profile
            .engine
            .dynamic_hide_selectors(url, classes, ids, variant)
    };
    let Some(ov) = &profile.overlay else {
        return out;
    };
    if !ov.is_enabled() {
        return out;
    }
    let cos = ov.cosmetic_for_variant(url, variant);
    if cos.generichide {
        return Vec::new();
    }
    out.retain(|s| !cos.exceptions.contains(s));
    for s in ov.dynamic_hide_selectors(url, classes, ids, variant) {
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

/// Replacement upstream clients, built but not yet installed.
pub struct PreparedUpstream {
    client: UpstreamClient,
    strict: UpstreamClient,
    opts: UpstreamOptions,
    proxy: Option<Arc<crate::upstream_proxy::ProxyEndpoint>>,
}

/// Shared per-process filtering + forwarding context, cloned (via `Arc`) into every connection.
pub struct ProxyContext {
    engine: Arc<SharedEngine>,
    /// The pooled upstream client; replaced when its timeouts change (requests in flight keep
    /// the old one).
    client: ArcSwap<UpstreamClient>,
    /// The live upstream proxy (empty: connect directly), shared by every dialer.
    proxy: Arc<crate::upstream_proxy::ProxyHandle>,
    /// The options the clients were built from, for rebuilding.
    upstream_opts: parking_lot::Mutex<Option<UpstreamOptions>>,
    /// The default profile's slot (also held by the profile table).
    default_slot: ProfileSlot,
    /// Device-to-profile table; holds only the default profile until something publishes.
    profiles: Profiles,
    /// The profile and device store and the builder that compiles it into `profiles` (set once
    /// at startup; see [`Self::set_profile_service`]).
    /// Hosts excluded from interception / filtering (see `common::bypass`).
    bypass: std::sync::OnceLock<Arc<common::bypass::BypassEngine>>,
    /// Per-host Extended Validation verdicts.
    ev: crate::ev::EvCache,
    profile_store: std::sync::OnceLock<Arc<common::profile_store::ProfileStore>>,
    profile_builder: std::sync::OnceLock<Arc<crate::profile_build::ProfileBuilder>>,
    /// Refuse explicit-proxy connections without a known device token (`407`).
    require_device_token: std::sync::atomic::AtomicBool,
    /// Upstream request timeout in milliseconds; 0 disables it.
    request_timeout_ms: Arc<AtomicU64>,
    /// Code-only upstream dial override (tests/controlled setups); shared by the HTTP client and
    /// the WebSocket dialer. Never read from config.
    resolve_all_to: Option<IpAddr>,
    /// Destination policy for every upstream dial.
    policy: Arc<DestPolicy>,
    /// The web server, for in-process handoff of requests to the web UI endpoint.
    web_server: parking_lot::RwLock<Option<Arc<dyn crate::self_route::WebUiHandoff>>>,
    /// Client for requests aimed at the proxy's own ports (see [`build_strict_upstream_client`]).
    strict_client: ArcSwap<UpstreamClient>,
    /// The `/__adblock__/` endpoints and their state.
    internal: Arc<Internal>,
    /// Optional per-response transforms (extended rules), see [`crate::rewrite`].
    transform_source: ArcSwap<Option<Arc<dyn TransformSource>>>,
    /// Leave bodies alone when the origin says `Cache-Control: no-transform` (header-only edits
    /// still apply). Many CDNs set it on everything, hence the switch.
    respect_no_transform: std::sync::atomic::AtomicBool,
    /// Neutralise service workers on filtered sites (see `AdblockSettings::guard_service_workers`).
    guard_service_workers: std::sync::atomic::AtomicBool,
    /// `privacy.cookie_provenance`, live; read by the cookie recorder.
    cookie_provenance: Arc<std::sync::atomic::AtomicBool>,
    /// `proxy.block_response` (0 = fail, 1 = synthetic), live.
    block_response: std::sync::atomic::AtomicU8,
    /// `proxy.close_popups`, live: answer a pop-up check with `close:true` when a rule matches.
    close_popups: std::sync::atomic::AtomicBool,
    /// CNAME uncloaking (`[adblock.cname]`), live.
    cname: crate::cname::Uncloak,
    /// Recent upstream failures of aborted requests, by `host:port`: a browser retries an
    /// aborted HTTP/1 request on a reused socket, and the retry must fail fast, not dial (and
    /// count a fault) again.
    recent_unreachable: std::sync::Mutex<
        std::collections::HashMap<String, (std::time::Instant, filter_engine::ErrorKind)>,
    >,
    /// Hosts the guard leaves alone (exact or `*.suffix`).
    guard_exempt: ArcSwap<Vec<String>>,
    /// Live Stealth Mode settings (shared with the web API, which swaps them on save).
    stealth: Arc<ArcSwap<common::config::StealthSettings>>,
    /// Upstream certificates seen by the upstream clients (shared with the web API).
    certs: Arc<common::certstore::CertStore>,
    /// Probe handshakes to learn why an upstream certificate was rejected (when built from
    /// options).
    prober: Option<Arc<crate::upstream::CertProber>>,
    /// The live trusted root set (when built from options).
    roots: Option<Arc<crate::roots::RootsHandle>>,
}

impl ProxyContext {
    /// `adblock_enabled == false` disables the engine at startup; afterwards the on/off state is
    /// the engine's live flag (see [`Self::set_adblock_enabled`]), so UI toggles take effect.
    pub fn new(engine: Arc<SharedEngine>, adblock_enabled: bool) -> Self {
        let opts = UpstreamOptions::default();
        let client = build_upstream_client(&opts).expect("default upstream client");
        let strict = build_strict_upstream_client(&opts).expect("default upstream client");
        Self::with_clients(engine, client, strict, adblock_enabled)
    }

    fn with_clients(
        engine: Arc<SharedEngine>,
        client: UpstreamClient,
        strict: UpstreamClient,
        adblock_enabled: bool,
    ) -> Self {
        if !adblock_enabled {
            engine.set_enabled(false);
        }
        let default_slot = default_profile_slot(engine.clone());
        Self {
            engine,
            strict_client: ArcSwap::from_pointee(strict),
            policy: Arc::default(),
            web_server: parking_lot::RwLock::new(None),
            upstream_opts: parking_lot::Mutex::new(None),
            proxy: Default::default(),
            client: ArcSwap::from_pointee(client),
            profiles: Profiles::new(default_slot.clone()),
            default_slot,
            bypass: std::sync::OnceLock::new(),
            ev: Default::default(),
            profile_store: std::sync::OnceLock::new(),
            profile_builder: std::sync::OnceLock::new(),
            require_device_token: std::sync::atomic::AtomicBool::new(false),
            request_timeout_ms: Arc::new(AtomicU64::new(DEFAULT_REQUEST_TIMEOUT_MS)),
            resolve_all_to: None,
            internal: Arc::new(Internal::new()),
            transform_source: ArcSwap::from_pointee(Some(Arc::new(ext::ExtTransformSource))),
            respect_no_transform: std::sync::atomic::AtomicBool::new(false),
            guard_service_workers: std::sync::atomic::AtomicBool::new(true),
            cookie_provenance: Arc::default(),
            block_response: std::sync::atomic::AtomicU8::new(0),
            close_popups: std::sync::atomic::AtomicBool::new(true),
            cname: Default::default(),
            recent_unreachable: Default::default(),
            guard_exempt: ArcSwap::from_pointee(Vec::new()),
            stealth: Arc::default(),
            certs: Default::default(),
            prober: None,
            roots: None,
        }
    }

    /// Attach (or detach) the userscripts of the default profile. Live: connections hold the
    /// profile slot, so the next request sees them.
    pub fn set_userscripts(&self, manager: Option<Arc<userscript_engine::UserscriptManager>>) {
        let slot = &self.default_slot;
        slot.store(Arc::new(
            slot.load()
                .with(|p| *p = p.clone().with_userscripts(manager)),
        ));
    }

    /// Live master switch for userscript injection (and the `us/`, `gm/v1/` routes). The next
    /// document sees it.
    pub fn set_userscripts_enabled(&self, on: bool) {
        self.internal.us_enabled.store(on, Ordering::Relaxed);
    }

    /// The live userscript switch, for the web API to flip on save.
    pub fn userscripts_enabled_handle(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.internal.us_enabled.clone()
    }

    /// Live switch for cookie provenance recording.
    pub fn set_cookie_provenance(&self, on: bool) {
        self.cookie_provenance.store(on, Ordering::Relaxed);
        if !on {
            filter_engine::cookie_log().clear();
        }
    }

    /// The live cookie-provenance switch, for the web API to flip on save.
    pub fn cookie_provenance_handle(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.cookie_provenance.clone()
    }

    /// What to do about service workers on sites that get userscripts.
    pub fn set_service_worker_policy(&self, p: common::config::ServiceWorkerPolicy) {
        self.internal.gm.set_sw_policy(p);
    }

    /// Configure the in-page panel (reserved host, global switch, dashboard link) and the
    /// per-site blocking backend.
    pub fn configure_panel(
        &self,
        cfg: crate::panel::PanelConfig,
        blocking: Option<Arc<dyn crate::panel::SiteBlocking>>,
    ) {
        self.internal.panel.configure(cfg);
        self.internal.panel.set_site_blocking(blocking);
    }

    /// Attach the script control of the default profile (see [`crate::scriptctl`]). Live, like
    /// [`Self::set_userscripts`].
    pub fn set_script_control(&self, control: Option<Arc<crate::scriptctl::ScriptControl>>) {
        let slot = &self.default_slot;
        slot.store(Arc::new(slot.load().with(|p| p.script_control = control)));
    }

    /// Documents currently holding unfetched userscript bundle URLs (bounded; for tests/metrics).
    pub fn userscript_docs(&self) -> usize {
        self.internal.gm.docs.len()
    }

    /// Scriptlet names that pages reported as unsupported (no uBO equivalent), with report counts.
    pub fn unsupported_scriptlets(&self) -> Vec<(String, u64)> {
        self.internal.unsupported_scriptlets()
    }

    /// Honour `Cache-Control: no-transform` on responses (default on).
    /// Live switch for the service-worker guard.
    pub fn set_guard_service_workers(&self, on: bool) {
        self.guard_service_workers.store(on, Ordering::Relaxed);
    }

    /// How long, and how many, upstream failures are remembered.
    const UNREACHABLE_TTL: Duration = Duration::from_secs(10);
    const UNREACHABLE_CAP: usize = 1024;

    fn recent_failure(&self, key: &str) -> Option<filter_engine::ErrorKind> {
        let map = self.recent_unreachable.lock().ok()?;
        map.get(key)
            .filter(|(t, _)| t.elapsed() < Self::UNREACHABLE_TTL)
            .map(|(_, k)| *k)
    }

    fn note_failure(&self, key: String, kind: filter_engine::ErrorKind) {
        let Ok(mut map) = self.recent_unreachable.lock() else {
            return;
        };
        if map.len() >= Self::UNREACHABLE_CAP {
            map.retain(|_, (t, _)| t.elapsed() < Self::UNREACHABLE_TTL);
            if map.len() >= Self::UNREACHABLE_CAP {
                map.clear();
            }
        }
        map.insert(key, (std::time::Instant::now(), kind));
    }

    /// Live switch for how blocked requests are answered (`proxy.block_response`).
    pub fn set_block_response(&self, mode: common::config::BlockResponse) {
        self.block_response.store(
            matches!(mode, common::config::BlockResponse::Synthetic) as u8,
            Ordering::Relaxed,
        );
    }

    /// Live switch for closing the tabs of pop-ups and pop-unders a rule blocks
    /// (`proxy.close_popups`).
    pub fn set_close_popups(&self, on: bool) {
        self.close_popups.store(on, Ordering::Relaxed);
        // Extensions stop asking while it is off.
        self.internal.gm.ext().set_close_popups(on);
    }

    pub fn close_popups(&self) -> bool {
        self.close_popups.load(Ordering::Relaxed)
    }

    /// Install the pop-up check on the extension hub (it holds the proxy weakly).
    pub fn install_pop_judge(self: &Arc<Self>) {
        self.internal
            .gm
            .ext()
            .set_pop_judge(Arc::new(ProxyPopJudge(Arc::downgrade(self))));
    }

    /// Should the extension close the tab a `popcheck` is about? Every doubt answers no: the
    /// setting is off, the session's profile is unknown or ambiguous (`slot` is `None`), Argus is
    /// off for the page of either tab (or the opener's earlier page), an exception wins, or no
    /// `$popup` / `$popunder` rule blocks it. A pop-under also needs the extension's click guard
    /// and a navigation the user did not make (`guarded`, `nav`).
    pub fn judge_popup(
        &self,
        slot: Option<&crate::request_ctx::ProfileSlot>,
        chk: &crate::ext_bridge::PopCheck,
    ) -> crate::ext_bridge::PopJudged {
        let none = crate::ext_bridge::PopJudged::default();
        if !self.close_popups() {
            return none;
        }
        let Some(slot) = slot else {
            return none;
        };
        let profile = slot.load();
        if !profile.engine.is_enabled() {
            return none;
        }
        let was = chk.opener_was.as_deref();
        // Argus off for either page ends it all; `@@...$document` is judged below with the
        // rules, not for the switch (uBO `popupMatch`: only `isTrustedSite` comes before it).
        let argus_off = |u: &str| site_off(&profile, u);
        if argus_off(&chk.target) || argus_off(&chk.opener) || was.is_some_and(argus_off) {
            return none;
        }
        // Argus's own pages (web UI, panel host) are never a pop-up or a pop-under.
        let hub = self.internal.gm.ext();
        if hub.own_url(&chk.target)
            || hub.own_url(&chk.opener)
            || was.is_some_and(|u| hub.own_url(u))
        {
            return none;
        }
        // `no-popups` for the opener's site closes every pop-up it opens, rule or no rule, and
        // before any exception is looked at (uBO `popupMatch` checks the switch first, and only
        // for `popup`, never a pop-under). The extension's clicked-link refusal still comes first.
        if chk.kind == ext::PopKind::Popup {
            if let Some(hit) = crate::switches::lookup(
                &profile,
                common::switches::bits::POPUPS,
                &chk.opener,
                &chk.opener,
            ) {
                return crate::ext_bridge::PopJudged {
                    close: true,
                    rule: Some((hit.rule(common::switches::Switch::Popups), None)),
                };
            }
        }
        let off = |u: &str| urlskip_suppressed(&profile, u);
        if off(&chk.target) || off(&chk.opener) || was.is_some_and(off) {
            return none;
        }
        if chk.kind == ext::PopKind::Popunder && was.is_none() {
            return none;
        }
        // Same precedence as the request path: the lists' rules and the profile's own judged as
        // two layers, with the network engines' exception (and whose it is) in front of them.
        let (url, source) = match chk.kind {
            ext::PopKind::Popup => (chk.target.as_str(), chk.opener.as_str()),
            ext::PopKind::Popunder => (chk.opener.as_str(), chk.target.as_str()),
        };
        let q = filter_engine::Query::new(url, source, RequestType::Document.as_str());
        let (v, own_engine) = apply_overlay_from(&profile, profile.engine.check_deferred_q(&q), &q);
        let gens = gens_of(&profile, profile.engine.generation(), own_engine);
        let idx = gens.layers();
        let Some((id, r)) =
            ext::pop_verdict(idx, chk.kind, &chk.target, &chk.opener, gens.excepted(&v))
                .and_then(|id| idx.rule(id).map(|r| (id, r)))
        else {
            return none;
        };
        // A page-level `$urlblock` / `$document` exception of the page that opened the window
        // (the opener, and the page a pop-under left) lifts the block: the lists' exception the
        // lists' rule, the profile's own either's. (An engine-held `@@$document` ended the check
        // above.)
        let own_block = ext_rules::ExtLayers::is_own(id);
        if [Some(chk.opener.as_str()), was]
            .into_iter()
            .flatten()
            .any(|page| {
                let e = idx.page_exceptions(page);
                if own_block {
                    e.own.is_some()
                } else {
                    !e.is_none()
                }
            })
        {
            return none;
        }
        // A pop-under closes only when the extension had its click guard on the opener and the
        // opener did not navigate by the user's own hand.
        let close = chk.kind == ext::PopKind::Popup
            || (chk.guarded == Some(true)
                && matches!(
                    chk.nav,
                    Some(crate::ext_bridge::PopNav::Link | crate::ext_bridge::PopNav::Other)
                ));
        crate::ext_bridge::PopJudged {
            close,
            rule: Some((r.raw.clone(), (!r.list.is_empty()).then(|| r.list.clone()))),
        }
    }

    /// Log a finished pop-up check: one `TAB` event for the closed tab (blocked when the extension
    /// closed it, allowed when it kept it) and, for a close, the blocked statistics.
    pub fn log_popup_closed(
        &self,
        session: u64,
        p: &crate::ext_bridge::PendingClose,
        outcome: crate::ext_bridge::PopOutcome,
    ) {
        let blocked = outcome != crate::ext_bridge::PopOutcome::Kept;
        let profile = p.slot.load();
        let kind = p.kind.as_str();
        profile.engine.record_request(&filter_engine::EventRef {
            action: if blocked {
                filter_engine::EventAction::Blocked
            } else {
                filter_engine::EventAction::Allowed
            },
            method: "TAB",
            url: &p.closed_url,
            source_host: &url_host(&p.other_url),
            request_type: kind,
            rule: &p.rule,
            list_id: p.list.as_deref(),
            client: Some(profile.label.as_ref()),
            status: None,
            mode: filter_engine::EventMode::Explicit,
            error_kind: None,
            cert_fp: None,
            outcome: None,
            session: Some(session),
        });
        if blocked {
            profile.engine.stats_handle().record_blocked_by(
                kind,
                &url_host(&p.closed_url),
                p.list.as_deref(),
                Some(&p.rule),
            );
        }
    }

    /// Live CNAME uncloaking settings (`[adblock.cname]`); also bounds how long the resolver
    /// remembers a canonical name.
    pub fn set_cname(&self, s: &common::config::CnameSettings) {
        self.cname.set(s);
        if let Some(d) = self.dns() {
            d.set_cname_max_ttl(s.max_ttl_secs);
        }
    }

    /// `cnameIgnoreExceptions` (see [`crate::cname::Uncloak::ignores_exceptions`]).
    pub(crate) fn cname_ignores_exceptions(&self) -> bool {
        self.cname.ignores_exceptions()
    }

    /// The canonical name `host` should be judged under as well, read from the answer the dial
    /// will use (so no extra lookup), or `None` when uncloaking does not apply: see
    /// [`crate::cname::Uncloak`]. `source` is the page URL the request belongs to.
    pub(crate) async fn uncloaked_name(
        &self,
        host: &str,
        source: &str,
        is_document: bool,
    ) -> Option<String> {
        // With a code-only dial override nothing resolves the name, and a lookup would be extra.
        if !self.cname.enabled() || self.resolve_all_to.is_some() {
            return None;
        }
        let source_host = url::Url::parse(source)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        if self.cname.skip_request(host, &source_host, is_document) {
            return None;
        }
        let dns = self.dns()?;
        let r = dns.peek_canon(host).await.ok()?;
        self.cname.accept(host, r.canonical.as_deref()?)
    }

    /// After a request passed the first check: judge it again under its canonical name, with the
    /// same source and type (uBO re-runs `onBeforeSuspendableRequest` with the aliased URL,
    /// vapi-background-ext.js:200-218). A block is answered like any other (`block_response`) and
    /// logged with the rule `cname:<canonical>`.
    #[allow(clippy::too_many_arguments)]
    async fn cname_blocked(
        &self,
        rctx: &RequestCtx,
        method: &hyper::Method,
        url: &str,
        host: &str,
        rtype: RequestType,
        source: &str,
        page_src: &str,
        excepted: bool,
        headers: &HeaderMap,
        gens: Option<&ext::ExtGens>,
        budget: &ext_rules::SharedBudget,
        page_lift: &mut Option<PageHit>,
    ) -> Option<Result<Response<ProxyBody>>> {
        if excepted && self.cname.ignores_exceptions() {
            return None;
        }
        let host = host.to_ascii_lowercase();
        // A DNS rule that rewrites the name to another says what its canonical name is.
        let rewritten = crate::dnspolicy::rewritten_name(&rctx.profile.load(), rctx, &host);
        let cn = match rewritten {
            Some(c) => c,
            None => {
                self.uncloaked_name(&host, source, rtype == RequestType::Document)
                    .await?
            }
        };
        let replay = self.cname.replay_url(url, &host, &cn)?;
        let profile = rctx.profile.load();
        let has = profile_tracks_pages(&profile);
        let dev = has.then(|| device_key(rctx));
        let gb = GbPage::tracked(
            has,
            &self.internal.pages,
            dev.as_deref().unwrap_or_default(),
            url,
            source,
            rtype,
        )
        .with_variant(rctx.variant());
        let (mut verdict, replayed) =
            judge_on(&profile, &replay, source, rtype.as_str(), &gb).await;
        crate::dynamic::apply(&profile, &replay, source, rtype, &mut verdict);
        let lift = PageLift::default();
        let pc = PageCtx {
            pages: &self.internal.pages,
            dev: dev.as_deref().unwrap_or_default(),
            profile: &profile,
            lift: &lift,
        };
        // Whose block it is (the profile's own rules, or the lists'), for a page-level exception.
        let mut block_own = verdict.blocked && replayed.own_verdict();
        // Extended `$cname` rules: an `@@...$cname` exception exempts the uncloaked request (even
        // from the network engine's own block); a `$cname` block rule judges the canonical name.
        if let Some(g) = gens {
            let idx = g.layers();
            let cd =
                ext::cname_decision(idx, url, method.as_str(), source, rtype, &cn, Some(budget));
            if let Some(e) = cd.exempt {
                // A list's exemption never cancels the profile's own engine's block.
                let own_block = verdict.blocked && replayed.own_verdict();
                if ext_rules::ExtLayers::is_own(e) || !own_block {
                    return None;
                }
            }
            if let (false, Some((id, r))) = (
                verdict.blocked,
                cd.block.and_then(|id| idx.rule(id).map(|r| (id, r))),
            ) {
                verdict = filter_engine::MatchResult::blocked(r.raw.clone());
                verdict.list_id = (!r.list.is_empty()).then(|| r.list.clone());
                block_own = ext_rules::ExtLayers::is_own(id);
            }
        }
        if !verdict.blocked {
            return None;
        }
        // A page-level `$urlblock` / `$document` exception on the page that made the request
        // lifts the canonical name's block too.
        if rtype != RequestType::Document {
            if let Some(hit) = pc
                .exceptions(replayed.layers(), page_src, url, rtype)
                .lifting(block_own)
            {
                page_lift.get_or_insert_with(|| hit.clone());
                return None;
            }
        }
        debug!("Blocked {url} ({}) by CNAME {cn}", rtype.as_str());
        let block_mode = self.block_response();
        let abort_redirect = verdict.redirect_resource().is_some()
            && crate::redirect::aborts_redirect(block_mode, headers);
        let outcome = if abort_redirect {
            filter_engine::EventOutcome::Aborted
        } else if verdict.redirect_resource().is_some() {
            filter_engine::EventOutcome::Redirected
        } else {
            log_outcome(block_mode, rtype)
        };
        // The log shows the canonical name as the reason; statistics keep the rule and list that
        // matched it.
        let mut logged = verdict;
        logged.via_cname = Some(cn.to_string());
        let logged = profile.engine.record_verdict_meta(
            logged,
            url,
            source,
            rtype.as_str(),
            &profile.label,
            method.as_str(),
            event_mode(rctx),
            Some(outcome),
            rctx.ext,
        );
        if let Some(sc) = &profile.script_control {
            count_page_block(sc, source);
        }
        if abort_redirect {
            return Some(Err(Error::blocked()));
        }
        if let Some(res) = logged.redirect_resource() {
            let origin = headers
                .get(hyper::header::ORIGIN)
                .and_then(|v| v.to_str().ok());
            return Some(Ok(redirect_response(res, origin)));
        }
        Some(block_outcome(block_mode, rtype, &logged, url).into_result())
    }

    /// A top-level navigation that a `$urlskip` rule matches is answered with a redirect straight
    /// to the destination the rule extracts (see [`ext::skip_target`]); logged as
    /// `skipped to <host>` with the rule and its list. `blocked`: something else blocks the
    /// request (only `-blocked` rules then apply). `budget`: the request's regex allowance.
    #[allow(clippy::too_many_arguments)]
    fn urlskip_answer(
        &self,
        rctx: &RequestCtx,
        profile: &Profile,
        idx: ext_rules::ExtLayers<'_>,
        method: &hyper::Method,
        url: &str,
        blocked: bool,
        budget: &ext_rules::SharedBudget,
    ) -> Option<Response<ProxyBody>> {
        let (target, id) = ext::skip_target(idx, url, method.as_str(), blocked, Some(budget))?;
        // Where filtering is off for the page (the per-site switch, or an `@@...$document`
        // exception) nothing is skipped.
        if urlskip_suppressed(profile, url) {
            return None;
        }
        let parsed = idx.rule(id);
        let note = format!(
            "skipped to {}: {}",
            filter_engine::RequestMatcher::host_of(&target),
            parsed.map_or("", |r| r.raw.as_str())
        );
        profile.engine.record_request(&filter_engine::EventRef {
            action: filter_engine::EventAction::Allowed,
            method: method.as_str(),
            url,
            source_host: "",
            request_type: RequestType::Document.as_str(),
            rule: &note,
            list_id: parsed.map(|r| r.list.as_str()).filter(|l| !l.is_empty()),
            client: Some(profile.label.as_ref()),
            status: Some(307),
            mode: event_mode(rctx),
            error_kind: None,
            cert_fp: None,
            outcome: None,
            session: rctx.ext,
        });
        Some(crate::redirect::skip_redirect(&target))
    }

    /// How blocked requests are answered right now.
    pub fn block_response(&self) -> common::config::BlockResponse {
        if self.block_response.load(Ordering::Relaxed) == 1 {
            common::config::BlockResponse::Synthetic
        } else {
            common::config::BlockResponse::Fail
        }
    }

    /// Live exempt-host list of the service-worker guard.
    pub fn set_guard_service_workers_exempt(&self, hosts: Vec<String>) {
        self.guard_exempt.store(Arc::new(hosts));
    }

    /// Is the service-worker guard off for `host` / `url`: listed host, per-site blocking off, or
    /// a `@@$document` / `$elemhide` / `$jsinject` exception?
    fn sw_guard_exempt(&self, rctx: &RequestCtx, host: &str, url: &str) -> bool {
        let h = host.to_ascii_lowercase();
        if self
            .guard_exempt
            .load()
            .iter()
            .any(|e| match e.strip_prefix("*.") {
                Some(s) => {
                    h.len() > s.len() && h.ends_with(s) && h[..h.len() - s.len()].ends_with('.')
                }
                None => *e == h,
            })
        {
            return true;
        }
        let profile = rctx.profile.load();
        let probe = SharedEngine::site_probe(url);
        if profile.engine.site_off_with(&probe)
            || profile
                .overlay
                .as_ref()
                .is_some_and(|o| o.site_off_with(&probe))
        {
            return true;
        }
        let (excepted, gen_) = profile.engine.document_excepted(url);
        if excepted {
            return true;
        }
        let gens = gens_of(&profile, gen_, false);
        let info = ext_rules::RequestInfo::new(url, "GET", ext_rules::ResourceType::Document);
        gens.layers().page_exempt(&info)
    }

    /// Replace the Stealth Mode settings; the next request uses them.
    pub fn set_stealth(&self, s: common::config::StealthSettings) {
        self.stealth.store(Arc::new(s));
    }

    /// The live settings cell, for the web API to swap on save.
    pub fn stealth_handle(&self) -> Arc<ArcSwap<common::config::StealthSettings>> {
        self.stealth.clone()
    }

    pub fn set_respect_no_transform(&self, respect: bool) {
        self.respect_no_transform.store(respect, Ordering::Relaxed);
    }

    /// Install (or clear) the source of per-response transforms (the default is the extended
    /// rule index, see [`crate::ext`]).
    pub fn set_transform_source(&self, source: Option<Arc<dyn TransformSource>>) {
        self.transform_source.store(Arc::new(source));
    }

    /// Build the context and its pooled upstream client from `opts` in one step, so the HTTP
    /// client and WebSocket dialer share the same resolve override.
    pub fn with_upstream(
        engine: Arc<SharedEngine>,
        opts: &UpstreamOptions,
        adblock_enabled: bool,
    ) -> Result<Self> {
        // One root set for every client, the prober and the WebSocket dialer.
        let mut opts = opts.clone();
        let roots = opts.roots_handle()?;
        opts.roots = Some(roots.clone());
        // One resolver for the dial and for CNAME uncloaking: both read the same cached answer.
        if opts.dns.is_none() {
            opts.dns = Some(Arc::new(crate::dns::CachedResolver::from_settings(
                &Default::default(),
            )));
        }
        let opts = &opts;
        let mut ctx = Self::with_clients(
            engine,
            build_upstream_client(opts)?,
            build_strict_upstream_client(opts)?,
            adblock_enabled,
        );
        ctx.roots = Some(roots);
        *ctx.upstream_opts.lock() = Some(opts.clone());
        ctx.policy = opts.policy.clone();
        ctx.proxy = opts.proxy.clone();
        ctx.resolve_all_to = opts.resolve_all_to;
        ctx.certs = opts.certs.clone();
        ctx.prober = Some(Arc::new(crate::upstream::CertProber::new(opts)?));
        Ok(ctx)
    }

    /// Keep the page-token key (and generated scriptlet bundles) under `dir`, so open tabs and
    /// cached HTML still work after a restart. Call before the context is shared.
    #[must_use]
    pub fn with_state_dir(mut self, dir: &std::path::Path) -> Self {
        self.internal = Arc::new(Internal::with_state_dir(dir));
        self
    }

    /// The live trusted root set, or a fresh compiled-in set with `extra_ca_paths` for a context
    /// built from a ready-made client.
    pub fn roots_handle(
        &self,
        extra_ca_paths: &[std::path::PathBuf],
    ) -> Result<Arc<crate::roots::RootsHandle>> {
        match &self.roots {
            Some(r) => Ok(r.clone()),
            None => crate::roots::RootsHandle::floor(extra_ca_paths),
        }
    }

    /// The live trusted root set, when built from options.
    pub fn roots(&self) -> Option<&Arc<crate::roots::RootsHandle>> {
        self.roots.as_ref()
    }

    /// The certificate prober, when built from options.
    pub fn prober(&self) -> Option<&Arc<crate::upstream::CertProber>> {
        self.prober.as_ref()
    }

    /// The upstream certificate store.
    pub fn certs(&self) -> &Arc<common::certstore::CertStore> {
        &self.certs
    }

    /// Replace the destination policy (for contexts built from a ready-made client).
    pub fn with_policy(mut self, policy: Arc<DestPolicy>) -> Self {
        self.policy = policy;
        self
    }

    /// Register the web server that requests to the web UI endpoint are handed to.
    pub fn set_web_server(&self, server: Arc<dyn crate::self_route::WebUiHandoff>) {
        *self.web_server.write() = Some(server);
    }

    /// The web server and whether `host:port` names the web UI endpoint such that `client` could
    /// reach it directly (see [`DestPolicy::is_web_ui`]).
    pub(crate) async fn web_ui_for(
        &self,
        host: &str,
        port: u16,
        client: std::net::IpAddr,
        client_local: Option<std::net::IpAddr>,
    ) -> Option<Arc<dyn crate::self_route::WebUiHandoff>> {
        let server = self.web_server.read().clone()?;
        self.policy
            .is_web_ui(host, port, self.resolve_all_to(), client, client_local)
            .await
            .then_some(server)
    }

    /// The live upstream proxy every dial goes through when one is on.
    pub fn proxy_handle(&self) -> &Arc<crate::upstream_proxy::ProxyHandle> {
        &self.proxy
    }

    /// Resolve and check the upstream proxy `cfg` (the fallible half of changing it live); the
    /// endpoint in force is reused when `cfg` is unchanged. `None`: no proxy.
    pub async fn prepare_proxy(
        &self,
        cfg: &common::config::UpstreamProxy,
    ) -> Result<Option<Arc<crate::upstream_proxy::ProxyEndpoint>>> {
        if !cfg.enabled {
            return Ok(None);
        }
        if let Some(cur) = self.proxy.load().filter(|c| c.same_as(cfg)) {
            return Ok(Some(cur));
        }
        let dns = self.dns().unwrap_or_else(|| {
            Arc::new(crate::dns::CachedResolver::from_settings(
                &Default::default(),
            ))
        });
        crate::upstream_proxy::ProxyEndpoint::prepare(cfg, self.policy.clone(), dns).await
    }

    /// Test `cfg` (not necessarily the one in force): connect through it to `host:port`, finish
    /// a TLS handshake, and report the time taken or why it failed.
    pub async fn test_upstream_proxy(
        &self,
        cfg: &common::config::UpstreamProxy,
        host: &str,
        port: u16,
    ) -> std::result::Result<Duration, String> {
        let mut cfg = cfg.clone();
        cfg.enabled = true;
        let ep = self
            .prepare_proxy(&cfg)
            .await
            .map_err(|e| e.to_string())?
            .ok_or("disabled")?;
        let roots = self.roots_handle(&[]).map_err(|e| e.to_string())?;
        let tls = crate::upstream::client_tls_config(roots, self.certs.clone())
            .map_err(|e| e.to_string())?;
        ep.test(
            tokio_rustls::TlsConnector::from(Arc::new(tls)),
            host,
            port,
            Duration::from_secs(10),
        )
        .await
    }

    /// [`Self::web_ui_for`] for a request on the explicit proxy listener: `host:port` naming
    /// the proxy's own explicit port is the web UI (same reach rules). Returns the web UI port
    /// too, the one to hand over.
    pub(crate) async fn web_ui_via_proxy_port(
        &self,
        host: &str,
        port: u16,
        client: std::net::IpAddr,
        client_local: Option<std::net::IpAddr>,
    ) -> Option<(Arc<dyn crate::self_route::WebUiHandoff>, u16)> {
        let ui = self.policy.web_ui_alias(port)?;
        let web = self.web_ui_for(host, ui, client, client_local).await?;
        Some((web, ui))
    }

    /// The destination policy every upstream dial is checked against.
    pub fn policy(&self) -> &Arc<DestPolicy> {
        &self.policy
    }

    /// The upstream dial override, if any (code-only).
    pub fn resolve_all_to(&self) -> Option<IpAddr> {
        self.resolve_all_to
    }

    /// What the profile's `$network` rules say about a connection to `host:port` (AdGuard KB
    /// "$network"): `known` is the remote address when the caller has it (a transparent
    /// connection's original destination, a dialled peer), else the host is resolved here
    /// through the destination policy. `None` when no rule is live, filtering is off for the
    /// connection, an upstream proxy carries the traffic (the endpoint is then the proxy's, so
    /// the rules read as not enforced), or the name does not resolve.
    pub(crate) async fn network_verdict(
        &self,
        rctx: &RequestCtx,
        host: &str,
        port: u16,
        known: Option<IpAddr>,
        limit: std::time::Duration,
    ) -> Option<NetworkHit> {
        self.network_verdict_at(rctx, host, port, known, limit)
            .await
            .0
    }

    /// [`Self::network_verdict`], and the address it judged (the one the host resolved to here,
    /// for a caller that then connects to exactly that address).
    pub(crate) async fn network_verdict_at(
        &self,
        rctx: &RequestCtx,
        host: &str,
        port: u16,
        known: Option<IpAddr>,
        limit: std::time::Duration,
    ) -> (Option<NetworkHit>, Option<IpAddr>) {
        let profile = rctx.profile.load();
        if !profile.engine.is_enabled() || !rctx.adblock_on() {
            return (None, None);
        }
        let gens = profile.ext_gens();
        let idx = gens.layers();
        if !idx.has_network_rules() {
            return (None, None);
        }
        if self.proxy.load().is_some() {
            return (None, None);
        }
        let ip = match known.or_else(|| host.trim_matches(['[', ']']).parse().ok()) {
            Some(ip) => ip,
            None => {
                match tokio::time::timeout(
                    limit,
                    self.policy.resolve(host, port, self.resolve_all_to),
                )
                .await
                {
                    Ok(Ok(a)) => a.ip(),
                    _ => return (None, None),
                }
            }
        };
        let verdict = idx.network_decision(ip, port);
        let id = match verdict {
            ext_rules::NetworkVerdict::None => return (None, Some(ip)),
            ext_rules::NetworkVerdict::Block(i) | ext_rules::NetworkVerdict::Bypass(i) => i,
        };
        let Some(r) = idx.rule(id) else {
            return (None, Some(ip));
        };
        (
            Some(NetworkHit {
                block: matches!(verdict, ext_rules::NetworkVerdict::Block(_)),
                rule: r.raw.clone(),
                list: (!r.list.is_empty()).then(|| r.list.clone()),
            }),
            Some(ip),
        )
    }

    /// Shared handle to the request timeout in milliseconds (for live settings updates).
    pub fn request_timeout_handle(&self) -> Arc<AtomicU64> {
        self.request_timeout_ms.clone()
    }

    /// The shared engine handle (used by the WS/h3 paths too).
    pub fn engine(&self) -> &Arc<SharedEngine> {
        &self.engine
    }

    /// A connection to `host:port` is tunnelled (bypassed, undecrypted, Argus off for the
    /// listener, fail-safe): only the host is visible and no response will be shaped, so a copy
    /// of it may be stored. If `no-scripting` is on for the host, its origin is no longer
    /// "cleared" (N3).
    pub(crate) fn note_tunnel(&self, rctx: &RequestCtx, host: &str, port: u16) {
        // Nothing to forget unless some site has `no-scripting` on: a profile with no table pays
        // one atomic load, no allocation.
        let profile = rctx.profile.load();
        if !crate::switches::scripting_in_use(&profile) {
            return;
        }
        let url = if port == 443 {
            format!("https://{}/", authority::url_host(host))
        } else {
            format!("https://{}:{port}/", authority::url_host(host))
        };
        crate::switches::forget_cleared(&self.internal.pages, &profile, &device_key(rctx), &url);
    }

    /// The bypass engine (built-in defaults until [`Self::set_bypass`] installs the persisted one).
    pub fn bypass(&self) -> &Arc<common::bypass::BypassEngine> {
        self.bypass.get_or_init(Default::default)
    }

    /// Whether `host:port` presents an Extended Validation certificate. Probed over the same
    /// destination policy as any other dial, with its own short timeout, and cached per
    /// `host:port`: definite answers for a long time, a failed probe only briefly (as
    /// [`crate::ev::EvVerdict::Unknown`], which callers treat as "do not decrypt"). IP literals
    /// are never EV.
    pub async fn ev_verdict(&self, host: &str, port: u16, limit: Duration) -> crate::ev::EvVerdict {
        use crate::ev::EvVerdict;
        if host.parse::<IpAddr>().is_ok() {
            return EvVerdict::NotEv;
        }
        self.ev
            .verdict(host, port, async {
                let addr = match self.policy.resolve(host, port, self.resolve_all_to).await {
                    Ok(a) => a,
                    Err(_) => return EvVerdict::Unknown,
                };
                match crate::ev::probe(host, addr, limit, self.proxy.load().as_deref()).await {
                    Some(true) => EvVerdict::Ev,
                    Some(false) => EvVerdict::NotEv,
                    None => EvVerdict::Unknown,
                }
            })
            .await
    }

    /// [`Self::ev_verdict`] for one address the name was rewritten to by a DNS rule, kept per
    /// name and address.
    pub async fn ev_verdict_at(
        &self,
        host: &str,
        ip: IpAddr,
        port: u16,
        limit: Duration,
    ) -> crate::ev::EvVerdict {
        use crate::ev::EvVerdict;
        self.ev
            .verdict_at(host, ip, port, async {
                match crate::ev::probe(
                    host,
                    std::net::SocketAddr::new(ip, port),
                    limit,
                    self.proxy.load().as_deref(),
                )
                .await
                {
                    Some(true) => EvVerdict::Ev,
                    Some(false) => EvVerdict::NotEv,
                    None => EvVerdict::Unknown,
                }
            })
            .await
    }

    /// Whether `host` is the reserved in-page panel host (answered by the proxy itself, never
    /// dialled).
    pub fn is_panel_host(&self, host: &str) -> bool {
        self.internal.panel.is_panel_host(host)
    }

    /// Install the bypass engine (once, at startup).
    pub fn set_bypass(&self, engine: Arc<common::bypass::BypassEngine>) {
        let _ = self.bypass.set(engine);
    }

    /// Close the idle upstream connections that served downstream connection `conn_id`.
    pub fn evict_conn(&self, conn_id: u64) {
        self.client.load().evict_conn(conn_id);
        self.strict_client.load().evict_conn(conn_id);
    }

    /// The client WebSocket upgrades to `port` go through (the strict one for the proxy's own
    /// ports).
    pub fn ws_client(&self, port: u16) -> UpstreamClient {
        let c = if self.policy.is_own_port(port) {
            self.strict_client.load_full()
        } else {
            self.client.load_full()
        };
        (*c).clone()
    }

    /// The shared pooled upstream client.
    pub fn client(&self) -> UpstreamClient {
        (**self.client.load()).clone()
    }

    /// Rebuild both upstream clients with new connect / read timeouts and swap them in. Requests
    /// in flight finish on the old clients. A no-op when the timeouts are unchanged or the
    /// context was built from a ready-made client.
    pub fn set_upstream_timeouts(&self, connect: Duration, read: Duration) -> Result<()> {
        let browser_like = self
            .upstream_opts
            .lock()
            .as_ref()
            .is_some_and(|o| o.browser_like);
        let prepared = self.prepare_upstream(connect, read, browser_like, self.proxy.load())?;
        self.commit_upstream(prepared);
        Ok(())
    }

    /// Build the replacement clients without installing them (the fallible half of
    /// [`Self::set_upstream_timeouts`]); `None` when nothing changes. `browser_like` picks the
    /// client: with or without the browser fingerprint. `proxy` is the upstream proxy
    /// the new clients (and, once committed, every dialer) use.
    pub fn prepare_upstream(
        &self,
        connect: Duration,
        read: Duration,
        browser_like: bool,
        proxy: Option<Arc<crate::upstream_proxy::ProxyEndpoint>>,
    ) -> Result<Option<PreparedUpstream>> {
        let guard = self.upstream_opts.lock();
        let Some(opts) = guard.as_ref() else {
            return Ok(None);
        };
        if opts.connect_timeout == Some(connect)
            && opts.read_timeout == Some(read)
            && opts.browser_like == browser_like
            && match (&proxy, self.proxy.load()) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, &b),
                _ => false,
            }
        {
            return Ok(None);
        }
        let mut next = opts.clone();
        next.browser_like = browser_like;
        next.connect_timeout = Some(connect);
        next.read_timeout = Some(read);
        Ok(Some(PreparedUpstream {
            client: build_upstream_client_via(&next, proxy.clone())?,
            strict: build_strict_upstream_client_via(&next, proxy.clone())?,
            opts: next,
            proxy,
        }))
    }

    /// Install what [`Self::prepare_upstream_timeouts`] built. Cannot fail.
    pub fn commit_upstream(&self, p: Option<PreparedUpstream>) {
        if let Some(p) = p {
            self.client.store(Arc::new(p.client));
            self.strict_client.store(Arc::new(p.strict));
            self.proxy.store(p.proxy);
            if let Some(pr) = &self.prober {
                pr.set_connect_timeout(p.opts.connect_timeout);
            }
            *self.upstream_opts.lock() = Some(p.opts);
        }
    }

    /// The caching resolver behind the upstream clients, when built from options.
    pub fn dns(&self) -> Option<Arc<crate::dns::CachedResolver>> {
        self.upstream_opts
            .lock()
            .as_ref()
            .and_then(|o| o.dns.clone())
    }

    /// The connect timeout the upstream client currently uses.
    pub fn upstream_connect_timeout(&self) -> Option<Duration> {
        self.upstream_opts
            .lock()
            .as_ref()
            .and_then(|o| o.connect_timeout)
    }

    /// Whether ad blocking is currently enabled (live).
    pub fn adblock_enabled(&self) -> bool {
        self.engine.is_enabled()
    }

    /// Turn ad blocking on or off at runtime.
    pub fn set_adblock_enabled(&self, enabled: bool) {
        self.engine.set_enabled(enabled);
    }

    /// Set the upstream request timeout (time to response headers); `Duration::ZERO` disables it.
    pub fn set_request_timeout(&self, timeout: Duration) {
        self.request_timeout_ms
            .store(timeout.as_millis() as u64, Ordering::Relaxed);
    }

    /// The default profile's slot.
    pub fn default_profile(&self) -> &ProfileSlot {
        &self.default_slot
    }

    /// Register the profile store and its builder (once; later calls are ignored).
    pub fn set_profile_service(
        &self,
        store: Arc<common::profile_store::ProfileStore>,
        builder: Arc<crate::profile_build::ProfileBuilder>,
    ) {
        // The default profile's switches live in the same store as every other profile's.
        let cell = store
            .switches()
            .cell(crate::request_ctx::DEFAULT_PROFILE_ID);
        let slot = &self.default_slot;
        slot.store(Arc::new(
            slot.load().with(|p| p.switches = Some(cell.clone())),
        ));
        let _ = self.profile_store.set(store);
        let _ = self.profile_builder.set(builder);
    }

    /// The internal endpoints' state (userscript delivery, panel, extension bridge hub).
    pub fn internal(&self) -> &Arc<Internal> {
        &self.internal
    }

    /// The persistent profile and device store, once registered.
    pub fn profile_store(&self) -> Option<&Arc<common::profile_store::ProfileStore>> {
        self.profile_store.get()
    }

    /// The builder that keeps the live profile table in step with the store, once registered.
    pub fn profile_builder(&self) -> Option<&Arc<crate::profile_build::ProfileBuilder>> {
        self.profile_builder.get()
    }

    /// The device-to-profile table.
    pub fn profiles(&self) -> &Profiles {
        &self.profiles
    }

    /// Require a known device token on explicit-proxy connections (`proxy.require_device_token`).
    pub fn set_require_device_token(&self, require: bool) {
        self.require_device_token.store(require, Ordering::Relaxed);
    }

    pub fn require_device_token(&self) -> bool {
        self.require_device_token.load(Ordering::Relaxed)
    }

    /// Whether a request should be blocked by the profile in `rctx` (respects the engine's
    /// master toggle, records stats). Used by the WebSocket path.
    pub async fn should_block_with(
        &self,
        rctx: &RequestCtx,
        url: &str,
        source_url: &str,
        resource_type: &str,
    ) -> bool {
        self.judge_upgrade(
            rctx,
            url,
            source_url,
            resource_type,
            &hyper::HeaderMap::new(),
        )
        .await
        .blocked
    }

    /// [`Self::should_block_with`] for a request that goes on to a connection of its own (a
    /// WebSocket handshake): besides the verdict, the connect-time `$ipaddress` check to run on
    /// the address the handshake connects to (before any byte is sent), when a rule can apply.
    ///
    /// The extended rules that make sense for a handshake judge it too: blocks (including
    /// `top=` and `$requestheader` ones, on the handshake's own headers). Those that edit or
    /// replace the request (`$redirect`, `$removeparam`, `$urltransform`, `$cookie`,
    /// `$removeheader`) are not applied to upgrades.
    pub async fn judge_upgrade(
        &self,
        rctx: &RequestCtx,
        url: &str,
        source_url: &str,
        resource_type: &str,
        headers: &hyper::HeaderMap,
    ) -> UpgradeVerdict {
        rctx.note_headers(headers);
        let profile = rctx.profile.load();
        if !(profile.engine.is_enabled() && rctx.adblock_on()) {
            return UpgradeVerdict::default();
        }
        // One adblock request serves the base engine and the overlay.
        let has = profile_tracks_pages(&profile);
        let dev = has.then(|| device_key(rctx));
        let gb = GbPage::tracked(
            has,
            &self.internal.pages,
            dev.as_deref().unwrap_or_default(),
            url,
            source_url,
            RequestType::Websocket,
        )
        .with_variant(rctx.variant());
        let (mut v, generation) = judge_on(&profile, url, source_url, resource_type, &gb).await;
        let lift = PageLift::default();
        let pc = PageCtx {
            pages: &self.internal.pages,
            dev: dev.as_deref().unwrap_or_default(),
            profile: &profile,
            lift: &lift,
        };
        // A page-level `$urlblock` / `$document` exception on the page that opens the socket lifts
        // an engine block, as for any other request.
        // A handshake has no response row of its own: the one row names the exception, once.
        let mut ws_lift: Option<PageHit> = None;
        if v.blocked {
            if let Some(hit) = pc
                .exceptions(generation.layers(), source_url, url, RequestType::Websocket)
                .lifting(generation.own_verdict())
            {
                ws_lift = Some(hit.clone());
                v = filter_engine::MatchResult::allowed_by_exception(hit.rule.clone());
                v.list_id = hit.list.clone();
            }
        }
        let dyn_allowed = matches!(
            crate::dynamic::apply(&profile, url, source_url, RequestType::Websocket, &mut v),
            Some((common::dynamic::Action::Allow, _))
        );
        let dns_excepted =
            v.exception_rule.is_some() || engine_excepts(&profile, url, source_url, resource_type);
        // A DNS rule that blocks the host's name blocks the handshake too.
        if !v.blocked {
            let ws_host = url::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_default();
            if let Some(rule) =
                crate::dnspolicy::block_rule(&profile, rctx, &ws_host, &|| dns_excepted)
            {
                v = filter_engine::MatchResult::blocked(rule);
            }
        }
        let excepted = generation.excepted(&v);
        let outcome = Some(log_outcome(self.block_response(), RequestType::Websocket));
        let blocked = profile
            .engine
            .record_verdict_meta(
                v,
                url,
                source_url,
                resource_type,
                &profile.label,
                "",
                filter_engine::EventMode::Explicit,
                outcome,
                None,
            )
            .blocked;
        // An extended block the network engine cannot hold (`top=`, `$requestheader`, ...).
        let ext_block = if blocked || dyn_allowed {
            None
        } else {
            Some(generation.layers())
                .filter(|i| i.has_request_rules())
                .and_then(|idx| {
                    let ws_tops: Vec<&str> = if idx.has_top_rules() {
                        gb.tops().iter().map(String::as_str).collect()
                    } else {
                        Vec::new()
                    };
                    let (d, lifted_by) = decide_lifted(
                        idx,
                        url,
                        "GET",
                        source_url,
                        RequestType::Websocket,
                        headers,
                        ext::DecisionCtx {
                            engine_exception: excepted,
                            tops: &ws_tops,
                            generic_block_off: gb.level(&profile),
                            ..Default::default()
                        },
                        pc,
                        source_url,
                    );
                    if let Some(hit) = lifted_by {
                        ws_lift.get_or_insert_with(|| hit.clone());
                    }
                    d
                })
                .and_then(|d| d.block)
        };
        if let Some(hit) = &ws_lift {
            log_page_lift(rctx, "GET", url, source_url, RequestType::Websocket, hit);
        }
        if let Some(id) = ext_block {
            let host = url::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_default();
            self.record_ext_block(
                rctx,
                &generation,
                id,
                "GET",
                url,
                &host,
                RequestType::Websocket,
                source_url,
            );
            return UpgradeVerdict {
                blocked: true,
                ip_check: None,
                dns_excepted,
            };
        }
        let ip_check = (!blocked && !dyn_allowed)
            .then(|| {
                ext::IpCheck::arm(
                    &generation,
                    url,
                    "GET",
                    source_url,
                    RequestType::Websocket,
                    excepted,
                    &|| {
                        ip_lift(
                            self.internal.clone(),
                            rctx.profile.load_full(),
                            generation.clone(),
                            dev.clone().unwrap_or_default(),
                            source_url.to_string(),
                            url.to_string(),
                            RequestType::Websocket,
                            Arc::default(),
                        )
                    },
                )
            })
            .flatten()
            .map(Arc::new);
        UpgradeVerdict {
            blocked,
            ip_check,
            dns_excepted,
        }
    }

    /// Answer a request a per-site switch blocks: logged and counted like a filter block, with the
    /// switch's `name: scope true` as the rule (uBO's log line).
    #[allow(clippy::too_many_arguments)]
    fn switch_block(
        &self,
        rctx: &RequestCtx,
        profile: &Profile,
        method: &hyper::Method,
        url: &str,
        source: &str,
        rtype: RequestType,
        rule: String,
    ) -> Result<Response<ProxyBody>> {
        debug!("Blocked {url} ({}) by {rule}", rtype.as_str());
        let mode = self.block_response();
        let verdict = profile.engine.record_verdict_meta(
            filter_engine::MatchResult::blocked(rule),
            url,
            source,
            rtype.as_str(),
            &profile.label,
            method.as_str(),
            event_mode(rctx),
            Some(log_outcome(mode, rtype)),
            rctx.ext,
        );
        if let Some(sc) = &profile.script_control {
            count_page_block(sc, source);
        }
        block_outcome(mode, rtype, &verdict, url).into_result()
    }

    /// Answer an image or media request `no-large-media` holds back (its headers say it is large):
    /// logged and counted like a switch block, with the switch's `name: scope true` as the rule.
    fn large_media_block(
        &self,
        rctx: &RequestCtx,
        method: &str,
        url: &str,
        source: &str,
        rtype: RequestType,
        rule: &str,
    ) -> Response<ProxyBody> {
        debug!("Held back {url} ({}) by {rule}", rtype.as_str());
        let profile = rctx.profile.load();
        profile.engine.record_verdict_meta(
            filter_engine::MatchResult::blocked(rule.to_string()),
            url,
            source,
            rtype.as_str(),
            &profile.label,
            method,
            event_mode(rctx),
            Some(filter_engine::EventOutcome::Synthetic),
            rctx.ext,
        );
        if let Some(sc) = &profile.script_control {
            count_page_block(sc, source);
        }
        crate::redirect::large_media_response()
    }

    /// A body of unknown length reached the threshold and was cut off: the request is logged as
    /// held back by the switch (its headers were already sent), like [`Self::large_media_block`].
    fn record_large_media_cut(
        rctx: &RequestCtx,
        method: &str,
        url: &str,
        source: &str,
        rtype: RequestType,
        rule: &str,
    ) {
        let profile = rctx.profile.load();
        profile.engine.record_verdict_meta(
            filter_engine::MatchResult::blocked(rule.to_string()),
            url,
            source,
            rtype.as_str(),
            &profile.label,
            method,
            event_mode(rctx),
            Some(filter_engine::EventOutcome::Aborted),
            rctx.ext,
        );
        if let Some(sc) = &profile.script_control {
            count_page_block(sc, source);
        }
    }

    /// Count and log a request an `$ipaddress` rule refused on its connected address (nothing was
    /// sent). Returns the rule's text.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_ip_block(
        &self,
        rctx: &RequestCtx,
        check: &ext::IpCheck,
        id: ext_rules::RuleId,
        method: &str,
        url: &str,
        host: &str,
        rtype: RequestType,
        source: &str,
    ) -> String {
        self.record_ext_block(rctx, &check.gens, id, method, url, host, rtype, source)
    }

    /// Count and log a request an extended rule of `gens`' indexes refused. Returns the rule's
    /// text.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_ext_block(
        &self,
        rctx: &RequestCtx,
        gens: &ext::ExtGens,
        id: ext_rules::RuleId,
        method: &str,
        url: &str,
        host: &str,
        rtype: RequestType,
        source: &str,
    ) -> String {
        let profile = rctx.profile.load();
        let parsed = gens.layers().rule(id);
        let rule = parsed.map(|r| r.raw.clone()).unwrap_or_default();
        debug!("Blocked {url} by extended rule {rule}");
        if let Some(sc) = &profile.script_control {
            count_page_block(sc, source);
        }
        profile.engine.stats_handle().record_blocked_by(
            rtype.as_str(),
            host,
            parsed.map(|r| r.list.as_str()),
            Some(&rule),
        );
        profile.engine.record_request(&filter_engine::EventRef {
            action: filter_engine::EventAction::Blocked,
            method,
            url,
            source_host: "",
            request_type: rtype.as_str(),
            rule: &rule,
            list_id: parsed.map(|r| r.list.as_str()),
            client: Some(profile.label.as_ref()),
            status: None,
            mode: event_mode(rctx),
            error_kind: None,
            cert_fp: None,
            outcome: Some(log_outcome(self.block_response(), rtype)),
            session: rctx.ext,
        });
        rule
    }

    /// Forward a proxied request upstream, filtering it first with the profile in `rctx`.
    ///
    /// `scheme` is the upstream scheme (`http` for plain proxying, `https` for MITM'd traffic).
    /// `fallback_authority` supplies host/port for MITM requests whose URI is origin-form (path
    /// only) — the host then comes from the `Host` header or this fallback.
    pub async fn forward_with(
        &self,
        req: Request<Incoming>,
        scheme: &str,
        fallback_authority: Option<(String, u16)>,
        rctx: &RequestCtx,
    ) -> Result<Response<ProxyBody>> {
        rctx.note_headers(req.headers());
        let method = req.method().clone();
        let is_head = method == hyper::Method::HEAD;
        let uri = req.uri().clone();
        // One allowance of regex work (time and attempts) for everything the extended rules do
        // for this request; nothing is read or allocated until a rule uses it.
        let ext_budget = ext_rules::SharedBudget::default();

        // Target host/port: absolute-form URI / `:authority`, else the `Host` header, else the
        // MITM fallback. Authorities are parsed properly (bracketed IPv6, userinfo rejected).
        let named = authority::of_request(&uri, req.headers());
        let host = match named
            .as_ref()
            .map(|(h, _)| h.clone())
            .or_else(|| fallback_authority.as_ref().map(|(h, _)| h.clone()))
        {
            Some(h) => h,
            None => return Ok(bad_request("Missing host")),
        };

        // Behind a CONNECT / transparent entry the port was fixed when the connection was
        // accepted; a port the client puts in the request (h2 `:authority`) must not redirect it.
        let port = fallback_authority
            .as_ref()
            .map(|(_, p)| *p)
            .or(named.as_ref().and_then(|(_, p)| *p))
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let url_host = authority::url_host(&host);
        // A host in `full` bypass is forwarded as-is: no filtering, rewriting or log event.
        let bypass_full = self.bypass().mode_of(&host) == Some(common::bypass::BypassMode::Full);
        if bypass_full {
            self.bypass().note_bypassed();
        }

        let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let local_url = || format!("{}{pq}", origin_of(scheme, &url_host, port));
        let hdr_type = |h: &hyper::HeaderMap| classify(&method, h, pq);

        // The reserved confirmation host is answered by the proxy alone: never filtered, never
        // forwarded, whatever the entry mode.
        if self.internal.panel.is_panel_host(&host) {
            let origin = origin_of(scheme, &url_host, port);
            let resp = self
                .internal
                .panel
                .handle(&self.internal, req, rctx, &origin)
                .await;
            if !bypass_full {
                log_local(
                    rctx,
                    filter_engine::EventAction::Allowed,
                    method.as_str(),
                    &local_url(),
                    "",
                    INTERNAL_TYPE,
                    resp.status().as_u16(),
                    "",
                );
            }
            return Ok(resp);
        }

        // Internal endpoints are answered locally for every host: never filtered, never
        // forwarded.
        if uri.path().starts_with(csp::INTERNAL_PREFIX) {
            let origin = origin_of(scheme, &url_host, port);
            let up = crate::gm::Upstream {
                client: &self.client.load(),
                strict_client: &self.strict_client.load(),
                policy: &self.policy,
                resolve_all_to: self.resolve_all_to,
                scope: rctx.upstream_scope(),
            };
            let src = req
                .headers()
                .get(hyper::header::REFERER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let resp = self.internal.handle(req, &host, &origin, rctx, &up).await;
            if !bypass_full {
                log_local(
                    rctx,
                    filter_engine::EventAction::Allowed,
                    method.as_str(),
                    &local_url(),
                    &src,
                    INTERNAL_TYPE,
                    resp.status().as_u16(),
                    "",
                );
            }
            return Ok(resp);
        }

        // A service-worker script fetch (also `importScripts` inside one) on a host where a
        // privileged userscript may run: refuse, so registration fails and the worker never sees
        // the page's bundles or GM traffic (see docs/USERSCRIPT-PROTOCOL.md section 6).
        if is_service_worker_fetch(req.headers()) {
            let prof = rctx.profile.load();
            let refuse = prof.script_index.as_ref().is_some_and(|ix| {
                self.internal
                    .gm
                    .blocks_service_workers_in(&ix.load(), &host)
            });
            if refuse {
                debug!("Refused a service worker script fetch for {host}");
                log_local(
                    rctx,
                    filter_engine::EventAction::Blocked,
                    method.as_str(),
                    &local_url(),
                    "",
                    hdr_type(req.headers()).as_str(),
                    403,
                    "service worker refused",
                );
                return Ok(Response::builder()
                    .status(hyper::StatusCode::FORBIDDEN)
                    .header("cache-control", "no-store")
                    .header("x-adblock-note", "service workers are blocked on this site")
                    .body(crate::inject::full_body(bytes::Bytes::new()))
                    .expect("sw refusal"));
            }
        }

        // A service-worker script of a site `no-scripting` applies to (A7): replaced by the neutral
        // worker whatever the guard setting or its exempt list say, so a worker that would answer
        // navigations from its own cache (no switch policy, no cosmetics) is replaced when the
        // browser next checks it, and never refused (a refused update leaves the old worker
        // running for good). Only the script's own host and its `Referer` page count: a
        // top-level site's worker is never touched because of another page (a frame's worker is
        // reached through the frame document, A8). Argus off for the site outranks the switch.
        if !bypass_full
            && req.method() == hyper::Method::GET
            && is_service_worker_fetch(req.headers())
        {
            let prof = rctx.profile.load();
            if crate::switches::scripting_in_use(&prof)
                && prof.engine.is_enabled()
                && rctx.adblock_on()
            {
                let u = local_url();
                let referer = req
                    .headers()
                    .get(hyper::header::REFERER)
                    .and_then(|v| v.to_str().ok())
                    .filter(|r| !r.is_empty());
                let bit = crate::switches::BOUNDARY;
                if crate::switches::lookup(&prof, bit, &u, &u).is_some()
                    || referer.is_some_and(|r| crate::switches::lookup(&prof, bit, r, r).is_some())
                {
                    debug!("Replaced a service worker script for {host} (no-scripting)");
                    log_local(
                        rctx,
                        filter_engine::EventAction::Allowed,
                        method.as_str(),
                        &local_url(),
                        "",
                        hdr_type(req.headers()).as_str(),
                        200,
                        "service worker neutralised by a site switch",
                    );
                    return Ok(sw_noop_response(
                        "service worker neutralised by a site switch",
                    ));
                }
            }
        }

        // Service-worker guard: a worker would answer navigations from its cache, so the page
        // never reaches the proxy and gets no injection. On filtered sites its script is replaced
        // by a worker that unregisters itself and never handles fetches (registration still
        // "succeeds", so apps do not error). Full-bypass hosts are left alone.
        if !bypass_full
            && self.guard_service_workers.load(Ordering::Relaxed)
            && req.method() == hyper::Method::GET
            && is_service_worker_fetch(req.headers())
        {
            let prof = rctx.profile.load();
            let site = format!("{scheme}://{host}/");
            if prof.engine.is_enabled()
                && rctx.adblock_on()
                && !self.sw_guard_exempt(rctx, &host, &site)
            {
                debug!("Replaced a service worker script for {host}");
                log_local(
                    rctx,
                    filter_engine::EventAction::Allowed,
                    method.as_str(),
                    &local_url(),
                    "",
                    hdr_type(req.headers()).as_str(),
                    200,
                    "service worker neutralised",
                );
                return Ok(sw_noop_response("service worker neutralised"));
            }
        }

        // Take the request apart: the header map is moved, not copied, from here on.
        let (parts, body) = req.into_parts();
        let mut headers = parts.headers;
        // The extension bridge's headers never leave: the session secret and the relay token
        // are read here and removed from the request.
        let relay = crate::ext_bridge::take_headers(&mut headers);

        let path_and_query = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");

        // Absolute URL: prefer the request's own absolute form, else synthesize one.
        // The host in it is the normalised one, never the client's spelling. The scheme's default
        // port is never spelled (see `ext::rule_url`): every filter engine matches patterns such
        // as `||example.com/path` against the URL text, so `https://example.com:443/path` would
        // slip past them on every path (CONNECT, transparent, plain HTTP, WebSocket upgrades).
        let mut url = request_url(
            fallback_authority.is_none() && uri.authority().is_some(),
            uri.scheme_str(),
            scheme,
            &url_host,
            named.as_ref().and_then(|(_, p)| *p),
            port,
            path_and_query,
        );

        // A fetch the extension relays for a userscript: the job must be live and this hop must
        // pass the script's stored `@connect` (the browser follows redirects itself, so every
        // hop arrives here). Like the proxy's own GM requests it is not filtered.
        let mut bypass_full = bypass_full;
        if let Some(r) = relay.as_deref() {
            let allowed = url::Url::parse(&url).is_ok_and(|u| {
                self.internal.gm.ext().check_relay(
                    r,
                    &u,
                    rctx.ext,
                    rctx.ext_store.as_deref().unwrap_or(""),
                )
            });
            if !allowed {
                debug!("Refused a relayed request for {host}");
                log_local(
                    rctx,
                    filter_engine::EventAction::Blocked,
                    method.as_str(),
                    &url,
                    "",
                    RequestType::Other.as_str(),
                    403,
                    "relayed request refused",
                );
                return Ok(Response::builder()
                    .status(hyper::StatusCode::FORBIDDEN)
                    .header("cache-control", "no-store")
                    .header("x-adblock-note", "relayed request refused")
                    .body(crate::inject::full_body(bytes::Bytes::new()))
                    .expect("relay refusal"));
            }
            bypass_full = true;
        }
        // An `@@...$network` exception covers plain HTTP to its endpoint too (a TLS connection
        // was judged when it was accepted): forwarded as-is, like a `full` bypass. A transparent
        // connection was judged on its original destination. The name is resolved once, here,
        // and when an exception covers it the request is sent to exactly that address
        // (`pinned`): the address judged is the address dialled, and no second lookup is made.
        let mut pinned: Option<IpAddr> = None;
        if !bypass_full && scheme == "http" && !rctx.transparent {
            let limit = match self.request_timeout_ms.load(Ordering::Relaxed) {
                0 => Duration::from_millis(u64::MAX / 4),
                ms => Duration::from_millis(ms),
            };
            let (hit, ip) = self
                .network_verdict_at(rctx, &host, port, None, limit)
                .await;
            // Only a bypass pins the address: it was judged, so it is the one to send to. Every
            // other plain request keeps the HTTP client's own address handling.
            if hit.is_some_and(|h| !h.block) {
                bypass_full = true;
                pinned = ip.filter(|_| host.parse::<IpAddr>().is_err());
            }
        }

        // Filter decision. The profile guard is dropped before any `.await`.
        let rtype = classify(&method, &headers, path_and_query);
        // The page this request belongs to when the headers do not name it (CSS-initiated or
        // Referer-less requests), and the popup opener of a document navigation.
        let dev = device_key(rctx);
        let page_hint: Option<String> = self.internal.pages.hint(&dev, &headers, &url, rtype);
        // Only the extension knows an opener; a report that has not arrived yet fails open.
        let popup_opener: Option<String> = rctx
            .ext
            .filter(|_| rtype == RequestType::Document)
            .and_then(|s| {
                self.internal
                    .gm
                    .ext()
                    .bound_document(s, &url, &rctx.profile, rctx.epoch)
            });
        // Per-site switches that are on for the page of a document or frame request: their
        // effects land on the response (headers, `<noscript>`, cosmetics).
        let mut sw_on: u8 = 0;
        // The part of `sw_on` that comes from the request URL's own host (`H`).
        let mut sw_own: u8 = 0;
        // `no-large-media` is on for the page of this image or media request: the response is
        // judged by its size (see `large_media`). Only set where the switch is on.
        let mut lm: Option<crate::switches::LargeMedia> = None;
        // The profile has a switch table (some switch is on) and Argus is on for this request:
        // documents are never fresh, and never stored under `no-scripting`. A profile without a
        // table is served exactly as without the feature.
        let sw_gate: bool;
        // `sw_gate`, and Argus is not switched off for this site: the response is shaped. Full
        // bypass, the listener's master switch and the per-site "Argus on this site" switch
        // outrank every per-site switch, as uBO's power button does: nothing here touches the
        // response then (no Cache-Control, no Clear-Site-Data, no 502, no header stripping).
        // (An `@@$document` exception does not: uBO's `no-scripting` ignores it.) Asked lazily,
        // through `sw_shape!()`, only where a frame, a document-like response or a `304` needs it.
        let mut sw_shape_memo: Option<bool> = None;
        // A document the user switched ad blocking off for (see `SharedEngine::site_off`): no
        // cosmetics, scriptlets or extended rules for it.
        let mut page_off = false;
        // The engine's verdict held an exception: it cancels a DNS block that is not `$important`.
        let mut static_exception = false;
        // The engine generation this request is judged by (carries the ext-rule index); the
        // response is judged by the same one.
        let mut generation: Option<ext::ExtGens> = None;
        let mut request_edits: Vec<ext_rules::HeaderEdit> = Vec::new();
        // Cookies a `$cookie` rule removes from the request (name, rule, list); only collected
        // while cookie provenance is on and the connection is bound to an extension session.
        let mut cookie_drops: Vec<(String, String, Option<String>)> = Vec::new();
        // Set when the request passed the engine and may still be judged by its canonical name:
        // the page it belongs to, and whether an exception matched it.
        let mut cname_probe: Option<(String, String, bool)> = None;
        // The page-level exception that let this request through (what its log row names).
        let mut page_lift: Option<PageHit> = None;
        // An `$ipaddress` block lifted at connect time reports the exception here.
        let ip_lift_slot: Arc<std::sync::OnceLock<PageHit>> = Arc::default();
        // `$ipaddress` rules that can apply to this request, judged on the connected address.
        let mut ip_check: Option<Arc<ext::IpCheck>> = None;
        // The tab's top page, for `top=` rules (empty: none needs it, or it is unknown).
        let mut top_pages: Vec<String> = Vec::new();
        let mut defer_allowed = false;
        {
            let profile = rctx.profile.load();
            let engine = &profile.engine;
            sw_gate = profile
                .switches
                .as_ref()
                .is_some_and(|c| c.load().is_some())
                && engine.is_enabled()
                && rctx.adblock_on()
                && !bypass_full;
            if engine.is_enabled() && rctx.adblock_on() && !bypass_full {
                let source = source_url_hinted(&headers, &url, rtype, page_hint.as_deref());
                // Per-site switches come before the filters (uBO: a switch outranks static
                // filtering, exceptions included). Nothing is looked up unless the profile has
                // a switch on that can affect this request.
                if sw_gate {
                    use common::switches::{bits, Switch};
                    if !is_head {
                        lm = crate::switches::large_media(&profile, rtype, source);
                    }
                    // The pop-up's own document, reported by the extension as opened by a page
                    // whose site has `no-popups`: blocked like a closed pop-up (never a clicked
                    // link, which the extension does not report).
                    if let Some(op) = popup_opener
                        .as_deref()
                        .filter(|o| !o.is_empty() && self.close_popups())
                    {
                        let hub = self.internal.gm.ext();
                        if !hub.own_url(&url) && !hub.own_url(op) {
                            if let Some(hit) =
                                crate::switches::lookup(&profile, bits::POPUPS, op, op)
                            {
                                // uBO checks the switch before any static filter, `$document`
                                // exceptions included; only Argus off for the target ends it.
                                if !site_off(&profile, &url) {
                                    return self.switch_block(
                                        rctx,
                                        &profile,
                                        &method,
                                        &url,
                                        op,
                                        rtype,
                                        hit.rule(Switch::Popups),
                                    );
                                }
                            }
                        }
                    }
                    let csp_report = rtype == RequestType::Ping
                        && crate::switches::is_csp_report(&method, &headers);
                    let want = crate::switches::relevant(rtype, csp_report);
                    if want != 0 {
                        let referer = headers
                            .get(hyper::header::REFERER)
                            .and_then(|v| v.to_str().ok())
                            .filter(|r| !r.is_empty());
                        match rtype {
                            // B1: a top-level document answers to its own host and nothing
                            // else; it reads nothing from the frame map and writes nothing.
                            RequestType::Document => {
                                sw_on = crate::switches::lookup(&profile, want, &url, &url)
                                    .map_or(0, |h| h.on);
                                sw_own = sw_on;
                            }
                            // B2/B3: a frame answers to its own host, its parent's own switches
                            // and everything recorded for the parent's origin.
                            RequestType::Subdocument => {
                                (sw_on, sw_own) = self
                                    .frame_switches(&profile, &dev, &url, &headers, referer, want);
                            }
                            // uBO judges a CSP report by the report's own host.
                            _ if csp_report => {
                                let trust = if source.is_empty() {
                                    url.as_str()
                                } else {
                                    source
                                };
                                if let Some(hit) =
                                    crate::switches::lookup(&profile, want, url.as_str(), trust)
                                {
                                    return self.switch_block(
                                        rctx,
                                        &profile,
                                        &method,
                                        &url,
                                        source,
                                        rtype,
                                        hit.rule(Switch::CspReports),
                                    );
                                }
                            }
                            // B6: a script or font request is blocked on the literal `Referer`
                            // host only: a strict subset of what the page's own policy already
                            // blocks (that policy is decided per document, from its request), kept
                            // for the log and the saved bandwidth. Never the stylesheet hint,
                            // never the frame map.
                            _ => {
                                if let Some(r) = referer {
                                    if let Some(hit) = crate::switches::lookup(&profile, want, r, r)
                                    {
                                        let (bit, sw) = match rtype {
                                            RequestType::Script => {
                                                (bits::SCRIPTING, Switch::Scripting)
                                            }
                                            _ => (bits::REMOTE_FONTS, Switch::RemoteFonts),
                                        };
                                        if hit.on & bit != 0 {
                                            return self.switch_block(
                                                rctx,
                                                &profile,
                                                &method,
                                                &url,
                                                source,
                                                rtype,
                                                hit.rule(sw),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                let gb = GbPage::of(&self.internal.pages, &dev, &profile, &url, source, rtype)
                    .with_variant(rctx.variant());
                let lift = PageLift::default();
                let pc = PageCtx {
                    pages: &self.internal.pages,
                    dev: &dev,
                    profile: &profile,
                    lift: &lift,
                };
                let (mut verdict, gen_) =
                    judge_on(&profile, &url, source, rtype.as_str(), &gb).await;
                if gen_.layers().has_top_rules() {
                    top_pages = gb.tops().to_vec();
                }
                let top_refs: Vec<&str> = top_pages.iter().map(String::as_str).collect();
                // A `fetch` of a URL whose `$script` rule serves a stub gets that stub too.
                if verdict.blocked && verdict.redirect.is_none() && rtype == RequestType::Xhr {
                    let (sv, _) =
                        judge_on(&profile, &url, source, RequestType::Script.as_str(), &gb).await;
                    verdict = verdict.with_sibling_stub(&url, &sv);
                }
                // A page-level `$urlblock` / `$document` exception on the page that made the
                // request lifts what the engine decided against it: a block (an `$important` one
                // too), a redirect, a `$removeparam` rewrite. Asked only for such a verdict.
                let page_src = page_source(&headers, page_hint.as_deref()).unwrap_or("");
                if rtype != RequestType::Document
                    && (verdict.blocked || verdict.rewritten_url.is_some())
                {
                    if let Some(hit) = pc
                        .exceptions(gen_.layers(), page_src, &url, rtype)
                        .lifting(gen_.own_verdict())
                    {
                        page_lift.get_or_insert_with(|| hit.clone());
                        verdict =
                            filter_engine::MatchResult::allowed_by_exception(hit.rule.clone());
                        verdict.list_id = hit.list.clone();
                    }
                }
                // uBO's dynamic filtering outranks every static verdict, page exceptions included.
                // An `allow` rule also stops the extended rules' blocks (`$important` ones too).
                let dyn_allowed = matches!(
                    crate::dynamic::apply(&profile, &url, source, rtype, &mut verdict),
                    Some((common::dynamic::Action::Allow, _))
                );
                // A plain exception of the engine cancels a DNS block (AdGuard Home), unless the
                // DNS rule is `$important`.
                static_exception = verdict.exception_rule.is_some();
                // A DNS rule that blocks the host's name (`$client`, `$ctag`, `$dnstype`,
                // `$denyallow` of a DNS list): a block like any other.
                if !verdict.blocked && !bypass_full {
                    if let Some(rule) = crate::dnspolicy::block_rule(&profile, rctx, &host, &|| {
                        static_exception || engine_excepts(&profile, &url, source, rtype.as_str())
                    }) {
                        verdict = filter_engine::MatchResult::blocked(rule);
                    }
                }
                let is_nav_get =
                    rtype == RequestType::Document && (method == hyper::Method::GET || is_head);
                // `$urlskip` applies to top-level navigations only, and only when the request can
                // be shown to be one (see `is_top_level_navigation`).
                let skip_nav = is_nav_get && is_top_level_navigation(&headers);
                if verdict.blocked {
                    {
                        let idx = gen_.layers();
                        let src = source_url_hinted(&headers, &url, rtype, page_hint.as_deref());
                        // A top-level navigation a `$urlskip` rule matches goes straight to its
                        // destination, blocked or not (`-blocked` rules only).
                        if skip_nav && idx.has_urlskip_rules() {
                            if let Some(r) = self.urlskip_answer(
                                rctx,
                                &profile,
                                idx,
                                &method,
                                &url,
                                true,
                                &ext_budget,
                            ) {
                                return Ok(r);
                            }
                        }
                        // Extended `$redirect` / `$redirect-rule` rules (the engine cannot hold
                        // them): the blocked request is answered with the resource instead.
                        if verdict.redirect.is_none() && idx.has_redirect_rules() {
                            if let Some(d) = ext::request_decision(
                                idx,
                                &url,
                                method.as_str(),
                                src,
                                rtype,
                                &headers,
                                ext::DecisionCtx {
                                    budget: Some(&ext_budget),
                                    tops: &top_refs,
                                    ..Default::default()
                                },
                            ) {
                                if let Some((name, id)) = ext::best_redirect(idx, &d, true) {
                                    if let Some(uri) =
                                        ext_redirect_uri(&profile.engine, idx, &name, id)
                                    {
                                        if let Some(r) = idx.rule(id) {
                                            verdict.matched_rule = Some(r.raw.clone());
                                            verdict.list_id =
                                                (!r.list.is_empty()).then(|| r.list.clone());
                                        }
                                        verdict.redirect = Some(uri);
                                    }
                                }
                            }
                        }
                    }
                }
                let block_mode = self.block_response();
                let abort_redirect = verdict.redirect_resource().is_some()
                    && crate::redirect::aborts_redirect(block_mode, &headers);
                let outcome = verdict.blocked.then(|| {
                    if abort_redirect {
                        filter_engine::EventOutcome::Aborted
                    } else if verdict.redirect_resource().is_some() {
                        filter_engine::EventOutcome::Redirected
                    } else {
                        log_outcome(block_mode, rtype)
                    }
                });
                // An allowed verdict is counted once the CNAME check has had its say, so a request
                // it blocks is not counted as allowed as well.
                defer_allowed = !verdict.blocked && self.cname.enabled();
                let verdict = if defer_allowed {
                    verdict
                } else {
                    engine.record_verdict_meta(
                        verdict,
                        &url,
                        source,
                        rtype.as_str(),
                        &profile.label,
                        method.as_str(),
                        event_mode(rctx),
                        outcome,
                        rctx.ext,
                    )
                };
                generation = Some(gen_);
                if verdict.blocked {
                    debug!("Blocked {} ({})", url, rtype.as_str());
                    if let Some(sc) = &profile.script_control {
                        count_page_block(
                            sc,
                            source_url_hinted(&headers, &url, rtype, page_hint.as_deref()),
                        );
                    }
                    if abort_redirect {
                        debug!("Aborted redirect (no-cors) for {url}");
                        return Err(Error::blocked());
                    }
                    if let Some(res) = verdict.redirect_resource() {
                        let origin = headers
                            .get(hyper::header::ORIGIN)
                            .and_then(|v| v.to_str().ok());
                        return Ok(redirect_response(res, origin));
                    }
                    return block_outcome(block_mode, rtype, &verdict, &url).into_result();
                }
                if self.cname.enabled() {
                    cname_probe = Some((
                        source.to_string(),
                        page_source(&headers, page_hint.as_deref())
                            .unwrap_or("")
                            .to_string(),
                        verdict.exception_rule.is_some(),
                    ));
                }
                // A non-default profile keeps its per-site exceptions in its overlay rules.
                page_off = rtype.is_frame() && {
                    // Base and overlay judge the same probe request.
                    let probe = SharedEngine::site_probe(&url);
                    engine.site_off_with(&probe)
                        || profile
                            .overlay
                            .as_ref()
                            .is_some_and(|o| o.site_off_with(&probe))
                };
                let navigation = is_nav_get;
                let ext_idx = generation.as_ref().map(|g| g.layers());
                let engine_exc = generation
                    .as_ref()
                    .map_or(ext_rules::Excepted::No, |g| g.excepted(&verdict));
                if let Some(mut new_url) = verdict.rewritten_url {
                    // `@@$removeparam` exceptions (the engine cannot parse them) restore the
                    // parameters they exempt.
                    if let Some(idx) = ext_idx {
                        let source = source_url_hinted(&headers, &url, rtype, page_hint.as_deref());
                        new_url = ext::exempt_engine_rewrite(
                            idx,
                            generation.as_ref().is_some_and(|g| g.own_verdict()),
                            &url,
                            new_url,
                            method.as_str(),
                            source,
                            rtype,
                            Some(&ext_budget),
                        );
                    }
                    if new_url != url {
                        if navigation {
                            if defer_allowed {
                                engine.stats_handle().record_allowed();
                            }
                            log_local(
                                rctx,
                                filter_engine::EventAction::Allowed,
                                method.as_str(),
                                &url,
                                "",
                                rtype.as_str(),
                                307,
                                "url rewritten",
                            );
                            return Ok(rewrite_redirect(&new_url));
                        }
                        // Subresource: fetch the cleaned URL transparently.
                        url = new_url;
                    }
                }
                // Extended rules run after the engine verdict (see `crate::ext` for precedence).
                if let Some(idx) = ext_idx {
                    let source = source_url_hinted(&headers, &url, rtype, page_hint.as_deref());
                    let (mut decision, lifted_by) = decide_lifted(
                        idx,
                        &url,
                        method.as_str(),
                        source,
                        rtype,
                        &headers,
                        ext::DecisionCtx {
                            engine_exception: engine_exc,
                            popup: popup_opener.as_deref(),
                            cookie_drops: rctx.ext.is_some()
                                && self.cookie_provenance.load(Ordering::Relaxed),
                            budget: Some(&ext_budget),
                            tops: &top_refs,
                            generic_block_off: if idx.has_request_rules() {
                                GbPage::lookup(&self.internal.pages, &dev, &profile, source, rtype)
                                    .level(&profile)
                            } else {
                                None
                            },
                            ..Default::default()
                        },
                        pc,
                        page_source(&headers, page_hint.as_deref()).unwrap_or(""),
                    );
                    if let Some(hit) = lifted_by {
                        page_lift.get_or_insert_with(|| hit.clone());
                    }
                    if dyn_allowed {
                        if let Some(d) = decision.as_mut() {
                            d.block = None;
                            d.redirect = None;
                            d.redirect_rule = None;
                        }
                    }
                    // `$urlskip`: a navigation goes to the URL the rule extracts, unless it is
                    // blocked and the rule lacks `-blocked`.
                    if skip_nav && idx.has_urlskip_rules() {
                        let blocked = decision
                            .as_ref()
                            .is_some_and(|d| d.block.is_some() || d.redirect.is_some());
                        if let Some(r) = self.urlskip_answer(
                            rctx,
                            &profile,
                            idx,
                            &method,
                            &url,
                            blocked,
                            &ext_budget,
                        ) {
                            return Ok(r);
                        }
                    }
                    if let Some(d) = decision {
                        let blocking = d.block.or_else(|| d.redirect.as_ref().map(|(_, id)| *id));
                        if let Some(block_id) = blocking {
                            // `$redirect` / `$redirect-rule` name a resource to serve in place
                            // of the block; a missing resource leaves the plain block.
                            let served = ext::best_redirect(idx, &d, true)
                                .and_then(|(name, rid)| {
                                    ext_redirect_uri(&profile.engine, idx, &name, rid)
                                        .map(|u| (u, rid))
                                })
                                // Else a `$redirect-rule` the network engine holds (it cannot see
                                // this block, so it is asked as if it had matched); the blocking
                                // extended rule is the one logged.
                                .or_else(|| {
                                    let q = filter_engine::Query::new(&url, source, rtype.as_str());
                                    profile
                                        .engine
                                        .redirect_rule_uri(&q)
                                        .or_else(|| {
                                            profile
                                                .overlay
                                                .as_ref()
                                                .and_then(|o| o.redirect_rule_uri(&q))
                                        })
                                        .map(|u| (u, block_id))
                                });
                            let id = served.as_ref().map_or(block_id, |(_, rid)| *rid);
                            let parsed = idx.rule(id);
                            let rule = parsed.map(|r| r.raw.clone()).unwrap_or_default();
                            if tracing::enabled!(tracing::Level::DEBUG) {
                                debug!("Blocked {} by extended rule {}", url, rule);
                            }
                            if let Some(sc) = &profile.script_control {
                                count_page_block(
                                    sc,
                                    source_url_hinted(&headers, &url, rtype, page_hint.as_deref()),
                                );
                            }
                            engine.stats_handle().record_blocked_by(
                                rtype.as_str(),
                                &host,
                                parsed.map(|r| r.list.as_str()),
                                Some(&rule),
                            );
                            let block_mode = self.block_response();
                            let stub = served.as_ref().and_then(|(uri, _)| {
                                filter_engine::MatchResult::redirect(uri.clone(), "")
                                    .redirect_resource()
                            });
                            let abort_stub = stub.is_some()
                                && crate::redirect::aborts_redirect(block_mode, &headers);
                            let outcome = if abort_stub {
                                filter_engine::EventOutcome::Aborted
                            } else if stub.is_some() {
                                filter_engine::EventOutcome::Redirected
                            } else {
                                log_outcome(block_mode, rtype)
                            };
                            // Borrowed straight into the ring: no event struct, no clock read here.
                            engine.record_request(&filter_engine::EventRef {
                                action: filter_engine::EventAction::Blocked,
                                method: method.as_str(),
                                url: &url,
                                source_host: "",
                                request_type: rtype.as_str(),
                                rule: &rule,
                                list_id: parsed.map(|r| r.list.as_str()),
                                client: Some(profile.label.as_ref()),
                                status: None,
                                mode: event_mode(rctx),
                                error_kind: None,
                                cert_fp: None,
                                outcome: Some(outcome),
                                session: rctx.ext,
                            });
                            if abort_stub {
                                return Err(Error::blocked());
                            }
                            if let Some(res) = stub {
                                let origin = headers
                                    .get(hyper::header::ORIGIN)
                                    .and_then(|v| v.to_str().ok());
                                return Ok(redirect_response(res, origin));
                            }
                            let v = filter_engine::MatchResult::blocked(rule);
                            return block_outcome(block_mode, rtype, &v, &url).into_result();
                        }
                        // `$removeparam` is idempotent: a navigation is redirected to the cleaned
                        // URL (never to a no-op target, so it cannot loop).
                        if navigation {
                            if let Some((cleaned, _)) = d.cleaned_url {
                                if cleaned != url {
                                    log_local(
                                        rctx,
                                        filter_engine::EventAction::Allowed,
                                        method.as_str(),
                                        &url,
                                        "",
                                        rtype.as_str(),
                                        307,
                                        "url rewritten",
                                    );
                                    return Ok(rewrite_redirect(&cleaned));
                                }
                            }
                        }
                        // Fetched transparently, never answered with a redirect: a URL
                        // transform need not be idempotent, so a redirect could loop.
                        if let Some((new_url, _)) = d.rewrite_url {
                            url = new_url;
                        }
                        if !d.cookie_drops.is_empty()
                            && rctx.ext.is_some()
                            && self.cookie_provenance.load(Ordering::Relaxed)
                        {
                            cookie_drops = d
                                .cookie_drops
                                .iter()
                                .filter_map(|(name, id)| {
                                    let r = idx.rule(*id)?;
                                    Some((
                                        name.clone(),
                                        r.raw.clone(),
                                        (!r.list.is_empty()).then(|| r.list.clone()),
                                    ))
                                })
                                .collect();
                        }
                        request_edits = d.header_edits;
                    }
                }
                if let Some(g) = generation.as_ref().filter(|_| !dyn_allowed) {
                    let src = source_url_hinted(&headers, &url, rtype, page_hint.as_deref());
                    ip_check = ext::IpCheck::arm(
                        g,
                        &url,
                        method.as_str(),
                        src,
                        rtype,
                        engine_exc,
                        &|| {
                            ip_lift(
                                self.internal.clone(),
                                rctx.profile.load_full(),
                                g.clone(),
                                dev.clone(),
                                page_source(&headers, page_hint.as_deref())
                                    .unwrap_or("")
                                    .to_string(),
                                url.clone(),
                                rtype,
                                ip_lift_slot.clone(),
                            )
                        },
                    )
                    // Behind an upstream proxy the connected address is the proxy's: the connect
                    // gate itself skips such connections (`UpstreamRequest::ip_gate`).
                    .map(Arc::new);
                }
            }
            // Script policy network hints: one atomic load when the master switch is off.
            if let Some(sc) = profile
                .script_control
                .as_ref()
                .filter(|sc| sc.enabled() && !bypass_full)
            {
                if sc
                    .check_request(
                        &headers,
                        if scheme == "http" { "http" } else { "https" },
                        &url_host,
                        port,
                    )
                    .is_some()
                {
                    debug!("Blocked {} by script policy", url);
                    let mode = self.block_response();
                    log_local_with(
                        rctx,
                        filter_engine::EventAction::Blocked,
                        method.as_str(),
                        &url,
                        "",
                        rtype.as_str(),
                        (!crate::redirect::aborts(mode, rtype)).then_some(403),
                        "script policy",
                        Some(log_outcome(mode, rtype)),
                    );
                    return policy_block_outcome(mode, rtype, &url).into_result();
                }
            }
        }

        // CNAME uncloaking: the profile guard above is gone, so the lookup may await.
        if let Some((source, page_src, excepted)) = cname_probe {
            if let Some(r) = self
                .cname_blocked(
                    rctx,
                    &method,
                    &url,
                    &host,
                    rtype,
                    &source,
                    &page_src,
                    excepted,
                    &headers,
                    generation.as_ref(),
                    &ext_budget,
                    &mut page_lift,
                )
                .await
            {
                return r;
            }
        }
        if defer_allowed {
            rctx.profile.load().engine.stats_handle().record_allowed();
        }

        ext::apply_request_edits(&mut headers, &request_edits);
        // A document that a switch shapes is fetched whole (A1): no stored or partial copy may
        // stand in for it, and the response is never stored (see the end of this function).
        let sw_mask = crate::switches::document_mask(sw_on);
        let boundary = sw_mask & crate::switches::BOUNDARY != 0;
        // Only `no-scripting` is a security boundary (A1): the origin must send such a page
        // itself, never a `304` or a part of it. A fonts-only or cosmetic-only page keeps its
        // validators and is judged by A2 alone.
        let mut stripped_validators = false;
        macro_rules! sw_shape {
            () => {
                *sw_shape_memo
                    .get_or_insert_with(|| sw_gate && !site_off(&rctx.profile.load(), &url))
            };
        }
        if boundary && rtype.is_frame() && sw_shape!() {
            // B4, by construction: a document served under `no-scripting` puts the device in the
            // no-referrer register, whatever its headers, markup or redirects say. A frame
            // request that arrives with no `Referer` (a policy or a `data:` parent withheld it)
            // is then shaped too. Nothing about the page is consulted, so no variant of
            // "the page makes its frames lose the Referer" can lift the switch.
            self.internal
                .pages
                .note_register(&dev, crate::switches::BOUNDARY, &[]);
            // When Argus took validators off, a `304` is the origin answering a question nobody
            // asked it (I5): never passed on (the browser would merge it into the copy it asked
            // about), never answered with a second request.
            stripped_validators = crate::switches::has_validators(&headers);
            crate::switches::strip_conditionals(&mut headers);
        }
        if let (Some(sid), false) = (rctx.ext, cookie_drops.is_empty()) {
            let page = if rtype == RequestType::Document {
                host.as_str()
            } else {
                filter_engine::RequestMatcher::host_of(source_url_hinted(
                    &headers,
                    &url,
                    rtype,
                    page_hint.as_deref(),
                ))
            };
            let drops: Vec<(&str, &str, Option<&str>)> = cookie_drops
                .iter()
                .map(|(n, r, l)| (n.as_str(), r.as_str(), l.as_deref()))
                .collect();
            filter_engine::cookie_log().record_blocked_send(
                &self.cookie_provenance,
                sid,
                &filter_engine::cookie_log::Context {
                    host: &host,
                    path: url_path(&url),
                    page_host: page,
                },
                &drops,
            );
        }

        // Stealth Mode: header, URL and cookie edits, decided once per request. Off for hosts in
        // full bypass, pages with ad blocking switched off, and options a `$stealth` exception
        // turns off for the page.
        let st = self.stealth.load_full();
        let mut stealth_mask = 0u32;
        let mut stealth_third = false;
        let mut stealth_seed = 0u32;
        let mut orig_referer: Option<String> = None;
        if st.enabled && !bypass_full {
            let src = source_url_hinted(&headers, &url, rtype, page_hint.as_deref()).to_string();
            stealth_third = rtype != RequestType::Document && stealth::is_third_party(&host, &src);
            let page = if rtype == RequestType::Document || src.is_empty() {
                url.clone()
            } else {
                src.clone()
            };
            let mut m = stealth::mask(&st);
            stealth_seed = stealth::site_seed(&page);
            if m != 0 {
                let profile = rctx.profile.load();
                let probe = SharedEngine::site_probe(&page);
                if profile.engine.site_off_with(&probe)
                    || profile
                        .overlay
                        .as_ref()
                        .is_some_and(|o| o.site_off_with(&probe))
                {
                    m = 0;
                } else {
                    let gens = profile.ext_gens();
                    m &= !ext::stealth_off(gens.layers(), &url, &src, rtype, Some(&ext_budget));
                }
            }
            if m & ext_rules::stealth::TRACKING_PARAMS != 0 {
                if let Some(new_url) = stealth::strip_tracking(&url) {
                    if rtype == RequestType::Document && (method == hyper::Method::GET || is_head) {
                        log_local(
                            rctx,
                            filter_engine::EventAction::Allowed,
                            method.as_str(),
                            &url,
                            "",
                            rtype.as_str(),
                            307,
                            "tracking parameters stripped",
                        );
                        return Ok(rewrite_redirect(&new_url));
                    }
                    url = new_url;
                }
            }
            if m != 0 {
                let kind = stealth::ReqKind {
                    document: rtype == RequestType::Document,
                    unsafe_method: matches!(
                        method,
                        hyper::Method::POST
                            | hyper::Method::PUT
                            | hyper::Method::PATCH
                            | hyper::Method::DELETE
                    ),
                };
                orig_referer =
                    stealth::apply_request(&st, m, &mut headers, &url, stealth_third, kind)
                        .orig_referer;
            }
            stealth_mask = m;
        }

        // Stream the request body upstream; nothing is buffered.
        let has_body = !body.is_end_stream();

        // Destination policy. the client skips its resolver for IP-literal hosts, so literals are
        // judged here; names are judged on what they resolve to, inside the client's resolver.
        if let Err(r) = self.policy.check_literal(&host, port) {
            common::faults::note(common::faults::Fault::PolicyRefusal, &host);
            debug!("Refused destination {host}:{port}: {r}");
            if !bypass_full {
                log_local(
                    rctx,
                    filter_engine::EventAction::Blocked,
                    method.as_str(),
                    &url,
                    "",
                    rtype.as_str(),
                    403,
                    "destination policy",
                );
            }
            return Ok(refused_response());
        }
        let client = if self.policy.is_own_port(port) {
            self.strict_client.load_full()
        } else {
            self.client.load_full()
        };

        let listed = connection_listed(&headers);
        let transformable_request = rtype.is_frame();
        // Code-only resolve override: the client never resolves IP literals, so aim those at the
        // override explicitly (the policy has already judged the requested literal) and keep the
        // original authority in `Host`.
        let mut dial_url = url.clone();
        let mut host_override = None;
        let aim = self
            .resolve_all_to
            .filter(|_| host.parse::<IpAddr>().is_ok())
            .or(pinned);
        if let Some(over) = aim {
            if let Ok(mut u) = url::Url::parse(&url) {
                if u.set_ip_host(over).is_ok() {
                    dial_url = u.to_string();
                    host_override = Some(format!("{url_host}:{port}"));
                }
            }
        }
        // Stealth "Protect from DPI": split the first bytes of a direct connection to the origin
        // (never through an upstream proxy, where the first bytes are not the origin's).
        let dpi_split = stealth_mask & ext_rules::stealth::DPI != 0 && self.proxy.load().is_none();
        // DNS rules that decide where the name resolves: a rewrite connects to the rewritten
        // address (judged by the destination policy like any resolved one), a failing answer fails
        // the request like a failed lookup.
        let mut dns_dial: Vec<IpAddr> = Vec::new();
        if !bypass_full {
            let prof = rctx.profile.load_full();
            match crate::dnspolicy::effect(&prof, rctx, &host, self.dns().as_deref(), &|| {
                static_exception
                    || engine_excepts(
                        &prof,
                        &url,
                        source_url_hinted(&headers, &url, rtype, page_hint.as_deref()),
                        rtype.as_str(),
                    )
            })
            .await
            {
                crate::dnspolicy::DnsEffect::None => {}
                crate::dnspolicy::DnsEffect::Block { rule } => {
                    let v = filter_engine::MatchResult::blocked(rule);
                    return block_outcome(self.block_response(), rtype, &v, &url).into_result();
                }
                crate::dnspolicy::DnsEffect::Fail { rcode, rule } => {
                    let note = crate::dnspolicy::fail_text(rcode, &host, &rule);
                    debug!("{note}");
                    let abort = crate::redirect::aborts_upstream_failure(
                        self.block_response(),
                        rtype,
                        &headers,
                    );
                    log_request(
                        None,
                        rctx,
                        filter_engine::EventAction::Error,
                        method.as_str(),
                        &url,
                        src_of(&orig_referer, &headers, &url, rtype, page_hint.as_deref()),
                        rtype,
                        (!abort).then_some(502),
                        Some(filter_engine::ErrorKind::Other),
                    );
                    if abort {
                        return Err(Error::upstream_unreachable());
                    }
                    return Ok(bad_gateway(&note));
                }
                crate::dnspolicy::DnsEffect::Dial { addrs, rule } => {
                    match crate::dnspolicy::vet(&self.policy, &addrs, port) {
                        Ok(ok) => dns_dial = ok,
                        Err(r) => {
                            common::faults::note(common::faults::Fault::PolicyRefusal, &host);
                            debug!("Refused destination {host}:{port} (DNS rule {rule}): {r}");
                            log_local(
                                rctx,
                                filter_engine::EventAction::Blocked,
                                method.as_str(),
                                &url,
                                "",
                                rtype.as_str(),
                                403,
                                "destination policy",
                            );
                            return Ok(refused_response());
                        }
                    }
                }
            }
        }
        let make_rb = |headers: &HeaderMap| {
            let mut rb = client.request(method.clone(), &dial_url);
            if !dns_dial.is_empty() {
                rb = rb.connect_addrs(&dns_dial);
            }
            if let Some(c) = &ip_check {
                let c = c.clone();
                rb = rb.endpoint_gate(move |a| c.verdict(a));
            }
            if let Some(s) = rctx.upstream_scope() {
                rb = rb.scope(s);
            }
            rb = rb.dpi_split(dpi_split);
            if let Some(h) = &host_override {
                rb = rb.header(HOST, h.clone());
            }
            for (name, value) in headers.iter() {
                // the client sets Host itself; don't forward hop-by-hop headers. Content-Length is
                // only kept for streamed bodies (it keeps the upload un-chunked); the client
                // derives it otherwise.
                if is_hop_by_hop(name)
                    || listed.contains(name)
                    || name == HOST
                    // A document we may rewrite must come back whole, never as a 206 fragment.
                    || (transformable_request
                        && (name == hyper::header::RANGE || name == hyper::header::IF_RANGE))
                    || (!has_body && name.as_str().eq_ignore_ascii_case("content-length"))
                {
                    continue;
                }
                rb = rb.header(name, value);
            }
            rb
        };
        let mut rb = make_rb(&headers);
        // One deadline for the whole request: reading a held body and sending it.
        let started = std::time::Instant::now();
        let timeout_ms = self.request_timeout_ms.load(Ordering::Relaxed);
        if has_body {
            // A small body (declared length) is held, so a request that fails on a stale
            // upstream connection can be sent again; anything else streams, and is never replayed.
            let small = headers
                .get(hyper::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<usize>().ok())
                .is_some_and(|n| n <= crate::upstream::MAX_REPLAY_BODY);
            if small {
                let limit = Duration::from_millis(if timeout_ms == 0 {
                    u64::MAX / 4
                } else {
                    timeout_ms
                });
                match tokio::time::timeout(limit, body.collect()).await {
                    Ok(Ok(c)) => rb = rb.body(c.to_bytes()),
                    Ok(Err(_)) => {
                        return Ok(status_response(
                            StatusCode::BAD_REQUEST,
                            "Request body unreadable",
                        ))
                    }
                    Err(_) => {
                        return Ok(status_response(
                            StatusCode::REQUEST_TIMEOUT,
                            "Request body timeout",
                        ))
                    }
                }
            } else {
                let stream = body
                    .into_data_stream()
                    .map_err(|e| std::io::Error::other(e.to_string()));
                rb = rb.body_stream(stream);
            }
        }

        let abort_ok =
            crate::redirect::aborts_upstream_failure(self.block_response(), rtype, &headers);
        let fail_key = format!("{host}:{port}");
        if abort_ok {
            if let Some(kind) = self.recent_failure(&fail_key) {
                // The immediate retry of an aborted request: no second dial, no second fault.
                if !bypass_full {
                    log_request(
                        None,
                        rctx,
                        filter_engine::EventAction::Error,
                        method.as_str(),
                        &url,
                        src_of(&orig_referer, &headers, &url, rtype, page_hint.as_deref()),
                        rtype,
                        None,
                        Some(kind),
                    );
                }
                return Err(Error::upstream_unreachable());
            }
        }
        let sent = if timeout_ms == 0 {
            rb.send().await
        } else {
            match tokio::time::timeout(
                Duration::from_millis(timeout_ms).saturating_sub(started.elapsed()),
                rb.send(),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => {
                    common::faults::note(common::faults::Fault::UpstreamTimeout, &host);
                    let abort = abort_ok;
                    if abort {
                        self.note_failure(
                            fail_key.clone(),
                            filter_engine::ErrorKind::UpstreamTimeout,
                        );
                    }
                    if !bypass_full {
                        log_request(
                            None,
                            rctx,
                            filter_engine::EventAction::Error,
                            method.as_str(),
                            &url,
                            src_of(&orig_referer, &headers, &url, rtype, page_hint.as_deref()),
                            rtype,
                            (!abort).then_some(504),
                            Some(filter_engine::ErrorKind::UpstreamTimeout),
                        );
                    }
                    if abort {
                        return Err(Error::upstream_unreachable());
                    }
                    return Ok(status_response(
                        StatusCode::GATEWAY_TIMEOUT,
                        "Upstream timeout",
                    ));
                }
            }
        };
        let resp = match sent {
            Ok(r) if stripped_validators && r.status() == StatusCode::NOT_MODIFIED => {
                return Ok(bad_gateway(
                    "Upstream answered 304 to a request Argus sent without validators",
                ));
            }
            Ok(r) => r,
            Err(e) if ip_check.is_some() && e.blocked_rule().is_some() => {
                // The connection's address matched an `$ipaddress` rule: nothing was sent.
                let (Some(check), Some(id)) = (ip_check.as_ref(), e.blocked_rule()) else {
                    unreachable!("guarded above")
                };
                let rule = self.record_ip_block(
                    rctx,
                    check,
                    id,
                    method.as_str(),
                    &url,
                    &host,
                    rtype,
                    source_url_hinted(&headers, &url, rtype, page_hint.as_deref()),
                );
                let v = filter_engine::MatchResult::blocked(rule);
                return block_outcome(self.block_response(), rtype, &v, &url).into_result();
            }
            Err(e) if is_refusal(&e) => {
                common::faults::note(common::faults::Fault::PolicyRefusal, &host);
                debug!("Refused destination {host}:{port} (resolved): {e}");
                // A public name that resolves to 0.0.0.0, `::` or loopback is a DNS sinkhole's
                // answer for a blocked name: under `fail` the request fails like a network
                // error (no 403 the page would take for a loaded resource).
                let sinkhole =
                    crate::policy::refusal_of(&e) == Some(crate::policy::Refusal::Sinkhole);
                let abort = sinkhole && crate::redirect::aborts(self.block_response(), rtype);
                if !bypass_full {
                    log_local_with(
                        rctx,
                        filter_engine::EventAction::Blocked,
                        method.as_str(),
                        &url,
                        "",
                        rtype.as_str(),
                        (!abort).then_some(403),
                        if sinkhole {
                            common::net_policy::Refusal::SINKHOLE_REASON
                        } else {
                            "destination policy"
                        },
                        sinkhole.then_some(if abort {
                            filter_engine::EventOutcome::Aborted
                        } else {
                            filter_engine::EventOutcome::Synthetic
                        }),
                    );
                }
                if abort {
                    return Err(Error::blocked());
                }
                return Ok(refused_response());
            }
            Err(e) => {
                common::faults::note(common::faults::Fault::UpstreamError, &host);
                warn!("Upstream error for {url}: {}", error_chain(&e));
                let kind = e.kind();
                let abort = abort_ok;
                if abort {
                    self.note_failure(fail_key.clone(), kind);
                }
                let hostport = common::certstore::hostport(&url_host, port);
                // A certificate failure: one cached, single-flight probe handshake tells which
                // certificate was presented and why it was rejected.
                let failed_fp = match (&self.prober, kind, scheme) {
                    (Some(p), filter_engine::ErrorKind::UpstreamTls, "https") => {
                        p.probe(&url_host, port).await
                    }
                    _ => None,
                };
                if kind == filter_engine::ErrorKind::UpstreamTls {
                    self.certs.note_seen(&hostport, &rctx.profile.load().label);
                }
                if !bypass_full {
                    log_request(
                        failed_fp.as_deref(),
                        rctx,
                        filter_engine::EventAction::Error,
                        method.as_str(),
                        &url,
                        src_of(&orig_referer, &headers, &url, rtype, page_hint.as_deref()),
                        rtype,
                        (!abort).then_some(502),
                        Some(kind),
                    );
                }
                if abort {
                    return Err(Error::upstream_unreachable());
                }
                if kind == filter_engine::ErrorKind::UpstreamTls {
                    let info = failed_fp
                        .as_deref()
                        .and_then(|fp| self.certs.info(fp, Some(&hostport)))
                        .filter(|i| i.verdict == common::certstore::Verdict::Invalid);
                    return Ok(crate::redirect::cert_error_response(
                        &url_host,
                        info.as_ref(),
                    ));
                }
                return Ok(bad_gateway(&format!("Upstream error: {e}")));
            }
        };

        let status = resp.status();
        // A bot-protection challenge document: relayed as it came (see `CHALLENGE_MARKERS`).
        let challenge = is_challenge_response(rtype, status, resp.headers());
        // `no-large-media`: a large image or media response is held back (answered at once), or,
        // with no length to judge, forwarded and cut off once the threshold is reached.
        let mut lm_watch: Option<(u64, String)> = None;
        if let Some(l) = lm
            .as_ref()
            .filter(|_| crate::large_media::judged(status, is_head))
        {
            let verdict = crate::large_media::verdict(status, resp.headers(), l.kib);
            let allowed = verdict != crate::large_media::Verdict::Pass
                && rctx.ext.is_some_and(|session| {
                    self.internal.gm.ext().large_media_allowed(
                        session,
                        &l.page,
                        &url,
                        rtype == RequestType::Media,
                    )
                });
            match verdict {
                crate::large_media::Verdict::Block if !allowed => {
                    return Ok(self.large_media_block(
                        rctx,
                        method.as_str(),
                        &url,
                        src_of(&orig_referer, &headers, &url, rtype, page_hint.as_deref()),
                        rtype,
                        &l.rule,
                    ));
                }
                crate::large_media::Verdict::Watch(n) if !allowed => {
                    lm_watch = Some((n, l.rule.clone()));
                }
                _ => {}
            }
        }
        // The log line of a watched body waits for how it ends (whole, or cut off).
        let mut deferred_log: Option<Option<String>> = None;
        // The response row of a request waits until the page-level exceptions had their say, so
        // a request is one row and the row names the exception that lifted a block or rewrite.
        let mut pending_row: Option<Option<String>> = None;
        let flush_row = |cert_fp: Option<&str>, lift: &Option<PageHit>| {
            log_request_rule_listed(
                cert_fp,
                rctx,
                filter_engine::EventAction::Allowed,
                method.as_str(),
                &url,
                src_of(&orig_referer, &headers, &url, rtype, page_hint.as_deref()),
                rtype,
                Some(status.as_u16()),
                None,
                lift.as_ref()
                    .map_or(if challenge { CHALLENGE_NOTE } else { "" }, |h| {
                        h.rule.as_str()
                    }),
                lift.as_ref().and_then(|h| h.list.as_deref()),
            );
        };
        if page_lift.is_none() {
            page_lift = ip_lift_slot.get().cloned();
        }
        if !bypass_full {
            // The certificate of the connection that served this very response.
            let cert_fp = resp.peer_certificate().and_then(|der| {
                // A completed response proves the chain verified for this host and port.
                let hostport = common::certstore::hostport(&url_host, port);
                let fp = self
                    .certs
                    .record_ok(&hostport, der, &|| crate::ev::is_ev_der(der))?;
                self.certs.note_seen(&hostport, &rctx.profile.load().label);
                Some(fp)
            });
            if lm_watch.is_some() {
                deferred_log = Some(cert_fp);
            } else {
                pending_row = Some(cert_fp);
            }
        }
        // Moved out of the response (the body stream does not need them): no header-map copy.
        let mut resp = resp;
        let mut resp_headers = std::mem::take(resp.headers_mut());
        stealth::apply_response(&st, stealth_mask, &mut resp_headers, stealth_third);
        // A relayed response that redirects: the hop it names is checked here, before the
        // browser can follow it (Argus decrypted this hop, so it sees every one). Together with
        // the check of the first hop (`route`) this makes every hop the browser follows one the
        // proxy approved beforehand.
        if let (Some(r), true) = (relay.as_deref(), status.is_redirection()) {
            // Exactly one `Location`, non-empty, that parses once decoded the way browsers do
            // (lossy UTF-8), or the response is refused; the browser would follow what we cannot
            // read.
            let ok = match relay_redirect_target(&url, &resp_headers) {
                Ok(None) => true,
                Ok(Some(t)) => {
                    self.internal
                        .gm
                        .ext()
                        .check_hop(r, &t, rctx.ext, rctx.ext_store.as_deref().unwrap_or(""))
                        .await
                }
                Err(()) => false,
            };
            if !ok {
                debug!("Refused a relayed redirect from {host}");
                log_local(
                    rctx,
                    filter_engine::EventAction::Blocked,
                    method.as_str(),
                    &url,
                    "",
                    rtype.as_str(),
                    502,
                    "relayed redirect refused",
                );
                // No Set-Cookie, no Location: only the refusal.
                if let Some(c) = pending_row.take() {
                    flush_row(c.as_deref(), &page_lift);
                }
                return Ok(Response::builder()
                    .status(hyper::StatusCode::BAD_GATEWAY)
                    .header("cache-control", "no-store")
                    .header("x-adblock-note", "relayed redirect refused")
                    .body(crate::inject::full_body(bytes::Bytes::new()))
                    .expect("relay redirect refusal"));
            }
        }
        let mut kind = classify_body(is_head, status, rtype, &resp_headers);
        // Script policy applies to every HTML document, `no-transform` or not: it adds headers
        // only, never rewrites a body the origin asked us to leave alone.
        let spol: Option<Arc<crate::scriptctl::DocEntry>> =
            if kind == BodyKind::Html && !is_head && status.as_u16() >= 200 && !bypass_full {
                rctx.profile.load().script_control.as_ref().and_then(|sc| {
                    sc.document(
                        if scheme == "http" { "http" } else { "https" },
                        &url_host,
                        port,
                    )
                })
            } else {
                None
            };
        // The in-page shim (WebRTC, Push, Location, DNT/GPC properties) goes into frames only.
        let stealth_js = if rtype.is_frame() && kind == BodyKind::Html && !challenge {
            stealth::script(&st, stealth_mask, stealth_seed)
        } else {
            None
        };
        let policy_nonce = spol.as_ref().map(|_| crate::inject::new_nonce());
        // `Cache-Control: no-transform`: no body rewriting at all (header edits still apply).
        if self.respect_no_transform.load(Ordering::Relaxed)
            && resp_headers
                .get_all(hyper::header::CACHE_CONTROL)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .any(|d| d.trim().eq_ignore_ascii_case("no-transform"))
        {
            kind = BodyKind::None;
        }
        if bypass_full {
            kind = BodyKind::None;
        }
        if challenge {
            // The body goes through byte for byte (nothing of ours is injected, the page's own
            // policy is not rewritten). What needs no body stays: the script policy's headers,
            // `$csp`, `$header=` blocks and `$removeheader` edits (the `kind == None` path below
            // keeps header edits only).
            kind = BodyKind::None;
        }
        // HEAD / 1xx / 204 / 205 / 304 never carry a body, whatever the origin's length says.
        let body_allowed = !is_head
            && status.as_u16() >= 200
            && status != StatusCode::NO_CONTENT
            && status != StatusCode::RESET_CONTENT
            && status != StatusCode::NOT_MODIFIED;

        // Per-response work, decided once from the URL, type and headers.
        let (enabled, cosmetics) = {
            let profile = rctx.profile.load();
            let enabled = profile.engine.is_enabled() && rctx.adblock_on() && !bypass_full;
            // The lists' engine output and the profile's own are kept apart until the page-level
            // exceptions are known: each is masked by what reaches it, then they are merged.
            let cos = (enabled && !page_off && kind == BodyKind::Html && body_allowed).then(|| {
                let c = profile.engine.cosmetic_for_variant(&url, rctx.variant());
                let ov = profile
                    .overlay
                    .as_ref()
                    .map(|ov| ov.cosmetic_for_variant(&url, rctx.variant()));
                (c, ov)
            });
            (enabled, cos)
        };
        // Lock-free read (no refcount traffic); held only across the synchronous lookup.
        let source = self.transform_source.load();
        // The page that made the request, as the request names it (the `Referer` before Stealth
        // Mode trimmed it, else the `Origin`): empty when it names none.
        let resp_page_src: &str = match &orig_referer {
            Some(r) if rtype != RequestType::Document => r.as_str(),
            _ => page_source(&headers, page_hint.as_deref()).unwrap_or(""),
        };
        let top_refs: Vec<&str> = top_pages.iter().map(String::as_str).collect();
        let judge_response = |mask: [u32; 2]| -> ResponseTransforms {
            source
                .as_ref()
                .as_ref()
                .and_then(|s| {
                    s.transforms_for(&ResponseInfo {
                        gens: generation.as_ref(),
                        method: method.as_str(),
                        source_url: src_of(
                            &orig_referer,
                            &headers,
                            &url,
                            rtype,
                            page_hint.as_deref(),
                        ),
                        url: &url,
                        request_type: rtype,
                        status,
                        top_urls: &top_refs,
                        request_headers: &headers,
                        response_headers: &resp_headers,
                        page_mask: mask,
                    })
                })
                .unwrap_or_default()
        };
        let mut transforms: ResponseTransforms = if enabled && !page_off {
            judge_response([0; 2])
        } else {
            ResponseTransforms::default()
        };
        // A page-level exception (AdGuard `$urlblock`, `$content`, `$document`) of the page that
        // made the request, or of the document itself, switches off `$cookie`, `$removeheader`,
        // `$permissions`, `$replace`, `$jsonprune`, `$hls`, HTML filters... Asked only for a
        // response something would rewrite, and the response is judged again without what the
        // exceptions reach.
        if enabled && !page_off && transforms.has_rewrites() {
            if let (Some(g), true) = (
                generation.as_ref(),
                generation
                    .as_ref()
                    .is_some_and(|g| g.layers().has_page_exceptions())
                    || rctx
                        .profile
                        .load()
                        .engine
                        .with_generation(|g| g.has_document_exceptions())
                    || rctx.profile.load().overlay.as_ref().is_some_and(|o| {
                        o.is_enabled() && o.with_generation(|g| g.has_document_exceptions())
                    }),
            ) {
                let prof = rctx.profile.load();
                let lift = PageLift::default();
                let pc = PageCtx {
                    pages: &self.internal.pages,
                    dev: &dev,
                    profile: &prof,
                    lift: &lift,
                };
                let exc = pc.exceptions(g.layers(), resp_page_src, &url, rtype);
                let mask = exc.masks();
                if mask != [0; 2] {
                    let lifted = judge_response(mask);
                    if let Some(hit) = exc.naming(false, u32::MAX) {
                        if page_lift.is_none() && lifted.rewrite_key() != transforms.rewrite_key() {
                            page_lift = Some(hit.clone());
                        }
                    }
                    transforms = lifted;
                }
            }
        }
        if sw_on & common::switches::bits::COSMETIC != 0 {
            // `no-cosmetic-filtering`: what `$elemhide` does. Scriptlets and HTML filters stay on
            // (uBO does not gate them on this switch).
            transforms.disabled |= ext_rules::target::PCSS;
            transforms.disabled_own |= ext_rules::target::PCSS;
        }
        // `@@...$document` (and `$urlblock`) exceptions the engine holds switch off every `$csp`
        // and `$referrerpolicy` rule of the page (AdGuard KB "$document"); the ones the extended
        // index holds were applied by its own plan. The profile's own engine's exception cancels
        // the policies of both layers, the lists' only the lists' own. Looked up only when such a
        // rule matched.
        if !transforms.csp.is_empty() || transforms.referrer_policy.is_some() {
            let prof = rctx.profile.load();
            let own_off = prof
                .overlay
                .as_ref()
                .is_some_and(|ov| ov.is_enabled() && document_excepted(ov, &url));
            if own_off {
                transforms.csp.clear();
                transforms.referrer_policy = None;
                transforms.referrer_header = None;
            } else if document_excepted(&prof.engine, &url) {
                let lists = transforms.csp.len() - transforms.csp_own;
                transforms.csp.drain(..lists);
                if !transforms.referrer_own {
                    transforms.referrer_policy = None;
                    transforms.referrer_header = None;
                }
            }
            // The same policy from both layers is one header.
            if transforms.csp_own > 0 {
                let mut seen: Vec<String> = Vec::new();
                transforms.csp.retain(|p| {
                    let new = !seen.contains(p);
                    if new {
                        seen.push(p.clone());
                    }
                    new
                });
            }
        }
        if let Some(rule) = transforms.block.take() {
            // A page-level `$urlblock` / `$document` exception on the page that made the request
            // lifts a `$header` block of its response too (asked only for a response a rule
            // blocks).
            let lifted = rtype != RequestType::Document && {
                let prof = rctx.profile.load();
                let lift = PageLift::default();
                let pc = PageCtx {
                    pages: &self.internal.pages,
                    dev: &dev,
                    profile: &prof,
                    lift: &lift,
                };
                generation.as_ref().is_some_and(|g| {
                    pc.exceptions(g.layers(), resp_page_src, &url, rtype)
                        .lifting(transforms.block_own)
                        .map(|hit| {
                            page_lift.get_or_insert_with(|| hit.clone());
                        })
                        .is_some()
                })
            };
            if !lifted {
                // A `$header` rule matched the response: answer with the block response instead.
                debug!("Blocked {} by response rule {}", url, rule);
                if let Some(c) = pending_row.take() {
                    flush_row(c.as_deref(), &page_lift);
                }
                let v = filter_engine::MatchResult::blocked(rule);
                return block_outcome(self.block_response(), rtype, &v, &url).into_result();
            }
        }
        if let Some(c) = pending_row.take() {
            flush_row(c.as_deref(), &page_lift);
        }
        // Cookie provenance: names and attributes of every `Set-Cookie`, never values; only for
        // a connection bound to an extension session and only while the setting is on.
        if let Some(sid) = rctx.ext {
            if self.cookie_provenance.load(Ordering::Relaxed)
                && resp_headers.contains_key(hyper::header::SET_COOKIE)
            {
                let page = if rtype == RequestType::Document {
                    host.as_str()
                } else {
                    filter_engine::RequestMatcher::host_of(src_of(
                        &orig_referer,
                        &headers,
                        &url,
                        rtype,
                        page_hint.as_deref(),
                    ))
                };
                fn source(
                    s: &crate::rewrite::CookieSource,
                ) -> filter_engine::cookie_log::Source<'_> {
                    filter_engine::cookie_log::Source {
                        rule: &s.rule,
                        list_id: s.list_id.as_deref(),
                    }
                }
                let touches: Vec<filter_engine::cookie_log::Touch<'_>> = transforms
                    .cookie_touches
                    .iter()
                    .map(|t| filter_engine::cookie_log::Touch {
                        index: t.index,
                        stripped: t.stripped,
                        max_age: t.max_age.as_ref().map(|(m, s)| (*m, source(s))),
                        same_site: t.same_site.as_ref().map(|(n, s)| {
                            let n = match n {
                                ext_rules::SameSite::None => {
                                    filter_engine::cookie_log::SameSite::None
                                }
                                ext_rules::SameSite::Lax => {
                                    filter_engine::cookie_log::SameSite::Lax
                                }
                                ext_rules::SameSite::Strict => {
                                    filter_engine::cookie_log::SameSite::Strict
                                }
                            };
                            (n, source(s))
                        }),
                        rule: &t.rule,
                        list_id: t.list_id.as_deref(),
                    })
                    .collect();
                filter_engine::cookie_log().record_response(
                    &self.cookie_provenance,
                    sid,
                    &filter_engine::cookie_log::Context {
                        host: &host,
                        path: url_path(&url),
                        page_host: page,
                    },
                    resp_headers
                        .get_all(hyper::header::SET_COOKIE)
                        .iter()
                        .map(|v| (v.as_bytes(), v.to_str().is_ok())),
                    &touches,
                );
            }
        }
        if kind == BodyKind::None {
            // Redirects, 204s, `no-transform`, downloads...: header edits only.
            transforms = ResponseTransforms {
                header_edits: std::mem::take(&mut transforms.header_edits),
                csp: std::mem::take(&mut transforms.csp),
                referrer_header: transforms.referrer_header.take(),
                ..Default::default()
            };
        }

        let codings = response_codings(&resp_headers);
        let out_coding = match &codings {
            Ok(c) if !c.is_empty() => choose_encoding(&headers),
            _ => None,
        };
        let origin_coded = matches!(&codings, Ok(c) if !c.is_empty());
        let content_type = resp_headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        let mut csp_values: Vec<Option<String>> = Vec::new();
        // How many of the entries of `csp_values` belong to the origin's own policies; the
        // `$csp` ones follow.
        let mut csp_origin = 0usize;
        let mut csp_ro_values: Vec<Option<String>> = Vec::new();
        let mut rewritten = false;
        let mut utf8_charset = false;
        let mut text_changed = false;
        // Public id of a document that got userscripts (`Server-Timing: argus`).
        let mut server_timing: Option<String> = None;
        // The document carries single-use bundle tags: it must never be reused from a cache.
        let mut us_bundled = false;
        // The nonce of the script tags Argus put in this document's head, when it did: the
        // `no-scripting` policy admits exactly those (see `switches::document_csp`).
        let mut injected_nonce: Option<String> = None;
        // The `'sha256-...'` source of the inline script friendly frames run (see `inject::frame_script`).
        let mut frame_token: Option<String> = None;
        let body: ProxyBody = match (kind, codings) {
            (BodyKind::Html, Ok(codings))
                if (enabled || spol.is_some() || stealth_js.is_some()) && body_allowed =>
            {
                let origin = csp::PageOrigin::new(
                    if scheme == "http" { "http" } else { "https" },
                    &url_host,
                    port,
                );
                let nonce = policy_nonce
                    .clone()
                    .unwrap_or_else(crate::inject::new_nonce);
                let style_nonce = crate::inject::new_nonce();
                let mut csp_headers: Vec<&str> = resp_headers
                    .get_all("content-security-policy")
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .collect();
                csp_origin = csp_headers.len();
                // The `$csp` policies go through the same adaptation as the origin's: a
                // `script-src 'none'` must not stop the scripts Argus puts in this document.
                csp_headers.extend(transforms.csp.iter().map(String::as_str));
                let (blocks_scripts, opaque) = csp::sandbox_facts(&csp_headers);
                let (mut cos, ov_cos) = cosmetics.unwrap_or_default();
                // `$elemhide` / `$specifichide` / `$jsinject` exceptions (seen by the ext index) and
                // `@@...$document` exceptions (accepted by adblock-rust itself, so the ext index
                // never sees them) mask what the cosmetic engines produced too: they implement
                // none of them. A list's exception reaches the lists' output only; the profile's
                // own reaches both, so each engine's output is masked by what reaches it, and the
                // extended plan's injections (which it already judged layer by layer) by the
                // engine-held `@@$document` of the layer they came from.
                let (doc_lists, doc_own) = {
                    let prof = rctx.profile.load();
                    (
                        document_excepted(&prof.engine, &url),
                        prof.overlay
                            .as_ref()
                            .is_some_and(|ov| ov.is_enabled() && document_excepted(ov, &url)),
                    )
                };
                let all = ext_rules::target::ALL;
                let switch = if sw_on & common::switches::bits::COSMETIC != 0 {
                    ext_rules::target::PCSS
                } else {
                    0
                };
                let lists_off = if doc_lists || doc_own { all } else { 0 } | switch;
                let own_off = if doc_own { all } else { 0 } | switch;
                // The own engine's `@@$generichide` (which adblock-rust only applies to its own
                // output) switches the lists' generic hides off too.
                let own_generichide = ov_cos.as_ref().is_some_and(|o| o.generichide);
                let ghide = if own_generichide {
                    ext_rules::target::GENERICHIDE
                } else {
                    0
                };
                mask_cosmetics(&mut cos, transforms.disabled | lists_off | ghide, || {
                    generic_hides(&rctx.profile.load().engine, None)
                });
                if let Some(mut ov) = ov_cos {
                    mask_cosmetics(&mut ov, transforms.disabled_own | own_off, || {
                        let prof = rctx.profile.load();
                        prof.overlay
                            .as_ref()
                            .map(|o| generic_hides(o, None))
                            .unwrap_or_default()
                    });
                    // An own `site#@#+js(x)` also cancels the lists' scriptlet (adblock-rust can
                    // only cancel one of its own engine's).
                    {
                        let prof = rctx.profile.load();
                        if let Some(o) = prof.overlay.as_ref() {
                            let ex = o.scriptlet_exceptions(&url);
                            if !ex.is_empty() {
                                cancel_scriptlets(&mut cos, &ex, &prof.engine);
                            }
                        }
                    }
                    merge_cosmetics(&mut cos, ov);
                }
                {
                    use ext_rules::target::{JS, PCSS, SCRIPTLET, SNIPPET, SPECIFICHIDE};
                    let procedural = PCSS | SPECIFICHIDE;
                    let scripts = JS | SCRIPTLET | SNIPPET;
                    clear_layers(
                        &mut transforms.procedural,
                        &mut transforms.procedural_own,
                        lists_off & procedural != 0,
                        own_off & procedural != 0,
                    );
                    let (l, o) = (lists_off & scripts != 0, own_off & scripts != 0);
                    clear_layers(&mut transforms.scripts, &mut transforms.scripts_own, l, o);
                    clear_layers(
                        &mut transforms.scriptlets,
                        &mut transforms.scriptlets_own,
                        l,
                        o,
                    );
                }
                if let Some(js) = &stealth_js {
                    // Runs first, before any page script (the scriptlet slot).
                    cos.injected_script = format!("{js}\n{}", cos.injected_script);
                }
                // Extended CSS the engine rejected goes to the in-page procedural evaluator.
                // Rules without a host of their own are generic (no shadow roots, no hook); one that
                // a site's own rule also gives is that site's.
                let mut ext_generic: std::collections::HashSet<String> = Default::default();
                let mut specific: std::collections::HashSet<String> = Default::default();
                for (selector, style, media) in &transforms.procedural {
                    let action = match style {
                        Some(s) if is_remove_style(s) => serde_json::json!({"type": "remove"}),
                        Some(s) => serde_json::json!({"type": "style", "arg": s}),
                        None => serde_json::json!({"type": "hide"}),
                    };
                    let mut item = serde_json::json!({"selector": [{"type": "css-selector", "arg": selector}], "action": action});
                    if let Some(m) = media {
                        item["media"] = serde_json::Value::String(m.clone());
                    }
                    let item = item.to_string();
                    if transforms
                        .procedural_site
                        .iter()
                        .any(|(s, st, m)| s == selector && st == style && m == media)
                    {
                        specific.insert(item.clone());
                    } else {
                        ext_generic.insert(item.clone());
                    }
                    cos.procedural_actions.push(item);
                }
                {
                    // Plain-engine rules a site shares with a generic rule (same selector text).
                    let prof = rctx.profile.load();
                    specific.extend(prof.engine.site_overlap(&url));
                    if let Some(ov) = prof.overlay.as_ref().filter(|o| o.is_enabled()) {
                        specific.extend(ov.site_overlap(&url));
                        specific.extend(cross_overlap(&prof.engine, ov, &url));
                    }
                }
                // Scriptlet calls from extended rules (generic `##+js()`, AdGuard-only ones): the
                // resource library's code when it has the scriptlet, else the page runtime's own.
                for (name, args, trusted) in std::mem::take(&mut transforms.scriptlets) {
                    let code = rctx
                        .profile
                        .load()
                        .engine
                        .scriptlet_script(&name, &args, trusted);
                    match code {
                        filter_engine::ExtScriptlet::Script(js) => {
                            cos.injected_script.push('\n');
                            cos.injected_script.push_str(&js);
                        }
                        // The library has it and the rule's list is not trusted.
                        filter_engine::ExtScriptlet::NeedsTrust => {}
                        // The page runtime's own `trusted-*` ones need a trusted list too.
                        filter_engine::ExtScriptlet::Missing
                            if !trusted && is_trusted_name(&name) => {}
                        filter_engine::ExtScriptlet::Missing => transforms.scripts.extend(
                            ext_rules::Injection::Scriptlet {
                                name,
                                args,
                                trusted,
                            }
                            .script_body(),
                        ),
                    }
                }
                let ext_script = transforms.scripts.join(";\n");
                // Userscripts: matched against the profile's index (one atomic load and an
                // emptiness check when there are none); nothing at all under `sandbox`.
                let us = if blocks_scripts
                    || !enabled
                    || !self.internal.us_enabled.load(Ordering::Relaxed)
                {
                    None
                } else {
                    let prof = rctx.profile.load();
                    prof.script_index.as_ref().and_then(|ix| {
                        let idx = ix.load();
                        if idx.is_empty() {
                            return None; // zero cost: no allocation, no probe
                        }
                        // Bound to the extension session this connection authenticated as
                        // on the extension listener, if any (never from a header).
                        let session = rctx
                            .ext
                            .filter(|s| self.internal.gm.ext().allows(*s, &prof.name));
                        let store = rctx.ext_store.as_deref().unwrap_or("");
                        // `@@...$extension` exceptions leave out all userscripts, or those named.
                        self.internal.gm.plan_document_filtered(
                            &idx,
                            &prof.name,
                            &host,
                            &url,
                            &origin_of(scheme, &url_host, port),
                            rtype != RequestType::Subdocument,
                            session,
                            store,
                            &transforms.userscripts_off,
                        )
                    })
                };
                server_timing = us.as_ref().and_then(|p| p.mdoc.clone());
                let us_srcs: &[String] = us.as_ref().map_or(&[], |p| &p.srcs);
                us_bundled = !us_srcs.is_empty();
                let panel_key = if enabled && !blocks_scripts {
                    self.internal.panel.hotkey(rctx)
                } else {
                    None
                };
                let menu_mode = if us.is_some() && enabled && !blocks_scripts {
                    self.internal.panel.menu_mode(rctx)
                } else {
                    None
                };
                let sw_guard = self.guard_service_workers.load(Ordering::Relaxed)
                    && enabled
                    && !page_off
                    && !self.sw_guard_exempt(rctx, &host, &url);
                // A document a switch shapes also unregisters the site's workers (A8), whatever the
                // guard setting or its exempt list say: a worker that answers navigations from
                // its cache is no friend of a switch. (CacheStorage and IndexedDB stay.)
                let unregister_sw = !blocks_scripts
                    && ((us.is_some()
                        && rctx.profile.load().script_index.as_ref().is_some_and(|ix| {
                            self.internal
                                .gm
                                .blocks_service_workers_in(&ix.load(), &host)
                        }))
                        || sw_guard
                        || (boundary && sw_shape!()));
                let generic: Vec<_> = {
                    let prof = rctx.profile.load();
                    std::iter::once(Arc::new(ext_generic))
                        .chain(std::iter::once(prof.engine.generic_cosmetics()))
                        .chain(
                            prof.overlay
                                .as_ref()
                                .filter(|o| o.is_enabled())
                                .map(|o| o.generic_cosmetics()),
                        )
                        .collect()
                };
                let head = if enabled || stealth_js.is_some() {
                    build_head(&PageSpec {
                        generic: &generic,
                        specific: &specific,
                        unregister_sw,
                        sw_guard: sw_guard && !blocks_scripts,
                        userscripts: us_srcs,
                        panel: panel_key.as_ref(),
                        menu: menu_mode,
                        ext: us.as_ref().is_some_and(|p| p.ext_bound),
                        ext_script: &ext_script,
                        cosmetics: &cos,
                        internal: &self.internal,
                        host: &host,
                        nonce: &nonce,
                        style_nonce: &style_nonce,
                        script_ok: !blocks_scripts,
                        // The observer is the cosmetic-filter runtime: not with the site switch
                        // off. Userscripts and the panel do not need it.
                        observer_ok: !opaque && enabled && !page_off,
                    })
                } else {
                    Default::default()
                };
                let head_has_script = head.has_script;
                // The hash of the frame script goes wherever the nonce does: frames inherit the
                // policy and their script carries no nonce.
                frame_token = head.frame_hash.clone();
                let nonces = csp::Nonces {
                    script: &nonce,
                    style: &style_nonce,
                    frame: frame_token.as_deref(),
                };
                let needs = csp::Needs {
                    script: head.has_script,
                    style: head.has_style || us.as_ref().is_some_and(|p| p.style),
                    connect: head.observer
                        || panel_key.is_some()
                        || us.as_ref().is_some_and(|p| p.connect),
                };
                let meta_csp: Option<crate::rewrite::MetaCsp> =
                    if needs.connect || frame_token.is_some() {
                        let (origin, nonce, style_nonce, frame, connect) = (
                            origin.clone(),
                            nonce.clone(),
                            style_nonce.clone(),
                            frame_token.clone(),
                            needs.connect,
                        );
                        Some(Arc::new(move |c: &str| {
                            let a = csp::adapt(
                                c,
                                csp::PolicyKind::Meta,
                                &origin,
                                csp::Nonces {
                                    script: &nonce,
                                    style: &style_nonce,
                                    frame: frame.as_deref(),
                                },
                                csp::Needs {
                                    connect,
                                    ..Default::default()
                                },
                            );
                            a.changed.then_some(a.text)
                        }))
                    } else {
                        None
                    };
                let plan = HtmlPlan {
                    head_html: head.html,
                    injections: transforms.injections.clone(),
                    remove_selectors: transforms.remove_selectors.clone(),
                    replacements: transforms.text_replacements.clone(),
                    element_filters: transforms.element_filters.clone(),
                    dom_filters: transforms.dom_filters.clone(),
                    meta_csp,
                    meta_referrer: transforms.referrer_policy.clone(),
                    meta_referrer_tighten: transforms.referrer_tighten,
                    policy: spol.as_ref().and_then(|e| e.html.clone()),
                    unwrap_noscript: sw_on & common::switches::bits::SCRIPTING != 0,
                };
                // `$replace` & co. on a document run on the decoded text first; the HTML stages
                // (removals, injections, cosmetics) then see the result.
                let pre = transforms
                    .body
                    .clone()
                    .filter(|t| media_type(&resp_headers).is_some_and(|m| t.applies_to(&m)));
                if plan.is_empty() && pre.is_none() {
                    passthrough_body(resp)
                } else {
                    csp_values = csp::adapt_headers(&csp_headers, &origin, nonces, needs).0;
                    // Report-Only policies get the same allowances so that our own tags do not
                    // produce violation reports (they are not enforced: nothing is weakened).
                    let ro_headers: Vec<&str> = resp_headers
                        .get_all("content-security-policy-report-only")
                        .iter()
                        .filter_map(|v| v.to_str().ok())
                        .collect();
                    csp_ro_values =
                        csp::adapt_report_only(&ro_headers, &origin, nonces, needs, blocks_scripts);
                    match transform_html(resp, codings, out_coding, content_type.clone(), plan, pre)
                        .await
                    {
                        Outcome::Html {
                            body,
                            utf8_charset: u,
                            dom,
                            skip,
                            ..
                        } => {
                            crate::rewrite::pipeline::note_skip(&host, skip);
                            if let Some(skip) = &dom.skipped {
                                // Never silent: a rule that matched this page did not run.
                                tracing::warn!(
                                    host = %host,
                                    reason = skip.kind.label(),
                                    "HTML filter rules that need the parsed document were not applied: {}",
                                    skip.why
                                );
                                crate::rewrite::pipeline::note_host_skip(&host, skip.kind);
                            } else if dom.removed > 0 {
                                tracing::debug!(host = %host, removed = dom.removed, "HTML filters removed elements");
                            }
                            rewritten = true;
                            utf8_charset = u;
                            if head_has_script {
                                injected_nonce = Some(nonce.clone());
                            }
                            body
                        }
                        Outcome::Untouched(b, why) => {
                            csp_values.clear();
                            csp_ro_values.clear();
                            crate::rewrite::pipeline::note_skip(&host, why);
                            b
                        }
                        Outcome::Text { body } => body,
                    }
                }
            }
            (BodyKind::Other | BodyKind::Html, Ok(codings))
                if body_allowed
                    && transforms.body.as_ref().is_some_and(|t| {
                        media_type(&resp_headers).is_some_and(|m| t.applies_to(&m))
                    }) =>
            {
                let t = transforms.body.clone().expect("checked");
                match transform_text(resp, codings, out_coding, t).await {
                    Outcome::Text { body } => {
                        text_changed = true;
                        body
                    }
                    Outcome::Untouched(b, why) => {
                        crate::rewrite::pipeline::note_skip(&host, why);
                        b
                    }
                    Outcome::Html { body, .. } => body,
                }
            }
            _ if !body_allowed => full_body(Bytes::new()),
            _ => passthrough_body(resp),
        };
        let changed = rewritten || text_changed;
        if !rewritten {
            server_timing = None;
        }

        let listed_resp = connection_listed(&resp_headers);
        // A `304`: the browser merges its headers into the stored response (Cache-Control,
        // Content-Disposition and the like; measured), so on a profile with switches none that
        // speaks for freshness, type or policy may reach it (A5): the stored copy keeps its own,
        // and what the origin or a rule says now only reaches a `200`. A document with a script
        // policy keeps its stored policy lines the same way, on any profile.
        // (A `304` has no body kind, so `spol` is empty for it: the script policy is asked again.)
        let doc_policy: Option<Arc<crate::scriptctl::DocEntry>> =
            if status == StatusCode::NOT_MODIFIED && rtype.is_frame() && !bypass_full {
                rctx.profile.load().script_control.as_ref().and_then(|sc| {
                    sc.document(
                        if scheme == "http" { "http" } else { "https" },
                        &url_host,
                        port,
                    )
                })
            } else {
                None
            };
        let revalidated_doc =
            status == StatusCode::NOT_MODIFIED && (sw_shape!() || doc_policy.is_some());
        let mut builder = Response::builder().status(status);
        let mut csp_idx = 0usize;
        let mut csp_ro_idx = 0usize;
        let mut vary_seen = false;
        for (name, value) in resp_headers.iter() {
            if is_hop_by_hop(name) || listed_resp.contains(name) {
                continue;
            }
            // The proxy's own tags (`x-adblock`, `x-adblock-note`) are never an origin's: the
            // extension acts on them (like `x-argus`, which is removed so an origin cannot fake it).
            if name.as_str().starts_with("x-adblock") {
                continue;
            }
            // Never advertise HTTP/3 (QUIC bypasses the proxy): clients keep using TCP.
            if name == hyper::header::ALT_SVC {
                continue;
            }
            if revalidated_doc {
                let n = name.as_str();
                if sw_shape!() {
                    if crate::switches::strips_on_304(name) {
                        continue;
                    }
                } else if n == "content-security-policy"
                    || n == "content-security-policy-report-only"
                    || (n == "permissions-policy"
                        && doc_policy.as_ref().is_some_and(|e| e.permissions.is_some()))
                {
                    continue;
                }
            }
            if changed {
                // The body is new: framing, encoding, validators and digests no longer describe it.
                let n = name.as_str();
                if name == hyper::header::CONTENT_LENGTH
                    || name == hyper::header::CONTENT_ENCODING
                    || name == hyper::header::ACCEPT_RANGES
                    || matches!(
                        n,
                        "content-md5" | "digest" | "repr-digest" | "content-digest"
                    )
                {
                    continue;
                }
                if name == hyper::header::ETAG {
                    if let Ok(v) = value.to_str() {
                        let weak = if v.starts_with("W/") {
                            v.to_string()
                        } else {
                            format!("W/{v}")
                        };
                        if let Ok(hv) = HeaderValue::from_str(&weak) {
                            builder = builder.header(name, hv);
                            continue;
                        }
                    }
                }
                if name == CONTENT_TYPE && utf8_charset {
                    if let Ok(v) = value.to_str() {
                        if let Ok(hv) = HeaderValue::from_str(
                            &crate::rewrite::charset::with_charset(v, "utf-8"),
                        ) {
                            builder = builder.header(name, hv);
                            continue;
                        }
                    }
                }
                if name == hyper::header::VARY {
                    vary_seen = true;
                    if let Ok(v) = value.to_str() {
                        if v.trim() == "*" {
                            builder = builder.header(name, value);
                        } else if let Ok(hv) =
                            HeaderValue::from_str(&format!("{v}, {}", vary_additions(origin_coded)))
                        {
                            builder = builder.header(name, hv);
                        }
                        continue;
                    }
                }
            }
            if rewritten && name.as_str() == "content-security-policy" {
                let adapted = csp_values.get(csp_idx).cloned().flatten();
                csp_idx += 1;
                if let Some(v) = adapted.and_then(|v| HeaderValue::from_str(&v).ok()) {
                    builder = builder.header(name, v);
                    continue;
                }
            }
            if rewritten && name.as_str() == "content-security-policy-report-only" {
                let adapted = csp_ro_values.get(csp_ro_idx).cloned().flatten();
                csp_ro_idx += 1;
                if let Some(v) = adapted.and_then(|v| HeaderValue::from_str(&v).ok()) {
                    builder = builder.header(name, v);
                    continue;
                }
            }
            builder = builder.header(name, value);
        }
        if changed {
            if !vary_seen {
                builder = builder.header(hyper::header::VARY, vary_additions(origin_coded));
            }
            if let Some(c) = out_coding {
                builder = builder.header(hyper::header::CONTENT_ENCODING, c.token());
            }
        }
        // `$csp`: an additional policy header; the browser enforces the intersection with any
        // policy the origin sent.
        if !revalidated_doc {
            for (k, raw) in transforms.csp.iter().enumerate() {
                let adapted = if rewritten {
                    csp_values.get(csp_origin + k).cloned().flatten()
                } else {
                    None
                };
                if let Ok(v) = HeaderValue::from_str(adapted.as_deref().unwrap_or(raw)) {
                    builder = builder.header("content-security-policy", v);
                }
            }
        }
        // Per-site switches (`no-scripting`, `no-remote-fonts`): one more policy header; the
        // browser enforces the intersection with every other policy.
        // A document of a `no-scripting` host that does not arrive as a frame (Firefox sends a
        // service worker's `fetch(event.request)` navigation as `Sec-Fetch-Dest: empty`) gets
        // the host's own policy too: it has no effect on a response that is never rendered as a
        // document, and the right one on one that is.
        let own_csp: Option<String> = (sw_gate
            && !rtype.is_frame()
            && status != StatusCode::NOT_MODIFIED
            && crate::switches::scripting_in_use(&rctx.profile.load())
            && crate::switches::renders_body(status, &resp_headers)
            && crate::switches::document_like(content_type.as_deref())
            && sw_shape!())
        .then(|| {
            crate::switches::lookup(
                &rctx.profile.load(),
                crate::switches::document_mask(u8::MAX),
                &url,
                &url,
            )
        })
        .flatten()
        .map(|h| crate::switches::document_mask(h.on))
        .filter(|m| m & crate::switches::BOUNDARY != 0)
        .and_then(|m| crate::switches::document_csp(m, None, None));
        if let Some(v) =
            crate::switches::document_csp(sw_on, injected_nonce.as_deref(), frame_token.as_deref())
                .or(own_csp)
                .filter(|_| !revalidated_doc)
                .and_then(|c| HeaderValue::from_str(&c).ok())
        {
            builder = builder.header("content-security-policy", v);
        }
        // `inline-script` dynamic rules: one more policy header, no inline code on the page.
        if let Some(v) = (!revalidated_doc && !bypass_full && rctx.adblock_on())
            .then(|| {
                let profile = rctx.profile.load();
                profile.engine.is_enabled().then(|| {
                    let source = source_url_hinted(&headers, &url, rtype, page_hint.as_deref());
                    crate::dynamic::inline_script_csp(
                        &profile,
                        &url,
                        source,
                        rtype,
                        status,
                        &resp_headers,
                        content_type.as_deref(),
                        injected_nonce.as_deref(),
                        frame_token.as_deref(),
                    )
                })
            })
            .flatten()
            .flatten()
            .and_then(|c| HeaderValue::from_str(&c).ok())
        {
            builder = builder.header("content-security-policy", v);
        }
        if let Some(m) = server_timing {
            // Appended, so the site's own timing entries survive.
            builder = builder.header("server-timing", format!("argus;desc=\"{m}\""));
        }
        let body = match lm_watch {
            Some((limit, rule)) => {
                let (rctx, method, url, rtype) = (rctx.clone(), method.clone(), url.clone(), rtype);
                let source =
                    src_of(&orig_referer, &headers, &url, rtype, page_hint.as_deref()).to_string();
                let code = status.as_u16();
                let cert_fp = deferred_log.take().flatten();
                let lift_row = page_lift.clone();
                crate::large_media::cut_off(
                    body,
                    limit,
                    Box::new(move |cut| {
                        if cut {
                            Self::record_large_media_cut(
                                &rctx,
                                method.as_str(),
                                &url,
                                &source,
                                rtype,
                                &rule,
                            );
                        } else if !bypass_full {
                            log_request_rule_listed(
                                cert_fp.as_deref(),
                                &rctx,
                                filter_engine::EventAction::Allowed,
                                method.as_str(),
                                &url,
                                &source,
                                rtype,
                                Some(code),
                                None,
                                lift_row.as_ref().map_or("", |h| h.rule.as_str()),
                                lift_row.as_ref().and_then(|h| h.list.as_deref()),
                            );
                        }
                    }),
                )
            }
            None => body,
        };
        let mut response = builder
            .body(body)
            .map_err(|e| Error::Connection(format!("build response: {e}")))?;
        if us_bundled && rewritten {
            // Bundle ids are single use: a cached copy (or a conditional hit on it) would carry
            // a consumed one, so the browser must fetch the document again.
            let h = response.headers_mut();
            let origin: Vec<&str> = h
                .get_all(hyper::header::CACHE_CONTROL)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            if let Some(v) = bundle_cache_control(&origin) {
                h.insert(hyper::header::CACHE_CONTROL, v);
            }
            h.remove(hyper::header::ETAG);
            h.remove(hyper::header::LAST_MODIFIED);
        }
        // Document navigations only (`Sec-Fetch-Dest: document`/`iframe`): page script cannot read
        // its own document's headers, so the extension can tell a tab is filtered without a
        // fetch()/XHR ever seeing a marker. Removed otherwise so an origin cannot fake it.
        if rtype.is_frame() {
            response
                .headers_mut()
                .insert("x-argus", HeaderValue::from_static("1"));
        } else {
            response.headers_mut().remove("x-argus");
        }
        for edit in &transforms.header_edits {
            match edit {
                HeaderEdit::Set(n, v) => {
                    response.headers_mut().insert(n.clone(), v.clone());
                }
                HeaderEdit::Append(n, v) => {
                    response.headers_mut().append(n.clone(), v.clone());
                }
                HeaderEdit::Remove(n) => {
                    response.headers_mut().remove(n);
                }
            }
        }
        if let Some(v) = &transforms.referrer_header {
            response.headers_mut().insert("referrer-policy", v.clone());
        }
        if let Some(e) = spol.as_ref().filter(|_| !revalidated_doc) {
            self.add_policy_headers(
                &mut response,
                e,
                policy_nonce.as_deref().unwrap_or(""),
                frame_token.as_deref(),
                &host,
            );
        }
        // A profile with no switch table is served exactly as without the feature: this one
        // atomic load is all it pays (no header lookup, no allocation).
        if crate::switches::has_table(&rctx.profile.load()) {
            // What shaping must see: a frame, a document-like response or a worker script.
            // Anything else (scripts, styles, images, JSON) is never looked at, so a table
            // profile pays nothing for it.
            let sw_relevant = rtype.is_frame()
                || crate::switches::document_like(content_type.as_deref())
                || is_service_worker_fetch(&headers);
            let shaped = sw_gate && sw_relevant && sw_shape!();
            // N3: a document-like response that is not shaped (the engine or the listener is
            // off, the host is bypassed, Argus is off for the site) may be stored under the
            // origin's own max-age when `no-scripting` is on for the host. The origin is no
            // longer "cleared", so its next shaped response clears the cache again. (A
            // tunnelled CONNECT does the same in `connection.rs`: only the host is visible
            // there.)
            if sw_relevant && !shaped {
                let profile = rctx.profile.load();
                crate::switches::forget_cleared(&self.internal.pages, &profile, &dev, &url);
                // R1: while `no-scripting` is on for some site, a frame or document Argus
                // decrypted but did not shape (a pause: the engine, the listener or the site
                // off) must not be stored fresh either: a frame of a switched page would run
                // from that copy after Argus is back, without asking it. A2 only (`no-cache`;
                // validators and everything else stay). A host forwarded as-is is not touched.
                // A `304` counts for frames only: it merges its headers into the stored copy.
                let doc_response = if status == StatusCode::NOT_MODIFIED {
                    rtype.is_frame()
                } else {
                    rtype.is_frame() || crate::switches::document_like(content_type.as_deref())
                };
                if !bypass_full && doc_response && crate::switches::scripting_in_use(&profile) {
                    Self::stale_unshaped(&mut response);
                }
            }
            if shaped && status != StatusCode::NOT_MODIFIED {
                let profile = rctx.profile.load();
                let kind = if rtype == RequestType::Document {
                    SwFrame::Top
                } else if rtype.is_frame() {
                    SwFrame::Frame
                } else {
                    SwFrame::Other
                };
                self.shape_switched_response(
                    &mut response,
                    &profile,
                    &SwShape {
                        kind,
                        dev: &dev,
                        url: &url,
                        https: scheme != "http",
                        sw_mask,
                        sw_own,
                        prefetch: is_prefetch(&headers) && rtype != RequestType::Document,
                        service_worker: is_service_worker_fetch(&headers),
                    },
                );
            }
        }
        Ok(response)
    }

    /// A2 for a frame or document Argus did not shape (R1): never fresh, so a browser that stored
    /// it while Argus was paused asks again once Argus is back. `Cache-Control` only: freshness
    /// directives out, `no-cache` in, `private`/`public`, validators and every other header as
    /// the origin sent them. A redirect with a `Location` and an origin `no-store` stay.
    fn stale_unshaped(response: &mut Response<ProxyBody>) {
        use hyper::header::CACHE_CONTROL;
        let status = response.status();
        if status != StatusCode::NOT_MODIFIED
            && !crate::switches::renders_body(status, response.headers())
        {
            return;
        }
        let origin: Vec<String> = response
            .headers()
            .get_all(CACHE_CONTROL)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        let refs: Vec<&str> = origin.iter().map(String::as_str).collect();
        if let Some(v) =
            crate::switches::stale_cache_control(&refs).and_then(|v| HeaderValue::from_str(&v).ok())
        {
            response.headers_mut().insert(CACHE_CONTROL, v);
        }
    }

    /// The cache and storage rules of a profile with switches, applied to a finished response
    /// (never to a `304`): every document is never fresh, so each navigation reaches Argus (A2);
    /// a document `no-scripting` shapes, or any document of a `no-scripting` host, is never stored
    /// (A1); a service-worker script is never fresh while `no-scripting` is in use; and the first
    /// document response of a `no-scripting` origin clears its HTTP cache once (A6). Only the
    /// `no-scripting` bit counts for A1/A6/prefetch/worker rules (`switches::BOUNDARY`).
    fn shape_switched_response(
        &self,
        response: &mut Response<ProxyBody>,
        profile: &Profile,
        c: &SwShape<'_>,
    ) {
        use crate::switches::BOUNDARY;
        use hyper::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, EXPIRES, LAST_MODIFIED};
        let status = response.status();
        let ct = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let doc_like = crate::switches::renders_body(status, response.headers())
            && crate::switches::document_like(ct.as_deref());
        let scripting = crate::switches::scripting_in_use(profile);
        let origin_cc = |h: &hyper::HeaderMap| -> Vec<String> {
            h.get_all(CACHE_CONTROL)
                .iter()
                .filter_map(|v| v.to_str().ok().map(str::to_string))
                .collect()
        };
        if doc_like {
            // `H`: whether `no-scripting` is on for the request URL's own host (a frame already
            // knows it; an `<img>` SVG, a prefetch or an untyped subresource is looked up, and
            // only while `no-scripting` is on for some site).
            let h = match c.kind {
                SwFrame::Other => {
                    scripting && crate::switches::lookup(profile, BOUNDARY, c.url, c.url).is_some()
                }
                _ => c.sw_own & BOUNDARY != 0,
            };
            let shaped = c.kind != SwFrame::Other && c.sw_mask & BOUNDARY != 0;
            let hm = response.headers_mut();
            let origin = origin_cc(hm);
            let refs: Vec<&str> = origin.iter().map(String::as_str).collect();
            match crate::switches::cache_rule(shaped, h, c.prefetch && scripting, &refs) {
                crate::switches::CacheRule::NoStore => {
                    hm.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    hm.remove(ETAG);
                    hm.remove(LAST_MODIFIED);
                    hm.remove(EXPIRES);
                }
                crate::switches::CacheRule::Stale(v) => {
                    if let Ok(v) = HeaderValue::from_str(&v) {
                        hm.insert(CACHE_CONTROL, v);
                    }
                    hm.remove(EXPIRES);
                }
                crate::switches::CacheRule::Untouched => {}
            }
        } else if c.service_worker && scripting && status.is_success() {
            // A worker script is asked about every time (`updateViaCache: 'all'` would otherwise
            // serve a stale one for the whole of its lifetime).
            let hm = response.headers_mut();
            let origin = origin_cc(hm);
            let refs: Vec<&str> = origin.iter().map(String::as_str).collect();
            if let Some(v) = crate::switches::stale_cache_control(&refs) {
                if let Ok(v) = HeaderValue::from_str(&v) {
                    hm.insert(CACHE_CONTROL, v);
                }
                hm.remove(EXPIRES);
            }
        }
        // A6: the first document response of an origin served under `no-scripting` (its own
        // switch, or one a frame inherits) clears the origin's HTTP cache (and, in Chromium, its
        // prefetched documents), so a copy stored while no switch was on cannot be used again
        // without asking. Never `storage` or `cookies`.
        if c.kind != SwFrame::Other
            && c.https
            && c.sw_mask & BOUNDARY != 0
            && self.internal.pages.clear_due(
                profile.id,
                crate::switches::epoch(profile),
                c.dev,
                c.url,
                c.kind == SwFrame::Top,
            )
        {
            response
                .headers_mut()
                .append("clear-site-data", HeaderValue::from_static("\"cache\""));
        }
    }

    /// The document switches in force for a frame document (B2) and the part that comes from
    /// its own host (`H`). The parent is the `Referer`; with none, a same-origin frame's own
    /// origin; with none otherwise (a `no-referrer` page framed it), the device's register of
    /// pages that withhold the `Referer` stands in for it. The result is recorded for the
    /// frame's origin (B3) so its own frames inherit it. Switches only add up.
    fn frame_switches(
        &self,
        profile: &Profile,
        dev: &str,
        url: &str,
        headers: &hyper::HeaderMap,
        referer: Option<&str>,
        want: u8,
    ) -> (u8, u8) {
        let same_origin = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("same-origin"));
        let parent = referer.or_else(|| same_origin.then_some(url));
        let pages = &self.internal.pages;
        let mut inherited = Vec::new();
        match parent {
            Some(p) => inherited.extend(pages.inherited(dev, p)),
            None => inherited.extend(pages.register(dev)),
        }
        let Some((hit, own)) = crate::switches::frame_hit(profile, want, url, parent, &inherited)
        else {
            return (0, 0);
        };
        if hit.on != 0 {
            pages.note_frame(dev, url, hit.on, hit.hosts());
        }
        (hit.on, own)
    }

    /// Add the generated policy as separate headers (never merged into the site's own: browsers
    /// intersect, so it can only restrict). Runs after the extended-rule header edits so that
    /// a `$removeheader` rule cannot strip it.
    fn add_policy_headers(
        &self,
        response: &mut Response<ProxyBody>,
        entry: &crate::scriptctl::DocEntry,
        nonce: &str,
        frame: Option<&str>,
        host: &str,
    ) {
        if let Some(c) = entry.csp_for(nonce, frame, &self.internal.doc_token(host)) {
            if let Ok(v) = HeaderValue::from_str(&c) {
                response.headers_mut().append("content-security-policy", v);
            }
        }
        if let Some(pp) = entry.permissions.as_deref() {
            let site: Vec<String> = response
                .headers()
                .get_all("permissions-policy")
                .iter()
                .filter_map(|v| v.to_str().ok().map(str::to_string))
                .collect();
            let site_refs: Vec<&str> = site.iter().map(String::as_str).collect();
            let merged = ext_rules::merge_permissions_policy(&site_refs, &[pp], &[]);
            if let Ok(v) = HeaderValue::from_str(&merged) {
                response.headers_mut().insert("permissions-policy", v);
            }
        }
    }
}

/// The key a device's page state is kept under (see `crate::pages`).
pub(crate) fn device_key(rctx: &RequestCtx) -> String {
    rctx.device
        .as_deref()
        .map_or_else(|| rctx.client_addr.ip().to_string(), str::to_string)
}

/// Count a blocked request against the page named by `source` (a page URL).
fn count_page_block(sc: &crate::scriptctl::ScriptControl, source: &str) {
    let host = source
        .split_once("://")
        .map(|(_, r)| r)
        .and_then(|r| r.split(['/', '?', '#']).next())
        .map(|a| a.rsplit_once('@').map_or(a, |(_, h)| h))
        .map(|a| {
            a.rsplit_once(':')
                .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
                .map_or(a, |(h, _)| h)
        });
    if let Some(h) = host {
        sc.count_blocked(h);
    }
}

/// The absolute URL the filters judge. `absolute_form`: the request carried its own scheme and
/// authority outside any CONNECT / transparent entry, so its own scheme and (optional) port are
/// kept; otherwise the URL is synthesized from the accepted target. The scheme's default port is
/// never spelled (see `ext::rule_url` for why).
fn request_url(
    absolute_form: bool,
    uri_scheme: Option<&str>,
    scheme: &str,
    url_host: &str,
    named_port: Option<u16>,
    port: u16,
    path_and_query: &str,
) -> String {
    // Built once, with the scheme's default port left out (see `ext::rule_url`, which still
    // normalises any other spelling).
    let (s, p) = match (absolute_form, uri_scheme) {
        (true, Some(s)) => (s, named_port),
        _ => (scheme, Some(port)),
    };
    let default = match s {
        "https" | "wss" => 443,
        "http" | "ws" => 80,
        _ => 0,
    };
    let mut url = String::with_capacity(s.len() + url_host.len() + path_and_query.len() + 9);
    url.push_str(s);
    url.push_str("://");
    url.push_str(url_host);
    if let Some(p) = p.filter(|&p| p != default) {
        use std::fmt::Write as _;
        let _ = write!(url, ":{p}");
    }
    url.push_str(path_and_query);
    match ext::rule_url(&url) {
        std::borrow::Cow::Owned(fixed) => fixed,
        std::borrow::Cow::Borrowed(_) => url,
    }
}

/// `Vary` members added to a rewritten response: the body depends on the request type and on
/// the negotiated coding.
fn vary_additions(encoded: bool) -> &'static str {
    if encoded {
        "Accept-Encoding, Sec-Fetch-Dest"
    } else {
        "Sec-Fetch-Dest"
    }
}

fn status_response(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .body(full_body(Bytes::from(msg.to_string())))
        .expect("static status response")
}

fn bad_request(msg: &str) -> Response<ProxyBody> {
    status_response(StatusCode::BAD_REQUEST, msg)
}

fn bad_gateway(msg: &str) -> Response<ProxyBody> {
    status_response(StatusCode::BAD_GATEWAY, msg)
}

/// A service worker that takes over, never handles a fetch and unregisters itself (open tabs
/// are not reloaded; their next navigation goes through the proxy).
const SW_NOOP: &str = "self.addEventListener('install',function(){self.skipWaiting();});\
self.addEventListener('activate',function(e){e.waitUntil(self.registration.unregister().catch(function(){}));});\n";

/// What kind of request a response answers, for the cache rules of a profile with switches.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SwFrame {
    /// A top-level navigation.
    Top,
    /// A frame (`iframe`, `frame`, `fencedframe`).
    Frame,
    /// Anything else: `fetch`, prefetch, `<object>`, a worker script, a subresource.
    Other,
}

/// The facts [`ProxyContext::shape_switched_response`] needs about the request and its page.
struct SwShape<'a> {
    kind: SwFrame,
    dev: &'a str,
    url: &'a str,
    https: bool,
    /// The document switches in force for this request (`E`), and the part from its own host (`H`).
    sw_mask: u8,
    sw_own: u8,
    prefetch: bool,
    service_worker: bool,
}

/// A request a browser made ahead of need (`<link rel=prefetch>`, speculation rules).
fn is_prefetch(h: &hyper::HeaderMap) -> bool {
    ["sec-purpose", "purpose", "x-moz"].iter().any(|n| {
        h.get(*n)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().to_ascii_lowercase().starts_with("prefetch"))
    })
}

/// The neutral worker as a response: never cached, so the next check asks again.
fn sw_noop_response(note: &'static str) -> Response<ProxyBody> {
    Response::builder()
        .status(hyper::StatusCode::OK)
        .header("content-type", "application/javascript; charset=utf-8")
        .header("cache-control", "no-store")
        .header("x-adblock-note", note)
        .body(crate::inject::full_body(bytes::Bytes::from_static(
            SW_NOOP.as_bytes(),
        )))
        .expect("sw shim")
}

/// A request that fetches a service worker's script: `Service-Worker: script` (set by the browser
/// for the main script and its updates) or `Sec-Fetch-Dest: serviceworker`.
fn is_service_worker_fetch(h: &hyper::HeaderMap) -> bool {
    h.get("service-worker")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("script"))
        || h.get("sec-fetch-dest")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("serviceworker"))
}

/// The hop a redirect response names: `Ok(None)` without a `Location`, `Err` unless there is
/// exactly one, non-empty, that joins onto `base` (decoded lossily as UTF-8, like a browser).
fn relay_redirect_target(
    base: &str,
    h: &hyper::HeaderMap,
) -> std::result::Result<Option<url::Url>, ()> {
    let mut it = h.get_all(hyper::header::LOCATION).iter();
    let Some(first) = it.next() else {
        return Ok(None);
    };
    if it.next().is_some() {
        return Err(());
    }
    let raw = String::from_utf8_lossy(first.as_bytes());
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(());
    }
    url::Url::parse(base)
        .ok()
        .and_then(|b| b.join(raw).ok())
        .map(Some)
        .ok_or(())
}

#[cfg(test)]
mod relay_location_tests {
    use super::relay_redirect_target;
    use hyper::header::{HeaderValue, LOCATION};

    fn h(vals: &[&[u8]]) -> hyper::HeaderMap {
        let mut m = hyper::HeaderMap::new();
        for v in vals {
            m.append(LOCATION, HeaderValue::from_bytes(v).unwrap());
        }
        m
    }

    #[test]
    fn exactly_one_parsable_location_is_followed_otherwise_refused() {
        let base = "https://api.test/a/b";
        assert_eq!(relay_redirect_target(base, &h(&[])), Ok(None));
        assert_eq!(
            relay_redirect_target(base, &h(&[b"/c"]))
                .unwrap()
                .unwrap()
                .as_str(),
            "https://api.test/c"
        );
        // empty, blank, two of them, unparsable: refused
        assert!(relay_redirect_target(base, &h(&[b""])).is_err());
        assert!(relay_redirect_target(base, &h(&[b"  "])).is_err());
        assert!(relay_redirect_target(base, &h(&[b"/x", b"https://evil.test/"])).is_err());
        assert!(relay_redirect_target(base, &h(&[b"https://"])).is_err());
    }

    #[test]
    fn non_ascii_locations_are_decoded_lossily_not_skipped() {
        let base = "https://api.test/";
        // UTF-8 host: the target the browser would go to is what is checked
        let t = relay_redirect_target(base, &h(&["https://b\u{fc}cher.test/x".as_bytes()]))
            .unwrap()
            .unwrap();
        assert_eq!(t.host_str(), Some("xn--bcher-kva.test"));
        // invalid UTF-8 bytes become U+FFFD, they do not make the header "disappear"
        let t = relay_redirect_target(base, &h(&[b"/p\xff\xfe"]))
            .unwrap()
            .unwrap();
        assert!(t.path().starts_with("/p"));
    }
}

#[cfg(test)]
mod url_tests {
    use super::request_url;

    #[test]
    fn default_ports_are_never_spelled_on_any_entry_path() {
        // CONNECT / transparent (synthesized from the accepted target).
        assert_eq!(
            request_url(false, None, "https", "example.com", None, 443, "/ads.js"),
            "https://example.com/ads.js"
        );
        assert_eq!(
            request_url(false, None, "http", "example.com", None, 80, "/a?b=1"),
            "http://example.com/a?b=1"
        );
        // Plain proxy, absolute-form, explicit default port.
        assert_eq!(
            request_url(
                true,
                Some("http"),
                "http",
                "example.com",
                Some(80),
                80,
                "/x"
            ),
            "http://example.com/x"
        );
        assert_eq!(
            request_url(true, Some("http"), "http", "[::1]", Some(80), 80, "/x"),
            "http://[::1]/x"
        );
        // Non-default ports stay, so `||example.com/ads.js` does not match them (as in uBO).
        assert_eq!(
            request_url(false, None, "https", "example.com", None, 8443, "/ads.js"),
            "https://example.com:8443/ads.js"
        );
        assert_eq!(
            request_url(
                true,
                Some("http"),
                "http",
                "example.com",
                Some(8080),
                8080,
                "/x"
            ),
            "http://example.com:8080/x"
        );
    }
}

#[cfg(test)]
mod cosmetic_mask_tests {
    use super::{is_remove_style, mask_cosmetics};
    use ext_rules::target::{JS, PCSS, SPECIFICHIDE};
    use filter_engine::{compile_engine, Cosmetics, SharedEngine};

    fn cos() -> Cosmetics {
        Cosmetics {
            hide_selectors: vec![".specific".into(), ".generic-misc".into()],
            procedural_actions: vec!["{}".into()],
            injected_script: "scriptlet();".into(),
            ..Default::default()
        }
    }

    #[test]
    fn elemhide_drops_every_hide_and_the_observer() {
        let mut c = cos();
        mask_cosmetics(&mut c, PCSS, || panic!("not needed"));
        assert!(c.hide_selectors.is_empty() && c.procedural_actions.is_empty());
        assert!(c.generichide, "no class/id observer either");
        assert_eq!(
            c.injected_script, "scriptlet();",
            "scriptlets are not element hiding"
        );
    }

    #[test]
    fn specifichide_keeps_only_the_generic_hides() {
        let mut c = cos();
        mask_cosmetics(&mut c, SPECIFICHIDE, || vec![".generic-misc".into()]);
        assert_eq!(c.hide_selectors, [".generic-misc"]);
        assert!(c.procedural_actions.is_empty() && !c.generichide);
        let mut g = cos();
        g.generichide = true;
        mask_cosmetics(&mut g, SPECIFICHIDE, || vec![".generic-misc".into()]);
        assert!(g.hide_selectors.is_empty());
    }

    #[test]
    fn jsinject_stops_scriptlets_only() {
        let mut c = cos();
        mask_cosmetics(&mut c, JS, Vec::new);
        assert!(c.injected_script.is_empty());
        assert_eq!(c.hide_selectors.len(), 2);
        let mut n = cos();
        mask_cosmetics(&mut n, 0, Vec::new);
        assert_eq!(n.injected_script, "scriptlet();");
        assert_eq!(n.hide_selectors.len(), 2);
    }

    #[test]
    fn masking_an_engines_real_output() {
        let e = SharedEngine::new();
        e.install(compile_engine(&["example.com##.ad
example.com##.box:has-text(X)
"
        .to_string()]));
        let mut c = e.cosmetic_for("https://example.com/");
        assert!(!c.hide_selectors.is_empty());
        mask_cosmetics(&mut c, PCSS, Vec::new);
        assert!(c.hide_selectors.is_empty() && c.generichide);
    }

    #[test]
    fn a_document_exception_is_found_through_adblock_rust() {
        use super::document_excepted;
        use filter_engine::shared::rule_has_document_option;
        let e = |rule: &str| {
            let s = SharedEngine::new();
            s.install(compile_engine(&[format!("example.com##.ad\n{rule}\n")]));
            s
        };
        let url = "https://example.com/page";
        assert!(document_excepted(&e("@@||example.com^$document"), url));
        assert!(document_excepted(&e("@@||example.com^$doc,important"), url));
        // a plain network exception is not a cosmetic one; neither is another site's
        assert!(!document_excepted(&e("@@||example.com^"), url));
        assert!(!document_excepted(&e("@@||example.com^$image"), url));
        assert!(!document_excepted(&e("@@||other.test^$document"), url));
        assert!(rule_has_document_option("@@||a^$all,document"));
        assert!(!rule_has_document_option("@@||a^$domain=document.test"));
        // end to end: the engine's own hides are what gets masked
        let eng = e("@@||example.com^$document");
        let mut c = eng.cosmetic_for(url);
        assert!(!c.hide_selectors.is_empty());
        let disabled = if document_excepted(&eng, url) {
            ext_rules::target::ALL
        } else {
            0
        };
        c.injected_script = "s();".into();
        mask_cosmetics(&mut c, disabled, Vec::new);
        assert!(c.hide_selectors.is_empty() && c.injected_script.is_empty() && c.generichide);
    }

    #[test]
    fn specifichide_uses_both_engines_generics_minus_page_exceptions() {
        use super::{generic_hides, merge_cosmetics};
        use filter_engine::overlay_from_rules;
        let base = SharedEngine::new();
        base.install(compile_engine(&[
            "##[data-g-base]\n##[data-g-excepted]\nexample.com##.specific\n".to_string(),
        ]));
        let ov = overlay_from_rules("##[data-g-overlay]\nexample.com#@#[data-g-excepted]")
            .unwrap()
            .unwrap();
        let url = "https://example.com/";
        let mut c = base.cosmetic_for(url);
        merge_cosmetics(&mut c, ov.cosmetic_for(url));
        assert!(c.hide_selectors.iter().any(|s| s == ".specific"), "{c:?}");
        mask_cosmetics(&mut c, ext_rules::target::SPECIFICHIDE, || {
            generic_hides(&base, Some(&ov))
        });
        let mut got = c.hide_selectors.clone();
        got.sort();
        assert_eq!(got, ["[data-g-base]", "[data-g-overlay]"], "{c:?}");
    }

    #[test]
    fn remove_true_is_a_remove_action() {
        assert!(is_remove_style("remove: true"));
        assert!(is_remove_style(" Remove:true; "));
        assert!(!is_remove_style("remove: false"));
        assert!(!is_remove_style("display: none"));
    }
}

#[cfg(test)]
mod cosmetic_merge_tests {
    use super::merge_cosmetics;
    use filter_engine::{compile_engine, overlay_from_rules, SharedEngine};

    const URL: &str = "https://example.com/page";

    fn engine(list: &str) -> SharedEngine {
        let e = SharedEngine::new();
        e.install(compile_engine(&[list.to_string()]));
        e
    }

    #[test]
    fn clearing_layers_drops_one_layers_entries_and_the_repeat() {
        use super::clear_layers;
        // lists' [a, b], own [b, c]
        let run = |l: bool, o: bool| {
            let mut v = vec!["a", "b", "b", "c"];
            let mut own = 2;
            clear_layers(&mut v, &mut own, l, o);
            (v, own)
        };
        assert_eq!(run(false, false), (vec!["a", "b", "c"], 1));
        assert_eq!(run(true, false), (vec!["b", "c"], 2));
        assert_eq!(run(false, true), (vec!["a", "b"], 0));
        assert_eq!(run(true, true), (Vec::<&str>::new(), 0));
        // No own entries and nothing to drop: untouched.
        let mut v = vec!["a", "a"];
        let mut own = 0;
        clear_layers(&mut v, &mut own, false, false);
        assert_eq!(v, ["a", "a"]);
    }

    fn library_engine(list: &str) -> SharedEngine {
        let e = SharedEngine::new();
        let lib = filter_engine::merge_resources_json(
            filter_engine::BUNDLED_RESOURCES_JSON,
            filter_engine::BUNDLED_REDIRECTS_JSON,
        )
        .unwrap();
        e.set_resources_from_json(&lib).unwrap();
        e.install(compile_engine(&[list.to_string()]));
        e
    }

    #[test]
    fn an_own_scriptlet_exception_cancels_the_lists_scriptlet() {
        use super::cancel_scriptlets;
        let base = library_engine("example.com##+js(nofab)\nexample.com##+js(noeval)\n");
        let url = URL;
        let calls = |c: &filter_engine::Cosmetics| c.injected_script.matches("try {\n").count();
        let before = base.cosmetic_for(url);
        assert_eq!(calls(&before), 2, "{}", before.injected_script);
        let own = overlay_from_rules("example.com#@#+js(nofab)\n")
            .unwrap()
            .unwrap();
        let ex = own.scriptlet_exceptions(url);
        assert_eq!(ex, ["nofab"]);
        let mut c = base.cosmetic_for(url);
        cancel_scriptlets(&mut c, &ex, &base);
        assert_eq!(calls(&c), 1, "{}", c.injected_script);
        let mut only = base.cosmetic_for(url);
        cancel_scriptlets(&mut only, &["noeval"], &base);
        assert_ne!(only.injected_script, c.injected_script);
        // Another site is not covered; a blanket exception removes every scriptlet.
        assert!(own.scriptlet_exceptions("https://other.test/").is_empty());
        let all = overlay_from_rules("example.com#@#+js()\n")
            .unwrap()
            .unwrap();
        let ex = all.scriptlet_exceptions(url);
        assert_eq!(ex, [""]);
        let mut c = base.cosmetic_for(url);
        cancel_scriptlets(&mut c, &ex, &base);
        assert!(c.injected_script.is_empty());
        // Quoted and escaped commas, and an alias against the canonical name, read as the lists'
        // rule does.
        let base = library_engine(
            "example.com##+js(abort-on-property-read, a\\,b)\nexample.com##+js(set-constant, x, 'p,q')\nexample.com##+js(nofab)\n",
        );
        let n = |c: &filter_engine::Cosmetics| {
            c.injected_script.matches("\n} catch ( e ) { }\n").count()
        };
        assert_eq!(
            n(&base.cosmetic_for(url)),
            3,
            "{}",
            base.cosmetic_for(url).injected_script
        );
        for (text, left) in [
            ("abort-on-property-read, a\\,b", 2),
            ("aopr, a\\,b", 2),
            ("set-constant, x, 'p,q'", 2),
            ("set-constant, x, \"p,q\"", 2),
            ("nofab", 2),
        ] {
            let mut c = base.cosmetic_for(url);
            cancel_scriptlets(&mut c, &[text], &base);
            assert_eq!(n(&c), left, "{text}: {}", c.injected_script);
        }
        // A different argument is not the same call.
        let mut c = base.cosmetic_for(url);
        cancel_scriptlets(&mut c, &["set-constant, x, p"], &base);
        assert_eq!(n(&c), 3);
        // A disabled overlay cancels nothing.
        let off = overlay_from_rules("example.com#@#+js(nofab)\n")
            .unwrap()
            .unwrap();
        assert_eq!(off.scriptlet_exceptions(url), ["nofab"]);
        off.set_enabled(false);
        assert!(off.scriptlet_exceptions(url).is_empty());
        // No exceptions, nothing allocated or looked up.
        let none = overlay_from_rules("example.com##.x\n").unwrap().unwrap();
        assert!(none.scriptlet_exceptions(url).is_empty());
    }

    #[test]
    fn overlay_cosmetic_exception_cancels_a_base_hide() {
        let base = engine("example.com##.x\nexample.com##.y\n");
        let ov = overlay_from_rules("example.com#@#.x").unwrap().unwrap();
        let mut c = base.cosmetic_for(URL);
        assert!(c.hide_selectors.iter().any(|s| s == ".x"));
        merge_cosmetics(&mut c, ov.cosmetic_for(URL));
        assert!(!c.hide_selectors.iter().any(|s| s == ".x"), "{c:?}");
        assert!(c.hide_selectors.iter().any(|s| s == ".y"), "{c:?}");
        // Another site is unaffected.
        let mut other = base.cosmetic_for("https://other.test/");
        merge_cosmetics(&mut other, ov.cosmetic_for("https://other.test/"));
        assert!(other.hide_selectors.is_empty());
    }

    #[test]
    fn a_user_site_rule_over_a_list_generic_rule_is_the_sites_own() {
        use super::cross_overlap;
        let base = engine("##div[x]\nother.test##div[y]\n");
        let ov = overlay_from_rules("site.test##div[x]\n##div[y]\n")
            .unwrap()
            .unwrap();
        assert_eq!(
            cross_overlap(&base, &ov, "https://site.test/"),
            ["div[x]"],
            "the user's site rule matches the list's generic one"
        );
        // The other way: a list's site rule matches the user's generic rule.
        assert_eq!(cross_overlap(&base, &ov, "https://other.test/"), ["div[y]"]);
        assert!(cross_overlap(&base, &ov, "https://plain.test/").is_empty());
    }

    #[test]
    fn overlay_generichide_and_exceptions_apply_to_dynamic_selectors() {
        use crate::request_ctx::Profile;
        use std::sync::Arc;
        let classes = ["gen".to_string()];
        let profile = |rules: &str| {
            let base = Arc::new(engine("##.gen\n"));
            let p = Profile::new(1, 1, base);
            p.with_overlay(overlay_from_rules(rules).unwrap())
        };
        let sel = |p: &Profile| super::dynamic_selectors(p, URL, &classes, &[], 0);
        assert_eq!(sel(&profile("")), vec![".gen"]);
        assert!(sel(&profile("example.com#@#.gen")).is_empty());
        assert!(sel(&profile("@@||example.com^$generichide")).is_empty());
        // An overlay's own generic rule is served too, and other sites keep the base's.
        let p = profile("##.own");
        let both = super::dynamic_selectors(&p, URL, &["gen".into(), "own".into()], &[], 0);
        assert!(both.contains(&".gen".to_string()) && both.contains(&".own".to_string()));
        let p = profile("example.com#@#.gen");
        assert_eq!(
            super::dynamic_selectors(&p, "https://other.test/", &classes, &[], 0),
            vec![".gen"]
        );
    }
}

/// The data URI of the redirect resource an extended rule names. A name with no resource (or one
/// that is a scriptlet) leaves the plain block, with one warning per name (as the engine's own
/// `$redirect` does for a missing resource).
fn ext_redirect_uri(
    engine: &SharedEngine,
    idx: ext_rules::ExtLayers<'_>,
    name: &str,
    id: ext_rules::RuleId,
) -> Option<String> {
    let uri = engine.redirect_uri(name);
    if uri.is_none() {
        static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
        let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() < 256 && !seen.iter().any(|n| n == name) {
            seen.push(name.to_string());
            warn!(
                "Extended rule `{}` names the unknown redirect resource `{name}`: blocking instead",
                idx.rule(id).map_or("", |r| r.raw.as_str())
            );
        }
    }
    uri
}

fn event_mode(rctx: &RequestCtx) -> filter_engine::EventMode {
    if rctx.transparent {
        filter_engine::EventMode::Transparent
    } else {
        filter_engine::EventMode::Explicit
    }
}

/// Record a non-blocked request in the profile engine's request log (and live broadcast).
#[allow(clippy::too_many_arguments)]
fn log_request(
    cert_fp: Option<&str>,
    rctx: &RequestCtx,
    action: filter_engine::EventAction,
    method: &str,
    url: &str,
    source: &str,
    rtype: RequestType,
    status: Option<u16>,
    error_kind: Option<filter_engine::ErrorKind>,
) {
    log_request_rule(
        cert_fp, rctx, action, method, url, source, rtype, status, error_kind, "",
    );
}

/// [`log_request`] with the note the log shows in its rule column (empty for none).
#[allow(clippy::too_many_arguments)]
fn log_request_rule(
    cert_fp: Option<&str>,
    rctx: &RequestCtx,
    action: filter_engine::EventAction,
    method: &str,
    url: &str,
    source: &str,
    rtype: RequestType,
    status: Option<u16>,
    error_kind: Option<filter_engine::ErrorKind>,
    rule: &str,
) {
    log_request_rule_listed(
        cert_fp, rctx, action, method, url, source, rtype, status, error_kind, rule, None,
    );
}

/// [`log_request_rule`] naming the list the rule came from.
#[allow(clippy::too_many_arguments)]
fn log_request_rule_listed(
    cert_fp: Option<&str>,
    rctx: &RequestCtx,
    action: filter_engine::EventAction,
    method: &str,
    url: &str,
    source: &str,
    rtype: RequestType,
    status: Option<u16>,
    error_kind: Option<filter_engine::ErrorKind>,
    rule: &str,
    list_id: Option<&str>,
) {
    let profile = rctx.profile.load();
    profile.engine.record_request(&filter_engine::EventRef {
        action,
        method,
        url,
        source_host: filter_engine::RequestMatcher::host_of(source),
        request_type: rtype.as_str(),
        rule,
        list_id,
        client: Some(profile.label.as_ref()),
        status,
        mode: event_mode(rctx),
        error_kind,
        cert_fp,
        outcome: None,
        session: rctx.ext,
    });
}

/// Response headers by which a site's bot-protection service marks a document as a challenge or
/// interstitial (`(name, value)`, value compared case-insensitively). Such a page is judged by
/// scripts and a policy of its own, whose exact bytes the service verifies, so it is passed through
/// untouched: nothing injected, no policy adapted. Add an entry only with a captured response.
///
/// - Cloudflare sends `cf-mitigated: challenge` on every managed-challenge and interstitial page
///   (observed on stackoverflow.com, whose page carries a nonce'd inline script and a `<meta>`
///   policy that the rewriting broke).
const CHALLENGE_MARKERS: &[(&str, &str)] = &[("cf-mitigated", "challenge")];

/// The note the request log shows for a challenge page that was passed through.
const CHALLENGE_NOTE: &str = "note: challenge page passed through";

/// A top-level document answered 403 or 503 with a challenge marker. Anything else (a 200 page,
/// a sub-frame such as an ad iframe) is filtered normally whatever headers it sends.
fn is_challenge_response(rtype: RequestType, status: StatusCode, headers: &HeaderMap) -> bool {
    rtype == RequestType::Document
        && matches!(status.as_u16(), 403 | 503)
        && is_bot_challenge(headers)
}

/// Whether a response carries a bot-protection marker (see [`CHALLENGE_MARKERS`]).
fn is_bot_challenge(headers: &HeaderMap) -> bool {
    CHALLENGE_MARKERS.iter().any(|(name, value)| {
        headers
            .get_all(*name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.trim().eq_ignore_ascii_case(value))
    })
}

/// Request type of Argus's own `/__adblock__/*` and panel traffic: lets the log UI and API
/// consumers tell it apart from the page's own requests.
const INTERNAL_TYPE: &str = "internal";

/// Record a request Argus answered itself (an internal endpoint, a refusal, a redirect stub):
/// every request it serves or refuses is logged once, like the ones it forwards.
#[allow(clippy::too_many_arguments)]
fn log_local(
    rctx: &RequestCtx,
    action: filter_engine::EventAction,
    method: &str,
    url: &str,
    source: &str,
    rtype: &str,
    status: u16,
    rule: &str,
) {
    log_local_with(
        rctx,
        action,
        method,
        url,
        source,
        rtype,
        Some(status),
        rule,
        None,
    );
}

/// [`log_local`] that also records how a block was carried out.
#[allow(clippy::too_many_arguments)]
fn log_local_with(
    rctx: &RequestCtx,
    action: filter_engine::EventAction,
    method: &str,
    url: &str,
    source: &str,
    rtype: &str,
    status: Option<u16>,
    rule: &str,
    outcome: Option<filter_engine::EventOutcome>,
) {
    let profile = rctx.profile.load();
    profile.engine.record_request(&filter_engine::EventRef {
        action,
        method,
        url,
        source_host: filter_engine::RequestMatcher::host_of(source),
        request_type: rtype,
        rule,
        list_id: None,
        client: Some(profile.label.as_ref()),
        status,
        mode: event_mode(rctx),
        error_kind: None,
        cert_fp: None,
        outcome,
        session: rctx.ext,
    });
}

/// An error with its whole `source()` chain, so a transport failure names its real cause.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = format!("{e}");
    let mut cur = e.source();
    while let Some(s) = cur {
        out.push_str(&format!(": {s}"));
        cur = s.source();
    }
    out
}

#[cfg(test)]
mod error_chain_tests {
    use super::error_chain;

    #[derive(Debug)]
    struct Layer(&'static str, Option<Box<dyn std::error::Error + 'static>>);
    impl std::fmt::Display for Layer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref()
        }
    }

    #[test]
    fn upstream_error_log_names_the_root_cause() {
        let root = Layer("connection reset", None);
        let mid = Layer("connection error", Some(Box::new(root)));
        let top = Layer("error sending request", Some(Box::new(mid)));
        assert_eq!(
            error_chain(&top),
            "error sending request: connection error: connection reset"
        );
    }
}

/// `Cache-Control` for a document that carries single-use bundle tags: the origin's own value
/// when it already says `no-store`, else `private, no-cache` (bundle ids are per user). Never
/// weaker than what the origin sent. `None`: leave the header as it is.
fn bundle_cache_control(origin: &[&str]) -> Option<HeaderValue> {
    let no_store = origin
        .iter()
        .flat_map(|v| v.split(','))
        .any(|d| d.trim().eq_ignore_ascii_case("no-store"));
    (!no_store).then(|| HeaderValue::from_static("private, no-cache"))
}

#[cfg(test)]
mod challenge_marker_tests {
    use super::is_bot_challenge;
    use hyper::header::HeaderMap;

    fn map(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn cloudflare_challenge_is_recognised_case_insensitively() {
        assert!(is_bot_challenge(&map(&[("cf-mitigated", "challenge")])));
        assert!(is_bot_challenge(&map(&[("CF-Mitigated", " Challenge ")])));
        assert!(is_bot_challenge(&map(&[
            ("cf-mitigated", "other"),
            ("cf-mitigated", "challenge")
        ])));
    }

    #[test]
    fn only_a_top_level_403_or_503_document_counts() {
        use super::{is_challenge_response, RequestType};
        use hyper::StatusCode;
        let h = map(&[("cf-mitigated", "challenge")]);
        let go = |t, s: u16| is_challenge_response(t, StatusCode::from_u16(s).unwrap(), &h);
        assert!(go(RequestType::Document, 403));
        assert!(go(RequestType::Document, 503));
        assert!(!go(RequestType::Document, 200));
        assert!(!go(RequestType::Document, 429));
        assert!(!go(RequestType::Subdocument, 403));
        assert!(!go(RequestType::Script, 403));
        assert!(!is_challenge_response(
            RequestType::Document,
            StatusCode::FORBIDDEN,
            &HeaderMap::new()
        ));
    }

    #[test]
    fn ordinary_responses_are_not_challenges() {
        assert!(!is_bot_challenge(&HeaderMap::new()));
        assert!(!is_bot_challenge(&map(&[("cf-mitigated", "block")])));
        assert!(!is_bot_challenge(&map(&[("server", "cloudflare")])));
    }
}

#[cfg(test)]
mod bundle_cache_tests {
    use super::bundle_cache_control;

    #[test]
    fn never_weaker_than_the_origin() {
        let v = |o: &[&str]| bundle_cache_control(o).map(|h| h.to_str().unwrap().to_string());
        assert_eq!(v(&["no-store"]), None);
        assert_eq!(v(&["private, No-Store"]), None);
        assert_eq!(v(&[]).as_deref(), Some("private, no-cache"));
        assert_eq!(
            v(&["public, max-age=600"]).as_deref(),
            Some("private, no-cache")
        );
        assert_eq!(
            v(&["private, max-age=600"]).as_deref(),
            Some("private, no-cache")
        );
    }
}

#[cfg(test)]
mod generichide_tests {
    use super::mask_cosmetics;
    use ext_rules::target::{GENERICHIDE, SPECIFICHIDE};
    use filter_engine::Cosmetics;

    fn cos() -> Cosmetics {
        Cosmetics {
            hide_selectors: vec![".generic".into(), ".own".into()],
            ..Default::default()
        }
    }

    #[test]
    fn generichide_drops_the_engines_generic_hides_and_the_observer_only() {
        let mut c = cos();
        mask_cosmetics(&mut c, GENERICHIDE, || vec![".generic".into()]);
        assert_eq!(c.hide_selectors, [".own"]);
        assert!(c.generichide);
        // Without the exception nothing changes (and the generic list is never computed).
        let mut n = cos();
        mask_cosmetics(&mut n, 0, || panic!("not needed"));
        assert_eq!(n.hide_selectors.len(), 2);
        assert!(!n.generichide);
        // Alongside `$specifichide` (what `$elemhide` means) nothing is left.
        let mut b = cos();
        mask_cosmetics(&mut b, GENERICHIDE | SPECIFICHIDE, || {
            vec![".generic".into()]
        });
        assert!(b.hide_selectors.is_empty() && b.generichide);
    }

    /// The five combinations against the real engine's cosmetics for a page with one generic and
    /// one site-specific hide.
    #[test]
    fn the_hide_exceptions_combine_like_elemhide() {
        use super::generic_hides;
        use ext_rules::target::PCSS;
        use filter_engine::{compile_engine, SharedEngine};
        let e = SharedEngine::new();
        e.install(compile_engine(&[
            "##[data-g]\nexample.com##.specific\n".to_string()
        ]));
        let url = "https://example.com/";
        let run = |bits: u32| {
            let mut c = e.cosmetic_for(url);
            mask_cosmetics(&mut c, bits, || generic_hides(&e, None));
            let mut h = c.hide_selectors.clone();
            h.sort();
            (h, c.generichide)
        };
        let all = vec![".specific".to_string(), "[data-g]".to_string()];
        assert_eq!(run(0), (all.clone(), false));
        assert_eq!(run(GENERICHIDE), (vec![".specific".to_string()], true));
        assert_eq!(run(SPECIFICHIDE), (vec!["[data-g]".to_string()], false));
        assert_eq!(run(GENERICHIDE | SPECIFICHIDE), (Vec::new(), true));
        assert_eq!(run(PCSS | SPECIFICHIDE), (Vec::new(), true));
    }
}

#[cfg(test)]
mod genericblock_tests {
    use super::{judge_on, profile_has_genericblock, profile_tracks_pages, GbPage};
    use crate::pages::PageTracker;
    use crate::request_ctx::Profile;
    use crate::request_type::RequestType;
    use ext_rules::ExtIndex;
    use filter_engine::{build_set, ListFormat, ListInput, SharedEngine};
    use std::sync::Arc;

    /// An engine with the lists' rules and the extended-rule index its `$genericblock`
    /// exceptions live in (as the list service installs it).
    fn engine(rules: &str) -> Arc<SharedEngine> {
        let e = Arc::new(SharedEngine::new());
        let built = build_set(&[ListInput {
            id: "l".into(),
            content: rules.into(),
            format: ListFormat::Abp,
            ..Default::default()
        }]);
        let idx = Arc::new(ExtIndex::build(&built.ext));
        let live = filter_engine::build_engine(&built.blob, &e.resources());
        e.install_set_full(
            Arc::new(built.blob),
            Arc::new(built.specific),
            live,
            Some(idx),
            Arc::new(built.ext),
            Arc::new(built.ip),
            Arc::new(built.domains),
            Arc::new(built.origins),
        );
        e
    }

    const RULES: &str = "||gen.example/ad.js\n||spec.example/ad.js$domain=page.example\n@@||page.example^$genericblock\n";

    #[tokio::test(flavor = "current_thread")]
    async fn the_second_engine_is_built_off_the_request_worker() {
        let p = Profile::new(0, 0, engine(RULES));
        let pages = PageTracker::default();
        let gb = GbPage::of(
            &pages,
            "d",
            &p,
            "https://gen.example/ad.js",
            "https://page.example/",
            RequestType::Script,
        );
        assert!(!p.engine.generation().specific_ready());
        let (v, g) = judge_on(
            &p,
            "https://gen.example/ad.js",
            "https://page.example/",
            "script",
            &gb,
        )
        .await;
        assert!(!v.blocked, "{v:?}");
        // Built, and not by the thread that runs the request (this test's only worker).
        let by = g.base.specific_built_by().expect("built");
        assert_ne!(by, std::thread::current().id());
        // A specific rule on the page still blocks.
        let (v, _) = judge_on(
            &p,
            "https://spec.example/ad.js",
            "https://page.example/",
            "script",
            &gb,
        )
        .await;
        assert!(v.blocked, "{v:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn an_exception_in_the_overlay_builds_and_uses_the_base_engine_off_the_worker() {
        // The base has the generic rule and no exception; the profile's own rules carry it.
        let base = engine("||gen.example/ad.js\n");
        let ov = filter_engine::overlay_from_rules("@@||page.example^$genericblock")
            .unwrap()
            .unwrap();
        crate::ext::index_overlay(&ov);
        let p = Profile::new(0, 0, base).with(|p| p.overlay = Some(ov.clone()));
        let pages = PageTracker::default();
        let url = "https://gen.example/ad.js";
        let gb = GbPage::of(
            &pages,
            "d",
            &p,
            url,
            "https://page.example/",
            RequestType::Script,
        );
        let (v, g) = judge_on(&p, url, "https://page.example/", "script", &gb).await;
        assert!(!v.blocked, "{v:?}");
        assert_ne!(
            g.base.specific_built_by(),
            Some(std::thread::current().id())
        );
        assert!(g.base.specific_ready());
        // Another page is still judged by the generic rule.
        let gb = GbPage::of(
            &pages,
            "d",
            &p,
            url,
            "https://other.example/",
            RequestType::Script,
        );
        let (v, _) = judge_on(&p, url, "https://other.example/", "script", &gb).await;
        assert!(v.blocked, "{v:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn warming_at_install_leaves_nothing_for_the_request() {
        let e = engine(RULES);
        crate::ext::warm_genericblock(&e, None).await;
        let g = e.generation();
        assert!(g.specific_ready());
        assert_ne!(g.specific_built_by(), Some(std::thread::current().id()));
        // Without an exception anywhere nothing is built.
        let plain = engine("||gen.example/ad.js\n");
        crate::ext::warm_genericblock(&plain, None).await;
        assert!(!plain.generation().specific_ready());
    }

    #[test]
    fn a_frame_is_judged_by_the_top_page_when_it_is_known() {
        let p = Profile::new(0, 0, engine(RULES));
        let pages = PageTracker::default();
        let level = |src: &str, rtype| {
            GbPage::of(&pages, "d", &p, "https://x.test/a", src, rtype).level(&p)
        };
        // Unknown top page: the frame itself (not covered).
        assert_eq!(level("https://frame.test/", RequestType::Script), None);
        // The frame navigation says it sits under the covered page.
        let _ = GbPage::of(
            &pages,
            "d",
            &p,
            "https://frame.test/f.html",
            "https://page.example/",
            RequestType::Subdocument,
        );
        assert!(level("https://frame.test/", RequestType::Script).is_some());
        // Another device never learned it.
        assert!(GbPage::of(
            &pages,
            "e",
            &p,
            "https://x.test/a",
            "https://frame.test/",
            RequestType::Script
        )
        .level(&p)
        .is_none());
        // A frame inside the frame resolves through it.
        let _ = GbPage::of(
            &pages,
            "d",
            &p,
            "https://deep.test/",
            "https://frame.test/f.html",
            RequestType::Subdocument,
        );
        assert!(level("https://deep.test/", RequestType::Script).is_some());
        // A top-level navigation to the frame's origin makes it a top page again.
        let _ = GbPage::of(
            &pages,
            "d",
            &p,
            "https://frame.test/",
            "https://frame.test/",
            RequestType::Document,
        );
        assert_eq!(level("https://frame.test/", RequestType::Script), None);
    }

    #[test]
    fn a_frame_navigation_without_a_referer_drops_an_earlier_pages_claim() {
        let p = Profile::new(0, 0, engine(RULES));
        let pages = PageTracker::default();
        let level = || {
            GbPage::of(
                &pages,
                "d",
                &p,
                "https://x.test/a",
                "https://tracker.test/",
                RequestType::Script,
            )
            .level(&p)
        };
        // The covered page frames tracker.test: its subresources are judged by that page.
        let _ = GbPage::of(
            &pages,
            "d",
            &p,
            "https://tracker.test/f.html",
            "https://page.example/",
            RequestType::Subdocument,
        );
        assert!(level().is_some());
        // A later frame navigation to it that names no page is not under that page.
        let _ = GbPage::of(
            &pages,
            "d",
            &p,
            "https://tracker.test/f.html",
            "",
            RequestType::Subdocument,
        );
        assert_eq!(level(), None);
    }

    const TOP_RULE: &str = "||t.example^$script,top=top.test\n";

    /// `top=` (uBO) resolves the tab's top page the way `$genericblock` does: through nested
    /// frames, and a frame navigation that names no page drops the earlier claim.
    #[test]
    fn top_rules_resolve_the_top_page_through_frames() {
        let p = Profile::new(0, 0, engine(TOP_RULE));
        assert!(profile_tracks_pages(&p));
        assert!(!profile_has_genericblock(&p), "no exception: only `top=`");
        let pages = PageTracker::default();
        let top_of = |url: &'static str, source: &'static str, t: RequestType| {
            let gb = GbPage::of(&pages, "d", &p, url, source, t);
            gb.tops().join(" ")
        };
        // A navigation is its own page.
        assert_eq!(
            top_of(
                "https://top.test/",
                "https://top.test/",
                RequestType::Document
            ),
            "https://top.test/"
        );
        // frame a under the top page, frame b under a, a script inside b
        top_of(
            "https://a.test/f",
            "https://top.test/",
            RequestType::Subdocument,
        );
        top_of(
            "https://b.test/f",
            "https://a.test/f",
            RequestType::Subdocument,
        );
        assert_eq!(
            top_of(
                "https://t.example/x.js",
                "https://b.test/f",
                RequestType::Script
            ),
            "https://top.test/"
        );
        // the frame's own navigation is judged by the top page too
        assert_eq!(
            top_of(
                "https://c.test/f",
                "https://b.test/f",
                RequestType::Subdocument
            ),
            "https://top.test/"
        );
        // a page the proxy never saw framed is its own top page (the `Referer`)
        assert_eq!(
            top_of(
                "https://t.example/x.js",
                "https://z.test/",
                RequestType::Script
            ),
            "https://z.test/"
        );
        // a Referer-less navigation of b drops the claim
        top_of("https://b.test/f", "", RequestType::Subdocument);
        assert_eq!(
            top_of(
                "https://t.example/x.js",
                "https://b.test/f",
                RequestType::Script
            ),
            "https://b.test/f"
        );
    }

    #[test]
    fn nothing_is_recorded_without_a_top_rule_or_a_genericblock_exception() {
        for rules in [
            "||gen.example/ad.js\n",
            "||t.example^$script,domain=top.test\n",
        ] {
            let p = Profile::new(0, 0, engine(rules));
            assert!(!profile_tracks_pages(&p), "{rules}");
            let pages = PageTracker::default();
            let _ = GbPage::of(
                &pages,
                "d",
                &p,
                "https://frame.test/f.html",
                "https://top.test/",
                RequestType::Subdocument,
            );
            assert!(
                pages.tops_of("d", "https://frame.test/").is_none(),
                "{rules}"
            );
        }
    }

    #[test]
    fn nothing_is_recorded_or_looked_up_without_a_genericblock_exception() {
        let p = Profile::new(0, 0, engine("||gen.example/ad.js\n"));
        let pages = PageTracker::default();
        let _ = GbPage::of(
            &pages,
            "d",
            &p,
            "https://frame.test/f.html",
            "https://page.example/",
            RequestType::Subdocument,
        );
        assert!(pages.tops_of("d", "https://frame.test/").is_none());
    }
}

#[cfg(test)]
mod page_exception_tests {
    use super::{decide_lifted, judge_on, profile_tracks_pages, GbPage, PageCtx, PageLift};
    use crate::pages::PageTracker;
    use crate::request_ctx::Profile;
    use crate::request_type::RequestType;
    use ext_rules::{ExtIndex, PageOff};
    use filter_engine::{build_set, ListFormat, ListInput, SharedEngine};
    use std::sync::Arc;

    /// An engine with the lists' rules and the extended-rule index (as the list service installs
    /// it).
    fn engine(rules: &str) -> Arc<SharedEngine> {
        let e = Arc::new(SharedEngine::new());
        let built = build_set(&[ListInput {
            id: "l".into(),
            content: rules.into(),
            format: ListFormat::Abp,
            ..Default::default()
        }]);
        let idx = Arc::new(ExtIndex::build(&built.ext));
        let live = filter_engine::build_engine(&built.blob, &e.resources());
        e.install_set_full(
            Arc::new(built.blob),
            Arc::new(built.specific),
            live,
            Some(idx),
            Arc::new(built.ext),
            Arc::new(built.ip),
            Arc::new(built.domains),
            Arc::new(built.origins),
        );
        e
    }

    fn overlay(rules: &str) -> Arc<SharedEngine> {
        let ov = filter_engine::overlay_from_rules(rules).unwrap().unwrap();
        crate::ext::index_overlay(&ov);
        ov
    }

    /// The reach of the exceptions that cover a request made by `source` (a script of `a.test`).
    fn level(p: &Profile, pages: &PageTracker, source: &str) -> PageOff {
        let lift = PageLift::default();
        let pc = PageCtx {
            pages,
            dev: "d",
            profile: p,
            lift: &lift,
        };
        let g = crate::ext::ExtGens::new(
            p.engine.generation(),
            p.overlay
                .as_ref()
                .filter(|o| o.is_enabled())
                .map(|o| o.generation()),
            false,
        );
        pc.exceptions(
            g.layers(),
            source,
            "https://a.test/x.js",
            RequestType::Script,
        )
        .level()
    }

    #[test]
    fn an_extended_urlblock_exception_covers_the_page_that_made_the_request() {
        let p = Profile::new(0, 0, engine("||a.test^\n@@||page.example^$urlblock\n"));
        let pages = PageTracker::default();
        assert!(profile_tracks_pages(&p));
        assert_eq!(level(&p, &pages, "https://page.example/x"), PageOff::Base);
        assert_eq!(level(&p, &pages, "https://other.example/"), PageOff::No);
        assert_eq!(level(&p, &pages, ""), PageOff::No);
    }

    /// An engine-held `@@...$document` (adblock-rust takes it as a request type only, the
    /// extended index never sees it) covers the page too, and names itself and its list.
    #[test]
    fn an_engine_document_exception_covers_the_page_and_names_itself() {
        let p = Profile::new(0, 0, engine("||a.test^\n@@||page.example^$document\n"));
        let pages = PageTracker::default();
        assert!(p.engine.with_generation(|g| g.has_document_exceptions()));
        assert!(profile_tracks_pages(&p));
        assert_eq!(level(&p, &pages, "https://page.example/"), PageOff::Base);
        assert_eq!(level(&p, &pages, "https://other.example/"), PageOff::No);
        let lift = PageLift::default();
        let pc = PageCtx {
            pages: &pages,
            dev: "d",
            profile: &p,
            lift: &lift,
        };
        let g = crate::ext::ExtGens::new(p.engine.generation(), None, false);
        let exc = pc.exceptions(
            g.layers(),
            "https://page.example/",
            "https://a.test/x.js",
            RequestType::Script,
        );
        let hit = exc.lifting(false).expect("base exception");
        assert_eq!(hit.rule, "@@||page.example^$document");
        assert_eq!(hit.list.as_deref(), Some("l"));
        assert!(
            exc.lifting(true).is_none(),
            "a list's never lifts an own rule"
        );
    }

    #[test]
    fn the_own_layers_exception_is_own_and_lifts_what_the_lists_cannot() {
        // Engine-held own `@@$document`, and an extended own `@@$urlblock`.
        for own in ["@@||page.example^$document", "@@||page.example^$urlblock"] {
            let p =
                Profile::new(0, 0, engine("||a.test^\n")).with(|p| p.overlay = Some(overlay(own)));
            let pages = PageTracker::default();
            assert!(profile_tracks_pages(&p), "{own}");
            assert_eq!(
                level(&p, &pages, "https://page.example/"),
                PageOff::Own,
                "{own}"
            );
            assert_eq!(
                level(&p, &pages, "https://other.example/"),
                PageOff::No,
                "{own}"
            );
        }
    }

    /// A frame's request is judged by the tab's top page: the frame's own site has no exception,
    /// the page that framed it does.
    #[test]
    fn a_frames_request_is_covered_by_its_top_page_when_it_is_known() {
        for rules in [
            "||a.test^\n@@||page.example^$urlblock\n",
            "||a.test^\n@@||page.example^$document\n",
        ] {
            let p = Profile::new(0, 0, engine(rules));
            let pages = PageTracker::default();
            assert_eq!(
                level(&p, &pages, "https://frame.test/"),
                PageOff::No,
                "{rules}"
            );
            // The covered page frames frame.test (tracked because the profile has page
            // exceptions), and the frame frames deep.test.
            for (frame, parent) in [
                ("https://frame.test/f.html", "https://page.example/"),
                ("https://deep.test/", "https://frame.test/f.html"),
            ] {
                let _ = GbPage::of(&pages, "d", &p, frame, parent, RequestType::Subdocument);
            }
            assert_eq!(
                level(&p, &pages, "https://frame.test/"),
                PageOff::Base,
                "{rules}"
            );
            assert_eq!(
                level(&p, &pages, "https://deep.test/"),
                PageOff::Base,
                "{rules}"
            );
            // Another page framing it is not covered.
            let _ = GbPage::of(
                &pages,
                "d",
                &p,
                "https://frame.test/f.html",
                "https://other.example/",
                RequestType::Subdocument,
            );
            assert_eq!(
                level(&p, &pages, "https://frame.test/"),
                PageOff::No,
                "{rules}"
            );
        }
    }

    /// Nothing is kept or looked up for a profile with no such exception, and the exception
    /// is resolved once however many callers ask.
    #[test]
    fn nothing_is_tracked_without_a_page_exception_and_the_lookup_is_made_once() {
        let p = Profile::new(0, 0, engine("||a.test^\n@@||b.test^\n@@||c.test^$script\n"));
        let pages = PageTracker::default();
        assert!(!profile_tracks_pages(&p));
        let _ = GbPage::of(
            &pages,
            "d",
            &p,
            "https://frame.test/f.html",
            "https://page.example/",
            RequestType::Subdocument,
        );
        assert!(pages.tops_of("d", "https://frame.test/").is_none());
        assert_eq!(level(&p, &pages, "https://b.test/"), PageOff::No);

        let p = Profile::new(0, 0, engine("||a.test^\n@@||page.example^$urlblock\n"));
        let lift = PageLift::default();
        let pc = PageCtx {
            pages: &pages,
            dev: "d",
            profile: &p,
            lift: &lift,
        };
        let g = crate::ext::ExtGens::new(p.engine.generation(), None, false);
        let first = pc.exceptions(
            g.layers(),
            "https://page.example/",
            "https://a.test/x.js",
            RequestType::Script,
        );
        // A later ask (another source) gets the memo, whatever it passes.
        let again = pc.exceptions(
            g.layers(),
            "https://other.example/",
            "https://a.test/x.js",
            RequestType::Script,
        );
        assert!(std::ptr::eq(first, again));
        assert_eq!(again.level(), PageOff::Base);
    }

    /// `decide_lifted`: an extended block is judged again under the page's exception only when it
    /// would act, and the exception that changed the answer comes back.
    #[tokio::test(flavor = "current_thread")]
    async fn an_extended_block_is_lifted_by_the_page_exception_and_by_no_other() {
        let url = "https://x.test/a?z=1";
        let p = Profile::new(
            0,
            0,
            engine("||x.test^$denyallow=cdn.test\n@@||page.example^$urlblock\n"),
        );
        let pages = PageTracker::default();
        let headers = hyper::HeaderMap::new();
        for (source, lifted) in [
            ("https://page.example/", true),
            ("https://other.example/", false),
        ] {
            let gb = GbPage::of(&pages, "d", &p, url, source, RequestType::Script);
            let (v, g) = judge_on(&p, url, source, "script", &gb).await;
            assert!(!v.blocked, "{v:?}");
            let lift = PageLift::default();
            let pc = PageCtx {
                pages: &pages,
                dev: "d",
                profile: &p,
                lift: &lift,
            };
            let (d, by) = decide_lifted(
                g.layers(),
                url,
                "GET",
                source,
                RequestType::Script,
                &headers,
                crate::ext::DecisionCtx::default(),
                pc,
                source,
            );
            assert_eq!(d.is_some_and(|d| d.block.is_some()), !lifted, "{source}");
            assert_eq!(
                by.map(|h| h.rule.as_str()),
                lifted.then_some("@@||page.example^$urlblock")
            );
        }
        // A navigation is its own page: no page-level lift is asked for it.
        let gb = GbPage::of(&pages, "d", &p, url, url, RequestType::Document);
        let (_, g) = judge_on(&p, url, url, "document", &gb).await;
        let lift = PageLift::default();
        let pc = PageCtx {
            pages: &pages,
            dev: "d",
            profile: &p,
            lift: &lift,
        };
        let (d, by) = decide_lifted(
            g.layers(),
            url,
            "GET",
            url,
            RequestType::Document,
            &headers,
            crate::ext::DecisionCtx::default(),
            pc,
            url,
        );
        assert!(by.is_none(), "{d:?}");
    }

    /// The exceptions covering a request for `url` from `page_src`, as the response side asks.
    fn exc_for(
        p: &Profile,
        pages: &PageTracker,
        page_src: &str,
        url: &str,
        rt: RequestType,
    ) -> (PageOff, [u32; 2]) {
        let lift = PageLift::default();
        let pc = PageCtx {
            pages,
            dev: "d",
            profile: p,
            lift: &lift,
        };
        let g = crate::ext::ExtGens::new(
            p.engine.generation(),
            p.overlay
                .as_ref()
                .filter(|o| o.is_enabled())
                .map(|o| o.generation()),
            false,
        );
        let e = pc.exceptions(g.layers(), page_src, url, rt);
        (e.level(), e.masks())
    }

    /// A request that names no page (no `Referer` / `Origin`; the request URL stands in for the
    /// page elsewhere) lifts nothing, even for a host an exception covers: a request to an excepted
    /// host never lifts its own block. A navigation is its own page.
    #[test]
    fn a_request_that_names_no_page_is_lifted_by_nothing() {
        for rules in [
            "||x.test^\n@@||x.test^$urlblock\n",
            "||x.test^\n@@||x.test^$document\n",
        ] {
            let p = Profile::new(0, 0, engine(rules));
            let pages = PageTracker::default();
            let url = "https://x.test/ad.js";
            let none = exc_for(&p, &pages, "", url, RequestType::Script);
            assert_eq!(none, (PageOff::No, [0, 0]), "{rules}");
            let named = exc_for(&p, &pages, "https://x.test/p", url, RequestType::Script);
            assert_eq!(named.0, PageOff::Base, "{rules}");
            let nav = exc_for(&p, &pages, "", "https://x.test/p", RequestType::Document);
            assert_eq!(nav.0, PageOff::Base, "{rules}");
        }
    }

    /// A cross-origin `Referer` carries only the origin: an exception that covers the front page
    /// or a path alone does not cover every page of the origin, unless the tracker knows which
    /// page the origin shows; a host-wide exception needs nothing more.
    #[test]
    fn an_origin_only_referer_is_covered_by_host_wide_exceptions_alone() {
        let rules = "||ads.test^\n@@|https://front.test/|$document\n@@||wide.test^$document\n\
                     @@||path.test/only^$document\n@@|https://xfront.test/|$urlblock\n@@||xwide.test^$urlblock\n";
        let p = Profile::new(0, 0, engine(rules));
        let pages = PageTracker::default();
        let from = |pages: &PageTracker, page: &str| {
            exc_for(
                &p,
                pages,
                page,
                "https://ads.test/a.js",
                RequestType::Script,
            )
            .0
        };
        // Only the origin is known.
        assert_eq!(from(&pages, "https://wide.test/"), PageOff::Base);
        assert_eq!(from(&pages, "https://xwide.test/"), PageOff::Base);
        for page in [
            "https://front.test/",
            "https://path.test/",
            "https://xfront.test/",
        ] {
            assert_eq!(from(&pages, page), PageOff::No, "{page}");
        }
        // A page of a path is named in full: the rule judges that page.
        assert_eq!(from(&pages, "https://path.test/only"), PageOff::Base);
        assert_eq!(from(&pages, "https://front.test/other"), PageOff::No);
        // The tracker knows the front page is what front.test shows: it is that page.
        pages.note_page("d", "https://front.test/");
        pages.note_page("d", "https://xfront.test/");
        assert_eq!(from(&pages, "https://front.test/"), PageOff::Base);
        assert_eq!(from(&pages, "https://xfront.test/"), PageOff::Base);
        // ... and not once another page of the origin was loaded (the proxy cannot tell tabs apart)
        pages.note_page("d", "https://front.test/other");
        assert_eq!(from(&pages, "https://front.test/"), PageOff::No);
        // The tracker's page for a path-only exception: the full URL is judged.
        pages.note_page("d", "https://path.test/only");
        assert_eq!(from(&pages, "https://path.test/"), PageOff::Base);
    }

    /// A frame origin framed by two different pages has no known top page: neither lifts it.
    #[test]
    fn a_frame_origin_framed_by_two_pages_takes_the_page_exception_of_neither() {
        let p = Profile::new(0, 0, engine("||a.test^\n@@||page.example^$urlblock\n"));
        let pages = PageTracker::default();
        let _ = GbPage::of(
            &pages,
            "d",
            &p,
            "https://frame.test/f",
            "https://page.example/",
            RequestType::Subdocument,
        );
        assert_eq!(level(&p, &pages, "https://frame.test/"), PageOff::Base);
        let _ = GbPage::of(
            &pages,
            "d",
            &p,
            "https://frame.test/f",
            "https://other.example/",
            RequestType::Subdocument,
        );
        assert_eq!(level(&p, &pages, "https://frame.test/"), PageOff::No);
        let _ = GbPage::of(
            &pages,
            "d",
            &p,
            "https://frame.test/f",
            "https://page.example/",
            RequestType::Subdocument,
        );
        assert_eq!(
            level(&p, &pages, "https://frame.test/"),
            PageOff::No,
            "still contradicted"
        );
    }

    /// What each kind of exception switches off on the response side (AdGuard KB): `$urlblock`
    /// the cookie, header and permission rules, `$content` the body rewrites and HTML filters,
    /// `$document` both; an engine-held `$document` too; a list's reaches the lists' rules only.
    #[test]
    fn the_exception_kinds_switch_off_what_adguards_kb_says() {
        use ext_rules::target::*;
        let url = "https://a.test/x";
        let ask = |p: &Profile| {
            exc_for(
                p,
                &PageTracker::default(),
                "https://page.example/",
                url,
                RequestType::Script,
            )
            .1
        };
        let urlblock = ask(&Profile::new(
            0,
            0,
            engine("||a.test^\n@@||page.example^$urlblock\n"),
        ));
        assert_eq!(
            urlblock[0] & (COOKIE | REMOVEHEADER | PERMISSIONS | CSP),
            COOKIE | REMOVEHEADER | PERMISSIONS | CSP
        );
        assert_eq!(urlblock[0] & (REPLACE | JSONPRUNE | HLS | HTML), 0);
        let content = ask(&Profile::new(
            0,
            0,
            engine("||a.test^\n@@||page.example^$content\n"),
        ));
        assert_eq!(
            content[0] & (REPLACE | JSONPRUNE | HLS | HTML),
            REPLACE | JSONPRUNE | HLS | HTML
        );
        assert_eq!(content[0] & (COOKIE | REMOVEHEADER), 0);
        let doc = ask(&Profile::new(
            0,
            0,
            engine("||a.test^\n@@||page.example^$document\n"),
        ));
        assert_eq!(
            doc[0] & (COOKIE | REMOVEHEADER | REPLACE | JSONPRUNE | HLS | HTML | PERMISSIONS),
            COOKIE | REMOVEHEADER | REPLACE | JSONPRUNE | HLS | HTML | PERMISSIONS
        );
        // A list's exception reaches the lists' rules only; the own one reaches both.
        assert_eq!(doc[1], 0);
        let own = Profile::new(0, 0, engine("||a.test^\n"))
            .with(|p| p.overlay = Some(overlay("@@||page.example^$document")));
        let m = ask(&own);
        assert!(m[0] & REPLACE != 0 && m[1] & REPLACE != 0);
    }

    fn frame(pages: &PageTracker, p: &Profile, frame: &str, parent: &str) {
        let _ = GbPage::of(pages, "d", p, frame, parent, RequestType::Subdocument);
    }

    /// The tops a request of a frame may belong to: the pages that framed it (live ones), the
    /// page itself for a page nobody framed, none for a request that names no page.
    #[test]
    fn a_requests_tops_are_the_live_pages_that_framed_its_origin() {
        let p = Profile::new(0, 0, engine("||a.test^\n@@||p1.example^$urlblock\n"));
        let pages = PageTracker::default();
        let tops = |src: &'static str| {
            let gb = GbPage::lookup(&pages, "d", &p, src, RequestType::Script);
            let mut t = gb.tops().to_vec();
            t.sort();
            t
        };
        assert_eq!(tops("https://free.test/x"), ["https://free.test/x"]);
        assert!(tops("").is_empty());
        frame(&pages, &p, "https://frame.test/f", "https://p1.example/");
        assert_eq!(tops("https://frame.test/"), ["https://p1.example/"]);
        frame(&pages, &p, "https://frame.test/f", "https://p2.example/");
        assert_eq!(
            tops("https://frame.test/"),
            ["https://p1.example/", "https://p2.example/"]
        );
        // The frame's own page is never one of its tops.
        assert!(!tops("https://frame.test/")
            .iter()
            .any(|t| t.contains("frame.test")));
    }

    /// A page exception lifts a shared frame's request only when every top is covered (or the
    /// page that made the request is itself); `$genericblock` the same.
    #[test]
    fn a_shared_frame_is_lifted_only_when_every_top_is_covered() {
        let p = Profile::new(
            0,
            0,
            engine("||a.test^\n@@||p1.example^$urlblock\n@@||p2.example^$urlblock\n@@||p1.example^$genericblock\n@@||p2.example^$genericblock\n"),
        );
        let pages = PageTracker::default();
        let lvl = |src: &str| level(&p, &pages, src);
        let generic =
            |src: &'static str| GbPage::lookup(&pages, "d", &p, src, RequestType::Script).level(&p);
        frame(&pages, &p, "https://frame.test/f", "https://p1.example/");
        assert_eq!(
            (lvl("https://frame.test/"), generic("https://frame.test/")),
            (PageOff::Base, Some(filter_engine::GenericOff::Normal))
        );
        frame(&pages, &p, "https://frame.test/f", "https://p2.example/");
        assert_eq!(
            lvl("https://frame.test/"),
            PageOff::Base,
            "both tops covered"
        );
        assert!(generic("https://frame.test/").is_some());
        frame(&pages, &p, "https://frame.test/f", "https://other.example/");
        assert_eq!(lvl("https://frame.test/"), PageOff::No, "one top is not");
        assert_eq!(generic("https://frame.test/"), None);
        // The page that made the request is covered on its own, whatever its tops.
        assert_eq!(lvl("https://p1.example/x"), PageOff::Base);
        // A request that names no page lifts nothing.
        assert_eq!(lvl(""), PageOff::No);
    }
}
