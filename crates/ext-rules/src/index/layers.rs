//! Two layers of extended rules judged as one set: a profile's lists (the base) and its own rules
//! (the overlay).
//!
//! The evaluators here are generic over [`Lookup`], which says where candidate rules come from.
//! [`One`] is a single index, so [`ExtIndex`]'s own methods run exactly the code they always ran
//! (the generic is monomorphised, the layer test folds to a constant). [`Two`] gathers the
//! candidates of both indexes against one request context and resolves them once.
//!
//! Precedence between the layers mirrors the network engine's `overlay_tail` (own rules override
//! the lists):
//!
//! * an own exception cancels a matching base rule, `$important` or not;
//! * a base exception never cancels an own rule;
//! * inside one layer the usual rules stay (`$important` beats a plain exception);
//! * an own `$badfilter` switches off the base rules with its key; a base one never touches an
//!   own rule.
//!
//! Rule ids from the own layer carry [`TAG`], so they sort after the base's and "base, then own"
//! falls out of the ascending order the evaluators already keep.

use super::response;
use super::*;

/// Set on the ids of the own layer.
pub(super) const TAG: u32 = 1 << 31;

/// Which request stage's candidates to gather.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    Req,
    Resp,
}

/// Which engine's `@@` exception covered the request the extended rules are judged for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Excepted {
    /// No engine exception.
    #[default]
    No,
    /// The lists' (or custom rules') engine: it suppresses base blocks and redirects only.
    Base,
    /// The profile's own engine: it suppresses base and own blocks and redirects.
    Own,
}

impl Excepted {
    /// Does an engine exception of this kind switch off a blocking rule of `layer` (0 base, 1
    /// own)? An `$important` rule survives an exception of its own layer; the own layer's
    /// exception outranks the base's rules altogether.
    #[inline]
    pub fn suppresses(self, layer: u8, important: bool) -> bool {
        match self {
            Excepted::No => false,
            Excepted::Base => layer == 0 && !important,
            Excepted::Own => layer == 0 || !important,
        }
    }
}

/// Reports the cookie names of a request or response (see [`ExtIndex::net_ids_named`]).
pub(super) type Names<'n> = &'n dyn Fn(&mut dyn FnMut(&str));

/// Where the candidate rules of a judgement come from.
pub(super) trait Lookup<'a>: Copy {
    fn rule(self, id: u32) -> &'a ParsedRule;
    /// 0 for the base, 1 for the own layer.
    fn layer(self, id: u32) -> u8;
    /// Ascending ids of the matching rules of `stage` (`names`: see [`ExtIndex::net_ids_named`]).
    fn ids(self, stage: Stage, ctx: &Ctx<'_>, names: Names<'_>) -> Vec<u32>;
    /// Ascending ids of the page-scoped rules (cosmetics, scriptlets, HTML filters) that apply to
    /// the document at `url` (host `host`, `pq` its path plus query).
    fn dom_ids(self, url: &str, host: &str, pq: &str) -> Vec<u32>;
    /// Any rule that [`ExtIndex::response_plan`] could act on?
    fn has_response(self) -> bool;
    fn req_len(self) -> usize;
    fn present(self) -> u32;
    fn ip_rules(self) -> usize;
    fn cname_rules(self) -> usize;
    /// Any page-level `$urlblock` / `$document` exception?
    fn has_page_exceptions(self) -> bool;
}

/// One index: the whole judgement as it was before layers existed.
#[derive(Clone, Copy)]
pub(super) struct One<'a>(pub &'a ExtIndex);

impl<'a> Lookup<'a> for One<'a> {
    #[inline]
    fn rule(self, id: u32) -> &'a ParsedRule {
        &self.0.rules[id as usize]
    }
    #[inline]
    fn layer(self, _: u32) -> u8 {
        0
    }
    #[inline]
    fn ids(self, stage: Stage, ctx: &Ctx<'_>, names: Names<'_>) -> Vec<u32> {
        let i = self.0;
        let nx = match stage {
            Stage::Req => &i.req,
            Stage::Resp => &i.resp,
        };
        i.net_ids_named(nx, ctx, |f| names(f))
    }
    #[inline]
    fn dom_ids(self, url: &str, host: &str, pq: &str) -> Vec<u32> {
        self.0.dom_ids(url, host, pq)
    }
    #[inline]
    fn has_response(self) -> bool {
        self.0.has_response_rules()
    }
    #[inline]
    fn req_len(self) -> usize {
        self.0.req.len
    }
    #[inline]
    fn present(self) -> u32 {
        self.0.present
    }
    #[inline]
    fn ip_rules(self) -> usize {
        self.0.ip_rules
    }
    #[inline]
    fn cname_rules(self) -> usize {
        self.0.cname_rules
    }
    #[inline]
    fn has_page_exceptions(self) -> bool {
        self.0.page_exceptions
    }
}

/// The lists' index (when it has one) and the profile's own.
#[derive(Clone, Copy)]
pub(super) struct Two<'a> {
    pub base: Option<&'a ExtIndex>,
    pub own: &'a ExtIndex,
}

impl<'a> Lookup<'a> for Two<'a> {
    fn rule(self, id: u32) -> &'a ParsedRule {
        if id & TAG != 0 {
            &self.own.rules[(id & !TAG) as usize]
        } else {
            &self
                .base
                .expect("an untagged id comes from the base layer")
                .rules[id as usize]
        }
    }
    #[inline]
    fn layer(self, id: u32) -> u8 {
        (id >> 31) as u8
    }
    fn ids(self, stage: Stage, ctx: &Ctx<'_>, names: Names<'_>) -> Vec<u32> {
        let pick = |i: &'a ExtIndex| match stage {
            Stage::Req => &i.req,
            Stage::Resp => &i.resp,
        };
        let own = self.own;
        let mut out = Vec::new();
        let mut lend = false;
        if let Some(b) = self.base {
            out = b.net_ids_named(pick(b), ctx, |f| names(f));
            // An own `$badfilter` switches off the base rules it names.
            if !own.bad_keys.is_empty() {
                out.retain(|&i| !own.bad_keys.contains(&b.rules[i as usize].key));
            }
            // An own `@@$header` also has to reach a base `$requestheader` block.
            lend = stage == Stage::Req && b.req_hdr_blocks && !own.hdr_exc.is_empty();
        }
        let mut mine = own.net_ids_named(pick(own), ctx, |f| names(f));
        if lend {
            for &e in &own.hdr_exc {
                let r = &own.rules[e as usize];
                if let Some(n) = &r.net {
                    if own.net_types[e as usize] & ctx.rt != 0
                        && ctx.kind_ok(r, n)
                        && ctx.matches(n)
                    {
                        mine.push(e);
                    }
                }
            }
            mine.sort_unstable();
            mine.dedup();
        }
        out.extend(mine.into_iter().map(|i| i | TAG));
        out
    }
    fn dom_ids(self, url: &str, host: &str, pq: &str) -> Vec<u32> {
        let mut out = Vec::new();
        if let Some(b) = self.base {
            out = b.dom_ids(url, host, pq);
            if !self.own.bad_keys.is_empty() {
                out.retain(|&i| !self.own.bad_keys.contains(&b.rules[i as usize].key));
            }
        }
        out.extend(self.own.dom_ids(url, host, pq).into_iter().map(|i| i | TAG));
        out
    }
    fn has_response(self) -> bool {
        self.own.has_response_rules() || self.base.is_some_and(ExtIndex::has_response_rules)
    }
    fn req_len(self) -> usize {
        self.own.req.len + self.base.map_or(0, |b| b.req.len)
    }
    fn present(self) -> u32 {
        self.own.present | self.base.map_or(0, |b| b.present)
    }
    fn ip_rules(self) -> usize {
        self.own.ip_rules + self.base.map_or(0, |b| b.ip_rules)
    }
    fn cname_rules(self) -> usize {
        self.own.cname_rules + self.base.map_or(0, |b| b.cname_rules)
    }
    fn has_page_exceptions(self) -> bool {
        self.own.page_exceptions || self.base.is_some_and(|b| b.page_exceptions)
    }
}

/// Does the exception `e` cancel the rule `r`? `cross`: `e` is of a higher layer than `r`, which
/// then loses even when it is `$important`.
fn cancels_in(e: &ParsedRule, r: &ParsedRule, cross: bool) -> bool {
    e.target_mask() & r.target_mask() != 0
        && (e.value.is_empty() || same_value(e, r))
        && (cross || !r.important || e.important || document_level_for(e, r))
}

/// Positive rules in `ids` covered by `mask` and not disabled by an exception in `ids` of the same
/// or a higher layer (see [`ExtIndex::survivors`] for `hdrs`).
pub(super) fn survivors<'a, L: Lookup<'a>>(
    l: L,
    ids: &[u32],
    mask: u32,
    hdrs: Option<(&[(&str, &str)], &Ctx<'_>)>,
) -> Vec<u32> {
    // Exceptions are few: collect them once and test each positive only against those.
    let n_exc = ids.iter().filter(|&&j| l.rule(j).exception).count();
    let mut excs: Vec<(u8, &ParsedRule)> = Vec::with_capacity(n_exc);
    excs.extend(
        ids.iter()
            .map(|&j| (l.layer(j), l.rule(j)))
            .filter(|(_, e)| e.exception),
    );
    let mut out: Vec<u32> = Vec::new();
    for &i in ids {
        let r = l.rule(i);
        if r.exception || r.target_mask() & mask == 0 {
            continue;
        }
        let rl = l.layer(i);
        let off = excs.iter().any(|&(el, e)| {
            el >= rl && {
                let cross = el > rl;
                match (&e.exc_header, hdrs) {
                    (Some(h), Some((headers, ctx))) => {
                        e.target_mask() & r.target_mask() != 0
                            && h.matches_with(headers, &mut crate::re::lock(ctx.budget()))
                            && (cross || !r.important || e.important || document_level_for(e, r))
                    }
                    _ => cancels_in(e, r, cross),
                }
            }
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

/// The first of `ids` (in order) that is an own rule, else the first that is a base rule: "the
/// logged rule is the first own one, else the first base one".
fn first_own_else_base<'a, L: Lookup<'a>>(
    l: L,
    ids: impl Iterator<Item = u32> + Clone,
) -> Option<u32> {
    ids.clone()
        .find(|&i| l.layer(i) == 1)
        .or_else(|| ids.into_iter().next())
}

pub(super) fn stealth_off_in<'a, L: Lookup<'a>>(l: L, req: &RequestInfo<'_>) -> u32 {
    if l.present() & target::STEALTH == 0 || l.req_len() == 0 {
        return 0;
    }
    let own = std::cell::OnceCell::new();
    let Some(ctx) = Ctx::new(req, &own) else {
        return 0;
    };
    l.ids(Stage::Req, &ctx, &|_| {})
        .into_iter()
        .map(|i| l.rule(i))
        .filter(|r| r.exception && r.target_mask() & target::STEALTH != 0)
        .fold(0, |m, r| {
            m | crate::stealth::parse_value(&r.value).unwrap_or(0)
        })
}

pub(super) fn urlskip_target_in<'a, L: Lookup<'a>>(
    l: L,
    req: &RequestInfo<'_>,
    blocked: bool,
) -> Option<(String, RuleId)> {
    if l.present() & target::URLSKIP == 0 {
        return None;
    }
    let own = std::cell::OnceCell::new();
    let ctx = Ctx::new(req, &own)?;
    let ids = l.ids(Stage::Req, &ctx, &|_| {});
    let live = survivors(l, &ids, target::URLSKIP, None);
    // The own layer's target first, else the lists'.
    let hop = |id: u32| match &l.rule(id).action {
        Action::UrlSkip(u) if !blocked || u.allow_blocked => u.apply(req.url).map(|t| (t, id)),
        _ => None,
    };
    live.iter()
        .copied()
        .filter(|&i| l.layer(i) == 1)
        .find_map(hop)
        .or_else(|| {
            live.iter()
                .copied()
                .filter(|&i| l.layer(i) == 0)
                .find_map(hop)
        })
}

pub(super) fn ip_decision_in<'a, L: Lookup<'a>>(
    l: L,
    req: &RequestInfo<'_>,
    ip: IpAddr,
    exc: Excepted,
) -> Option<RuleId> {
    if l.ip_rules() == 0 {
        return None;
    }
    let own = std::cell::OnceCell::new();
    let mut ctx = Ctx::new(req, &own)?;
    ctx.ip = Some(ip);
    let ids = l.ids(Stage::Req, &ctx, &|_| {});
    let live = survivors(l, &ids, target::BLOCK, None);
    first_own_else_base(
        l,
        live.into_iter().filter(|&i| {
            let r = l.rule(i);
            matches!(r.action, Action::Block)
                && r.net.as_ref().is_some_and(|n| n.ip.is_some())
                && !exc.suppresses(l.layer(i), r.important)
                && !req.page_off.suppresses(l.layer(i))
        }),
    )
}

pub(super) fn cname_decision_in<'a, L: Lookup<'a>>(
    l: L,
    req: &RequestInfo<'_>,
    cname_host: &str,
) -> CnameDecision {
    let mut out = CnameDecision::default();
    if l.cname_rules() == 0 {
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
    let ids = l.ids(Stage::Req, &ctx, &|_| {});
    let exempt = |layer: u8| {
        ids.iter().copied().find(|&i| {
            let r = l.rule(i);
            l.layer(i) == layer
                && r.exception
                && r.value.is_empty()
                && r.target_mask() & target::BLOCK != 0
        })
    };
    let live = survivors(l, &ids, target::BLOCK, None);
    out.block = first_own_else_base(l, live.iter().copied());
    // An own exemption beats everything; a base one never cancels an own `$cname` block.
    let own_block = out.block.is_some_and(|i| l.layer(i) == 1);
    out.exempt = exempt(1).or_else(|| exempt(0).filter(|_| !own_block));
    out
}

pub(super) fn removeparam_exemption_in<'a, L: Lookup<'a>>(
    l: L,
    req: &RequestInfo<'_>,
    min_layer: u8,
) -> Option<(bool, Vec<String>)> {
    if l.present() & target::REMOVEPARAM == 0 {
        return None;
    }
    let own = std::cell::OnceCell::new();
    let ctx = Ctx::new(req, &own)?;
    let mut out: Option<(bool, Vec<String>)> = None;
    for id in l.ids(Stage::Req, &ctx, &|_| {}) {
        let r = l.rule(id);
        if l.layer(id) >= min_layer && r.exception && r.target_mask() & target::REMOVEPARAM != 0 {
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

pub(super) fn page_exempt_in<'a, L: Lookup<'a>>(l: L, req: &RequestInfo<'_>) -> bool {
    let mask = target::PCSS | target::JS;
    if l.present() & mask == 0 {
        return false;
    }
    let own = std::cell::OnceCell::new();
    let Some(ctx) = Ctx::new(req, &own) else {
        return false;
    };
    l.ids(Stage::Req, &ctx, &|_| {}).into_iter().any(|id| {
        let r = l.rule(id);
        r.exception && r.value.is_empty() && r.target_mask() & mask != 0
    })
}

/// `$generichide` / `$genericblock` exceptions covering the page at `url`: the ids of the
/// matching exceptions of the response stage.
fn page_exceptions<'a, L: Lookup<'a>>(l: L, url: &str) -> Vec<u32> {
    let info = RequestInfo::new(url, "GET", ResourceType::Document);
    let own = std::cell::OnceCell::new();
    let Some(ctx) = Ctx::new(&info, &own) else {
        return Vec::new();
    };
    l.ids(Stage::Resp, &ctx, &|_| {})
}

pub(super) fn generichide_in<'a, L: Lookup<'a>>(l: L, url: &str) -> bool {
    if l.present() & target::GENERICHIDE == 0 {
        return false;
    }
    page_exceptions(l, url).into_iter().any(|i| {
        let r = l.rule(i);
        r.exception
            && r.value.is_empty()
            && r.target_mask() & target::GENERICHIDE != 0
            && matches!(r.action, Action::Disable { .. })
    })
}

pub(super) fn genericblock_in<'a, L: Lookup<'a>>(l: L, url: &str) -> Option<GenericOff> {
    if l.present() & target::GENERICBLOCK == 0 {
        return None;
    }
    page_exceptions(l, url)
        .into_iter()
        .filter_map(|i| {
            let r = l.rule(i);
            r.is_genericblock_exception().then(|| r.generic_off())
        })
        .max()
}

/// The page-level exceptions covering the page at `url`, one per layer (see
/// [`ExtIndex::page_exceptions`]).
pub(super) fn page_exceptions_in<'a, L: Lookup<'a>>(l: L, url: &str) -> PageExceptions {
    page_exceptions_covering_in(l, &[url])
}

/// The page-level exceptions that cover every one of `urls`: the same rule must cover them all.
pub(super) fn page_exceptions_covering_in<'a, L: Lookup<'a>>(
    l: L,
    urls: &[&str],
) -> PageExceptions {
    let mut out = PageExceptions::default();
    if !l.has_page_exceptions() || urls.is_empty() {
        return out;
    }
    let mut ids = page_exceptions(l, urls[0]);
    for u in &urls[1..] {
        let other = page_exceptions(l, u);
        ids.retain(|i| other.contains(i));
    }
    for id in ids {
        let r = l.rule(id);
        if !r.is_page_level_exception() {
            continue;
        }
        let own = l.layer(id) == 1;
        let (slot, any, mask) = if own {
            (&mut out.own, &mut out.own_any, &mut out.own_mask)
        } else {
            (&mut out.base, &mut out.base_any, &mut out.base_mask)
        };
        if r.is_page_exception() {
            slot.get_or_insert(id);
        }
        any.get_or_insert(id);
        *mask |= r.target_mask();
    }
    out
}

/// Does a page-level exception lift a rule that does this? The blocks (`$requestheader` ones
/// too), `$redirect`, `$removeparam` and `$urltransform`.
fn lifted_by_page(a: &Action) -> bool {
    match a {
        Action::Block
        | Action::Redirect { .. }
        | Action::RemoveParam(_)
        | Action::UrlTransform(_) => true,
        // AdGuard KB: `$urlblock` / `$document` also disable `$cookie` and `$removeheader`.
        Action::Cookie(_) => true,
        Action::RemoveHeader { request, .. } => *request,
        Action::Header(h) => h.request,
        _ => false,
    }
}

/// Extra network verdict for a request, see [`ExtIndex::request_decision`]. `exc`: the network
/// engine's `@@` exception, which suppresses the blocks and `$redirect`s it outranks.
pub(super) fn request_decision_in<'a, L: Lookup<'a>>(
    l: L,
    req: &RequestInfo<'_>,
    exc: Excepted,
) -> RequestDecision {
    let mut d = RequestDecision::default();
    if l.req_len() == 0 {
        return d;
    }
    let own = std::cell::OnceCell::new();
    let Some(ctx) = Ctx::new(req, &own) else {
        return d;
    };
    let ids = l.ids(Stage::Req, &ctx, &|f| request_cookie_names(req.headers, f));
    if ids.is_empty() {
        return d;
    }
    let live = survivors(
        l,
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
    // `$removeparam` first (so `$urltransform` sees the cleaned URL); all rules in one pass, the
    // base's then the own layer's.
    let rp: Vec<(u32, &crate::RemoveParam)> = live
        .iter()
        .filter_map(|&id| match &l.rule(id).action {
            Action::RemoveParam(s) if !req.page_off.suppresses(l.layer(id)) => Some((id, s)),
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
    // Any surviving block wins; the one logged is the first own rule, else the first base one.
    let take_block = |slot: &mut Option<RuleId>, id: u32| {
        let r = l.rule(id);
        if exc.suppresses(l.layer(id), r.important) {
            return;
        }
        if slot.is_none_or(|c| l.layer(id) > l.layer(c)) {
            *slot = Some(id);
        }
    };
    for id in live {
        let r = l.rule(id);
        if req
            .generic_block_off
            .is_some_and(|lvl| r.is_generic_block(lvl))
        {
            continue;
        }
        // The page's own `$urlblock` / `$document` exception, `$important` or not.
        if req.page_off != PageOff::No
            && req.page_off.suppresses(l.layer(id))
            && lifted_by_page(&r.action)
        {
            continue;
        }
        match &r.action {
            Action::Block => take_block(&mut d.block, id),
            // `$requestheader`: the request's own headers, judged before it is sent.
            Action::Header(h) if h.request => {
                if h.matches_with(req.headers, &mut crate::re::lock(ctx.budget())) {
                    take_block(&mut d.block, id);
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
                // A `$redirect` blocks on its own: an engine exception covers it like a block.
                let off = !*rule_only && exc.suppresses(l.layer(id), r.important);
                // The highest priority wins; on a tie the own layer, else the first of equals.
                let better = !off
                    && slot.as_ref().is_none_or(|(_, cur)| {
                        matches!(&l.rule(*cur).action,
                            Action::Redirect { priority: p, .. }
                                if priority > p || (priority == p && l.layer(id) > l.layer(*cur)))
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
            let filtered =
                filter_request_cookie_with(&joined, &cookies, &mut crate::re::lock(ctx.budget()));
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

/// The lists' index and the profile's own, queried as one set. Cheap to copy; it borrows both.
///
/// With no own index every method runs the single-index code (`One`): that one branch is the whole
/// cost of the layers for a profile without own extended rules. Ids it returns are the base's own
/// numbers, or, for the own layer, tagged (see [`Self::is_own`]); resolve them with
/// [`Self::rule`].
#[derive(Clone, Copy, Default)]
pub struct ExtLayers<'a> {
    base: Option<&'a ExtIndex>,
    own: Option<&'a ExtIndex>,
    /// The client's browser variant, given to every request judged here that names none (see
    /// [`RequestInfo::variant`]).
    variant: u8,
}

enum View<'a> {
    Empty,
    One(One<'a>),
    Two(Two<'a>),
}

macro_rules! view {
    ($s:expr, $l:ident => $e:expr, $empty:expr) => {
        match $s.view() {
            View::Empty => $empty,
            View::One($l) => $e,
            View::Two($l) => $e,
        }
    };
}

impl<'a> ExtLayers<'a> {
    /// The lists' index and the profile's own, either of which may be absent. An own index that
    /// cannot act on a request (see [`ExtIndex::acts_on_requests`]) is left out, so a profile
    /// whose own rules only touch responses pays nothing here.
    pub fn new(base: Option<&'a ExtIndex>, own: Option<&'a ExtIndex>) -> Self {
        Self {
            base,
            own: own.filter(|o| o.acts_on_requests()),
            variant: 0,
        }
    }

    /// The view for judging a response: the own index counts only if it can act on one (see
    /// [`ExtIndex::acts_on_responses`]), so a profile whose own rules only touch requests pays
    /// nothing here.
    pub fn for_responses(base: Option<&'a ExtIndex>, own: Option<&'a ExtIndex>) -> Self {
        Self {
            base,
            own: own.filter(|o| o.acts_on_responses()),
            variant: 0,
        }
    }

    /// The two indexes as they are: the caller has already checked that `own` acts on requests
    /// (see [`ExtIndex::acts_on_requests`]).
    pub fn pair(base: Option<&'a ExtIndex>, own: Option<&'a ExtIndex>) -> Self {
        Self {
            base,
            own,
            variant: 0,
        }
    }

    /// The same view for a client of browser `variant` (see [`RequestInfo::variant`]).
    #[must_use]
    pub fn with_variant(mut self, variant: u8) -> Self {
        self.variant = variant;
        self
    }

    /// `req` with this view's browser variant when it names none.
    #[inline]
    fn rq<'r>(&self, req: &RequestInfo<'r>) -> RequestInfo<'r> {
        if req.variant == 0 && self.variant != 0 {
            RequestInfo {
                variant: self.variant,
                ..*req
            }
        } else {
            *req
        }
    }

    /// Just one index (a plain list index, no own layer).
    pub fn one(base: &'a ExtIndex) -> Self {
        Self {
            base: Some(base),
            own: None,
            variant: 0,
        }
    }

    #[inline]
    fn view(&self) -> View<'a> {
        match (self.base, self.own) {
            (Some(b), None) => View::One(One(b)),
            (base, Some(own)) => View::Two(Two { base, own }),
            (None, None) => View::Empty,
        }
    }

    /// Is the own layer part of this view?
    pub fn has_own(&self) -> bool {
        self.own.is_some()
    }

    /// Does the id belong to the own layer?
    pub fn is_own(id: RuleId) -> bool {
        id & TAG != 0
    }

    /// The rule behind an id this view returned.
    pub fn rule(&self, id: RuleId) -> Option<&'a ParsedRule> {
        if id & TAG != 0 {
            self.own?.rules.get((id & !TAG) as usize)
        } else {
            self.base?.rules.get(id as usize)
        }
    }

    fn any(&self, f: impl Fn(&ExtIndex) -> bool) -> bool {
        self.base.is_some_and(&f) || self.own.is_some_and(&f)
    }

    /// Any rule that [`Self::request_decision`] could act on?
    pub fn has_request_rules(&self) -> bool {
        self.any(ExtIndex::has_request_rules)
    }
    /// Any `top=` rule?
    pub fn has_top_rules(&self) -> bool {
        self.any(ExtIndex::has_top_rules)
    }
    /// Any active `$network` rule (block or bypass)?
    pub fn has_network_rules(&self) -> bool {
        self.any(ExtIndex::has_network_rules)
    }
    /// Any `$ipaddress` blocking rule?
    pub fn has_ip_rules(&self) -> bool {
        self.any(ExtIndex::has_ip_rules)
    }
    /// Any `$cname` rule?
    pub fn has_cname_rules(&self) -> bool {
        self.any(ExtIndex::has_cname_rules)
    }
    /// Any `$redirect` / `$redirect-rule` rule?
    pub fn has_redirect_rules(&self) -> bool {
        self.any(ExtIndex::has_redirect_rules)
    }
    /// Any `$urlskip` rule?
    pub fn has_urlskip_rules(&self) -> bool {
        self.any(ExtIndex::has_urlskip_rules)
    }
    /// Any rule that [`Self::response_plan`] could act on?
    pub fn has_response_rules(&self) -> bool {
        self.any(ExtIndex::has_response_rules)
    }
    /// Any `$genericblock` exception?
    pub fn has_genericblock(&self) -> bool {
        self.any(ExtIndex::has_genericblock)
    }
    /// Any page-level `$urlblock` / `$document` exception?
    pub fn has_page_exceptions(&self) -> bool {
        self.any(ExtIndex::has_page_exceptions)
    }
    /// Does any request-side rule read request headers?
    pub fn needs_request_headers(&self) -> bool {
        self.any(ExtIndex::needs_request_headers)
    }
    /// Could a live `$ipaddress` blocking rule apply to `req` once its address is known?
    pub fn ip_candidate(&self, req: &RequestInfo<'_>) -> bool {
        let req = &self.rq(req);
        self.any(|i| i.ip_candidate(req))
    }

    /// See [`ExtIndex::request_decision`]; `exc` is the network engine's exception, if any.
    pub fn request_decision(&self, req: &RequestInfo<'_>, exc: Excepted) -> RequestDecision {
        let req = &self.rq(req);
        view!(self, l => request_decision_in(l, req, exc), RequestDecision::default())
    }
    /// [`Self::request_decision`] for a request that may belong to any of several tabs, one top
    /// page per tab (`tops`; empty: none is known, judged as `req.top_url` says). The request is
    /// judged once per top and gets the strongest decision (see [`RequestDecision::strongest`]):
    /// a blocking or rewriting rule that depends on the top applies if ANY top satisfies it, and
    /// an exception that depends on the top lifts only the tops it covers, so the request stays
    /// blocked unless it is lifted for EVERY top. One top (or no rule with a `top=` condition) is
    /// a single judgement, as always.
    pub fn request_decision_tops(
        &self,
        req: &RequestInfo<'_>,
        tops: &[&str],
        exc: Excepted,
    ) -> RequestDecision {
        if tops.len() < 2 || !self.has_top_rules() {
            let req = RequestInfo {
                top_url: tops.first().copied().or(req.top_url),
                ..*req
            };
            return self.request_decision(&req, exc);
        }
        RequestDecision::strongest(
            tops.iter()
                .map(|t| {
                    let req = RequestInfo {
                        top_url: Some(t),
                        ..*req
                    };
                    self.request_decision(&req, exc)
                })
                .collect(),
        )
    }
    /// See [`ExtIndex::stealth_off`].
    pub fn stealth_off(&self, req: &RequestInfo<'_>) -> u32 {
        let req = &self.rq(req);
        view!(self, l => stealth_off_in(l, req), 0)
    }
    /// See [`ExtIndex::urlskip_target`]; the own layer's target comes first.
    pub fn urlskip_target(&self, req: &RequestInfo<'_>, blocked: bool) -> Option<(String, RuleId)> {
        let req = &self.rq(req);
        view!(self, l => urlskip_target_in(l, req, blocked), None)
    }
    /// See [`ExtIndex::ip_decision`]; `exc` is the network engine's exception, if any.
    pub fn ip_decision(&self, req: &RequestInfo<'_>, ip: IpAddr, exc: Excepted) -> Option<RuleId> {
        let req = &self.rq(req);
        view!(self, l => ip_decision_in(l, req, ip, exc), None)
    }
    /// See [`ExtIndex::cname_decision`]. An own exemption beats a base block; a base exemption
    /// never cancels an own `$cname` block.
    pub fn cname_decision(&self, req: &RequestInfo<'_>, cname_host: &str) -> CnameDecision {
        let req = &self.rq(req);
        view!(self, l => cname_decision_in(l, req, cname_host), CnameDecision::default())
    }
    /// See [`ExtIndex::removeparam_exemption`]. `own_only`: only an own exemption counts (the
    /// parameters were dropped by the own engine); else an exemption of either layer does.
    pub fn removeparam_exemption(
        &self,
        req: &RequestInfo<'_>,
        own_only: bool,
    ) -> Option<(bool, Vec<String>)> {
        let req = &self.rq(req);
        view!(self, l => removeparam_exemption_in(l, req, own_only as u8), None)
    }
    /// See [`ExtIndex::page_exempt`].
    pub fn page_exempt(&self, req: &RequestInfo<'_>) -> bool {
        let req = &self.rq(req);
        view!(self, l => page_exempt_in(l, req), false)
    }
    /// See [`ExtIndex::generichide`].
    pub fn generichide(&self, url: &str) -> bool {
        view!(self, l => generichide_in(l, url), false)
    }
    /// The page-level exceptions that cover every one of `urls` (one rule covering them all).
    pub fn page_exceptions_covering(&self, urls: &[&str]) -> PageExceptions {
        view!(self, l => page_exceptions_covering_in(l, urls), PageExceptions::default())
    }
    /// See [`ExtIndex::page_exceptions`]: the exceptions of each layer that cover the page. The
    /// ids are this view's (see [`Self::rule`]); the own one reaches both layers' rules, the
    /// lists' one the lists' only (see [`PageOff`]).
    pub fn page_exceptions(&self, url: &str) -> PageExceptions {
        view!(self, l => page_exceptions_in(l, url), PageExceptions::default())
    }
    /// See [`ExtIndex::genericblock`]: the wider reach of the two layers.
    pub fn genericblock(&self, url: &str) -> Option<GenericOff> {
        view!(self, l => genericblock_in(l, url), None)
    }

    /// Everything to do to a response, the lists' and the own rules judged as one set (see
    /// [`ExtIndex::response_plan`]). Ids in the plan are this view's (see [`Self::rule`]).
    pub fn response_plan(
        &self,
        req: &RequestInfo<'_>,
        resp: &ResponseInfo<'_>,
    ) -> ResponsePlan<'a> {
        let req = &self.rq(req);
        view!(self, l => response::response_plan_in(l, req, resp), ResponsePlan::default())
    }
    /// [`Self::response_plan`] for a response that may belong to any of several tabs (see
    /// [`Self::request_decision_tops`]; `tops` newest first): judged once per top. A plan that
    /// blocks the response wins. Otherwise the plans are united the way the two layers' rules
    /// merge: header edits, cookie changes (the newest top's for one line), `$csp` policies, body
    /// rewrites, HTML filters and injections of every top apply, and `disabled` is what every
    /// top disables. The outputs that cannot be united are the newest top's: the one
    /// `$referrerpolicy` and the userscripts a `$extension` exception switches off.
    pub fn response_plan_tops(
        &self,
        req: &RequestInfo<'_>,
        tops: &[&str],
        resp: &ResponseInfo<'_>,
    ) -> ResponsePlan<'a> {
        if tops.len() < 2 || !self.any(ExtIndex::has_top_rules) {
            let req = RequestInfo {
                top_url: tops.first().copied().or(req.top_url),
                ..*req
            };
            return self.response_plan(&req, resp);
        }
        let mut plans = tops.iter().map(|t| {
            let req = RequestInfo {
                top_url: Some(t),
                ..*req
            };
            self.response_plan(&req, resp)
        });
        let mut base = plans.next().unwrap_or_default();
        for other in plans {
            if base.block.is_some() {
                break;
            }
            base = self.unite(base, other);
        }
        base
    }

    /// `base` (the newest top's plan) with what `other` adds (see [`Self::response_plan_tops`]).
    fn unite(&self, mut base: ResponsePlan<'a>, other: ResponsePlan<'a>) -> ResponsePlan<'a> {
        fn add_ptr<'x, T>(into: &mut Vec<&'x T>, from: Vec<&'x T>) {
            for x in from {
                if !into.iter().any(|y| std::ptr::eq(*y, x)) {
                    into.push(x);
                }
            }
        }
        // `[lists' ..., own ...]` with the own entries counted at the end: unite each part.
        fn add_layered<T: PartialEq>(
            into: &mut Vec<T>,
            into_own: &mut usize,
            from: Vec<T>,
            from_own: usize,
        ) {
            let (own_a, lists_a) = {
                let at = into.len() - *into_own;
                let own = into.split_off(at);
                (own, std::mem::take(into))
            };
            let at = from.len() - from_own;
            let mut from = from;
            let own_b = from.split_off(at);
            let (mut lists, mut own) = (lists_a, own_a);
            for x in from {
                if !lists.contains(&x) {
                    lists.push(x);
                }
            }
            for x in own_b {
                if !own.contains(&x) {
                    own.push(x);
                }
            }
            *into_own = own.len();
            lists.extend(own);
            *into = lists;
        }
        if other.block.is_some() {
            return other;
        }
        base.requires_decoded_body |= other.requires_decoded_body;
        for e in other.header_edits {
            if !base.header_edits.contains(&e) {
                base.header_edits.push(e);
            }
        }
        add_layered(&mut base.csp, &mut base.csp_own, other.csp, other.csp_own);
        add_ptr(&mut base.html_removals, other.html_removals);
        // Injections: the lists' first, the own after (ptr-united within each part).
        let (inj_own_a, inj_own_b) = (base.injections_own, other.injections_own);
        let split = |v: &mut Vec<&'a Injection>, own: usize| v.split_off(v.len() - own);
        let mut own_a = split(&mut base.injections, inj_own_a);
        let mut other_inj = other.injections;
        let own_b = split(&mut other_inj, inj_own_b);
        add_ptr(&mut base.injections, other_inj);
        add_ptr(&mut own_a, own_b);
        base.injections_own = own_a.len();
        base.injections.extend(own_a);
        add_ptr(&mut base.site_procedural, other.site_procedural);
        for t in other.cookie_touches {
            if !base.cookie_touches.iter().any(|b| b.index == t.index) {
                base.cookie_touches.push(t);
            }
        }
        base.matched.extend(other.matched);
        base.matched.sort_unstable();
        base.matched.dedup();
        if !base.body.is_empty() || !other.body.is_empty() {
            let ids: Vec<RuleId> = base
                .matched
                .iter()
                .copied()
                .filter(|&i| self.is_body_rule(i))
                .collect();
            base.body = self.body_transforms_for(&ids);
        }
        base.disabled &= other.disabled;
        base.disabled_own &= other.disabled_own;
        if base.referrer_policy.is_none() {
            base.referrer_policy = other.referrer_policy;
            base.referrer_tighten = other.referrer_tighten;
            base.referrer_own = other.referrer_own;
        }
        base
    }
    /// See [`ExtIndex::body_transforms_for`].
    pub fn body_transforms_for(&self, ids: &[RuleId]) -> Vec<BodyTransform<'a>> {
        view!(self, l => response::body_transforms_in(l, ids), Vec::new())
    }
    /// Is `id` a body-rewriting rule (`$replace`, `$jsonprune`, `$xmlprune`, `$hls`)?
    pub fn is_body_rule(&self, id: RuleId) -> bool {
        self.rule(id).is_some_and(response::is_body_action)
    }

    /// The `$network` verdict for a connection to `ip:port`: an own verdict (block or bypass)
    /// wins, else the lists'; an own `$badfilter` switches off the lists' rules it names.
    pub fn network_decision(&self, ip: IpAddr, port: u16) -> NetworkVerdict {
        let tag = |v: NetworkVerdict| match v {
            NetworkVerdict::Block(i) => NetworkVerdict::Block(i | TAG),
            NetworkVerdict::Bypass(i) => NetworkVerdict::Bypass(i | TAG),
            NetworkVerdict::None => NetworkVerdict::None,
        };
        if let Some(o) = self.own {
            let v = tag(o.network_decision_with(ip, port, None));
            if v != NetworkVerdict::None {
                return v;
            }
        }
        self.base.map_or(NetworkVerdict::None, |b| {
            b.network_decision_with(ip, port, self.own.map(|o| &o.bad_keys))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use filter_engine::formats::ExtKind;

    fn build(rules: &[&str]) -> ExtIndex {
        ExtIndex::build(
            &rules
                .iter()
                .map(|r| {
                    let mut x = ExtRule::new(ExtKind::Other, r);
                    x.trusted = true;
                    x
                })
                .collect::<Vec<_>>(),
        )
    }

    /// `Two(base, empty)` judges exactly as `One(base)`: no id is tagged and nothing changes.
    #[test]
    fn two_with_an_empty_own_index_is_one() {
        let base = build(&[
            "||a.test^$removeparam=x",
            "||a.test^$urltransform=/s/t/",
            "||a.test^$cookie=c",
            "||a.test^$method=get",
            "@@||b.test^$method=get",
            "||c.test/a.js$redirect=noopjs:2",
        ]);
        let empty = build(&[]);
        let hdr = [("cookie", "c=1; d=2")];
        for url in [
            "https://a.test/s?x=1&y=2",
            "https://b.test/",
            "https://c.test/a.js",
            "https://z.test/",
        ] {
            let mut r = RequestInfo::new(url, "GET", ResourceType::Xhr);
            r.headers = &hdr;
            let one = request_decision_in(One(&base), &r, Excepted::No);
            let two = request_decision_in(
                Two {
                    base: Some(&base),
                    own: &empty,
                },
                &r,
                Excepted::No,
            );
            assert_eq!(format!("{one:?}"), format!("{two:?}"), "{url}");
        }
    }
}
