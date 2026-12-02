//! Test-only reference: the evaluation code as it was before the cookie map and the quadratic
//! fixes (verbatim apart from the renames), run over its own old-style index built from the same
//! parsed rules. The differential tests compare it with the production path.
#![allow(clippy::all, unused_variables)]

use super::*;
use crate::cookie::{apply_set_cookie_traced, filter_request_cookie, removed_request_cookies};

/// The old index layout: every network rule in the host / source / token / generic buckets.
#[derive(Default)]
pub(crate) struct OldNet {
    by_host: FxMap<Box<str>, Vec<u32>>,
    by_src: FxMap<Box<str>, Vec<u32>>,
    by_tok: FxMap<u64, Vec<u32>>,
    generic: Vec<u32>,
    len: usize,
}

impl OldNet {
    fn add(&mut self, id: u32, n: &NetMatch) {
        self.len += 1;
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
        } else {
            self.generic.push(id);
        }
    }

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
    }
}

/// Old-style request, response and page-scoped indexes over the rules of an [`ExtIndex`].
pub(crate) struct RefIdx {
    req: OldNet,
    resp: OldNet,
    dom: DomIdx,
}

/// The old host-bucket plan: plain-suffix keys, and whether the rule is also scanned always (it
/// has an entity or regex entry, or no positive entry).
fn old_plan(d: &crate::util::DomainSet) -> (Vec<&str>, bool) {
    use crate::util::Dom;
    let keys: Vec<&str> = d
        .include
        .iter()
        .filter_map(|d| match d {
            Dom::Suffix(s) => Some(&**s),
            _ => None,
        })
        .collect();
    let generic = d.include.is_empty() || keys.len() != d.include.len();
    (keys, generic)
}

impl RefIdx {
    pub(crate) fn new(idx: &ExtIndex) -> Self {
        let (mut req, mut resp) = (OldNet::default(), OldNet::default());
        let mut dom = DomIdx::default();
        for (i, p) in idx.rules.iter().enumerate() {
            if p.net.is_none() {
                if let Some(d) = &p.dom {
                    dom.len += 1;
                    let (keys, generic) = old_plan(d);
                    keys.into_iter()
                        .for_each(|k| dom.by_dom.entry(k.into()).or_default().push(i as u32));
                    if generic {
                        dom.generic.push(i as u32);
                    }
                }
            }
            if let Some(n) = &p.net {
                if p.stage & crate::parse::STAGE_REQ != 0 {
                    req.add(i as u32, n);
                }
                if p.stage & crate::parse::STAGE_RESP != 0 {
                    resp.add(i as u32, n);
                }
            }
        }
        Self { req, resp, dom }
    }
}

impl ExtIndex {
    /// Does a `$generichide` exception cover the page at `url` (`$domain=` judged against the
    /// page itself)? What the response plan reports in `disabled`, for callers without a response.
    pub(super) fn ref_generichide(&self, rf: &RefIdx, url: &str) -> bool {
        if self.present & target::GENERICHIDE == 0 {
            return false;
        }
        let info = RequestInfo::new(url, "GET", ResourceType::Document);
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(&info, &own) else {
            return false;
        };
        self.ref_net_ids(rf, &rf.resp, &ctx).into_iter().any(|i| {
            let r = &self.rules[i as usize];
            r.exception
                && r.value.is_empty()
                && r.target_mask() & target::GENERICHIDE != 0
                && matches!(r.action, Action::Disable { .. })
        })
    }
    /// How far a `$genericblock` exception covers the page at `url`? (Linear scan twin of
    /// [`ExtIndex::genericblock`].)
    pub(super) fn ref_genericblock(&self, rf: &RefIdx, url: &str) -> Option<GenericOff> {
        if self.present & target::GENERICBLOCK == 0 {
            return None;
        }
        let info = RequestInfo::new(url, "GET", ResourceType::Document);
        let own = std::cell::OnceCell::new();
        let ctx = Ctx::new(&info, &own)?;
        self.ref_net_ids(rf, &rf.resp, &ctx)
            .into_iter()
            .filter_map(|i| {
                let r = &self.rules[i as usize];
                (r.exception
                    && r.value.is_empty()
                    && r.target_mask() & target::GENERICBLOCK != 0
                    && matches!(r.action, Action::Disable { .. }))
                .then_some(if r.important {
                    GenericOff::Important
                } else {
                    GenericOff::Normal
                })
            })
            .max()
    }
    /// The page-level `$urlblock` / `$document` exceptions covering the page at `url` (linear
    /// scan twin of [`ExtIndex::page_exceptions`]; one layer, so only `base`).
    pub(super) fn ref_page_exceptions(&self, rf: &RefIdx, url: &str) -> PageExceptions {
        let mut out = PageExceptions::default();
        let info = RequestInfo::new(url, "GET", ResourceType::Document);
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(&info, &own) else {
            return out;
        };
        const URLBLOCK: u32 = target::BLOCK | target::CSP;
        const CONTENT: u32 =
            target::REPLACE | target::HTML | target::HLS | target::JSONPRUNE | target::XMLPRUNE;
        for i in self.ref_net_ids(rf, &rf.resp, &ctx) {
            let r = &self.rules[i as usize];
            let Action::Disable { mask } = &r.action else {
                continue;
            };
            if !r.exception || !r.value.is_empty() {
                continue;
            }
            if mask & URLBLOCK == URLBLOCK {
                out.base.get_or_insert(i);
            }
            if mask & URLBLOCK == URLBLOCK || mask & CONTENT == CONTENT {
                out.base_any.get_or_insert(i);
                out.base_mask |= mask;
            }
        }
        out
    }
    pub(super) fn ref_net_ids(&self, rf: &RefIdx, idx: &OldNet, ctx: &Ctx<'_>) -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        if idx.len == 0 {
            return out;
        }
        idx.candidates(ctx, |i| {
            let r = &self.rules[i as usize];
            if r.variants != 0 && r.variants & ctx.variant == 0 {
                return;
            }
            if let Some(n) = &r.net {
                if ctx.kind_ok(r, n) && ctx.matches(n) && !out.contains(&i) {
                    out.push(i);
                }
            }
        });
        out.sort_unstable();
        out
    }

    /// Page-scoped rules (cosmetics, scriptlets, HTML filters) that apply to the document at
    /// `url` (host `host`, `pq` its path plus query).
    pub(super) fn ref_dom_ids(&self, rf: &RefIdx, url: &str, host: &str, pq: &str) -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        if rf.dom.len == 0 {
            return out;
        }
        let mut check = |i: u32| {
            if self.rules[i as usize].applies_to_page(url, host, pq) && !out.contains(&i) {
                out.push(i)
            }
        };
        for s in suffixes(host) {
            if let Some(v) = rf.dom.by_dom.get(s) {
                v.iter().for_each(|&i| check(i));
            }
        }
        rf.dom.generic.iter().for_each(|&i| check(i));
        out.sort_unstable();
        out
    }

    /// Positive rules in `ids` covered by `mask` and not disabled by an exception in `ids`.
    pub(super) fn ref_survivors(
        &self,
        rf: &RefIdx,
        ids: &[u32],
        mask: u32,
        hdrs: Option<&[(&str, &str)]>,
    ) -> Vec<u32> {
        ids.iter()
            .copied()
            .filter(|&i| {
                let r = &self.rules[i as usize];
                if r.exception || r.target_mask() & mask == 0 {
                    return false;
                }
                !ids.iter().any(|&j| {
                    let e = &self.rules[j as usize];
                    e.exception
                        && e.target_mask() & r.target_mask() != 0
                        && match (&e.exc_header, hdrs) {
                            (Some(h), Some(headers)) => h.matches(headers),
                            _ => e.value.is_empty() || same_value(e, r),
                        }
                        && (!r.important || e.important || super::document_level_for(e, r))
                })
            })
            .collect()
    }

    /// Stealth options turned off for a request by `$stealth` exceptions (a [`crate::stealth`]
    /// bit set; 0 when none match). Judged like any network rule: the request's URL and type, and
    /// `$domain=` against the page that issued it.
    pub(super) fn ref_stealth_off(&self, rf: &RefIdx, req: &RequestInfo<'_>) -> u32 {
        if self.present & target::STEALTH == 0 || self.req.len == 0 {
            return 0;
        }
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(req, &own) else {
            return 0;
        };
        self.ref_net_ids(rf, &rf.req, &ctx)
            .into_iter()
            .map(|i| &self.rules[i as usize])
            .filter(|r| r.exception && r.target_mask() & target::STEALTH != 0)
            .fold(0, |m, r| {
                m | crate::stealth::parse_value(&r.value).unwrap_or(0)
            })
    }

    /// Extra network verdict for a request. Pure; allocation-free when no rule matches.
    pub(super) fn ref_request_decision(
        &self,
        rf: &RefIdx,
        req: &RequestInfo<'_>,
    ) -> RequestDecision {
        let mut d = RequestDecision::default();
        if self.req.len == 0 {
            return d;
        }
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(req, &own) else {
            return d;
        };
        let ids = self.ref_net_ids(rf, &rf.req, &ctx);
        if ids.is_empty() {
            return d;
        }
        let live = self.ref_survivors(
            rf,
            &ids,
            target::BLOCK
                | target::URLTRANSFORM
                | target::COOKIE
                | target::REMOVEHEADER
                | target::REMOVEPARAM
                | target::REDIRECT
                | target::HEADER,
            Some(req.headers),
        );
        let mut cur: Cow<'_, str> = Cow::Borrowed(req.url);
        // `$removeparam` first (so `$urltransform` sees the cleaned URL); all rules in one pass.
        let rp: Vec<(u32, &crate::RemoveParam)> = live
            .iter()
            .filter_map(|&id| match &self.rules[id as usize].action {
                Action::RemoveParam(s) if req.page_off == PageOff::No => Some((id, s)),
                _ => None,
            })
            .collect();
        if !rp.is_empty() {
            let specs: Vec<&crate::RemoveParam> = rp.iter().map(|(_, s)| *s).collect();
            if let Some(n) = crate::removeparam::apply(&cur, &specs) {
                d.cleaned_url = Some((n.clone(), rp[0].0));
                d.rewrite_url = Some((n.clone(), rp[0].0));
                d.matched.extend(rp.iter().map(|(i, _)| *i));
                cur = Cow::Owned(n);
            }
        }
        let mut cookies: Vec<&CookieSpec> = Vec::new();
        let mut cookie_ids: Vec<u32> = Vec::new();
        for id in live {
            // A page-level `$urlblock` / `$document` exception lifts blocks, redirects and
            // URL rewrites (one layer: whatever its reach, it covers this layer's rules).
            if req.page_off != PageOff::No
                && match &self.rules[id as usize].action {
                    Action::Block
                    | Action::Redirect { .. }
                    | Action::UrlTransform(_)
                    | Action::Cookie(_) => true,
                    Action::RemoveHeader { request, .. } => *request,
                    Action::Header(h) => h.request,
                    _ => false,
                }
            {
                continue;
            }
            // A generic blocking rule (see `is_generic_block`) is left out on a `$genericblock` page.
            let r = &self.rules[id as usize];
            if req.generic_block_off.is_some()
                && matches!(r.action, Action::Block)
                && (!r.important || req.generic_block_off == Some(GenericOff::Important))
                && r.net.as_ref().is_some_and(|n| {
                    n.src.include.is_empty()
                        && !n.popup
                        && !n.popunder
                        && n.ip.is_none()
                        && !n.cname
                })
            {
                continue;
            }
            match &self.rules[id as usize].action {
                Action::Block => {
                    d.block.get_or_insert(id);
                }
                Action::Header(h) if h.request => {
                    if h.matches(req.headers) {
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
                if let Some(new) = filter_request_cookie(&joined, &cookies) {
                    if req.want_cookie_drops {
                        d.cookie_drops = removed_request_cookies(&joined, &cookies)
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
    pub(super) fn ref_urlskip_target(
        &self,
        rf: &RefIdx,
        req: &RequestInfo<'_>,
        blocked: bool,
    ) -> Option<(String, RuleId)> {
        if self.present & target::URLSKIP == 0 {
            return None;
        }
        let own = std::cell::OnceCell::new();
        let ctx = Ctx::new(req, &own)?;
        let ids = self.ref_net_ids(rf, &rf.req, &ctx);
        self.ref_survivors(rf, &ids, target::URLSKIP, None)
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
    pub(super) fn ref_ip_decision(
        &self,
        rf: &RefIdx,
        req: &RequestInfo<'_>,
        ip: IpAddr,
    ) -> Option<RuleId> {
        if self.ip_rules == 0 {
            return None;
        }
        let own = std::cell::OnceCell::new();
        let mut ctx = Ctx::new(req, &own)?;
        ctx.ip = Some(ip);
        let ids = self.ref_net_ids(rf, &rf.req, &ctx);
        self.ref_survivors(rf, &ids, target::BLOCK, None)
            .into_iter()
            .find(|&i| {
                let r = &self.rules[i as usize];
                matches!(r.action, Action::Block)
                    && r.net.as_ref().is_some_and(|n| n.ip.is_some())
                    && req.page_off == PageOff::No
            })
    }

    /// `$cname` verdict for a request whose host CNAME-resolves to `cname_host`: the pattern is
    /// matched against `req.url` with its host replaced. `block` is a live `$cname` blocking rule;
    /// `exempt` an `@@...$cname` exception that matched (it bypasses blocking of uncloaked
    /// requests, including the network engine's own).
    pub(super) fn ref_cname_decision(
        &self,
        rf: &RefIdx,
        req: &RequestInfo<'_>,
        cname_host: &str,
    ) -> CnameDecision {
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
        let ids = self.ref_net_ids(rf, &rf.req, &ctx);
        out.exempt = ids.iter().copied().find(|&i| {
            let r = &self.rules[i as usize];
            r.exception && r.value.is_empty() && r.target_mask() & target::BLOCK != 0
        });
        out.block = self
            .ref_survivors(rf, &ids, target::BLOCK, None)
            .into_iter()
            .next();
        out
    }

    /// What request-side `$removeparam` exceptions matching `req` exempt from the network
    /// engine's own (plain-name) removal: `(all, names)`. `None` when no exception matches.
    pub(super) fn ref_removeparam_exemption(
        &self,
        rf: &RefIdx,
        req: &RequestInfo<'_>,
    ) -> Option<(bool, Vec<String>)> {
        if self.present & target::REMOVEPARAM == 0 {
            return None;
        }
        let own = std::cell::OnceCell::new();
        let ctx = Ctx::new(req, &own)?;
        let mut out: Option<(bool, Vec<String>)> = None;
        for id in self.ref_net_ids(rf, &rf.req, &ctx) {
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
    pub(super) fn ref_page_exempt(&self, rf: &RefIdx, req: &RequestInfo<'_>) -> bool {
        let mask = target::PCSS | target::JS;
        if self.present & mask == 0 {
            return false;
        }
        let own = std::cell::OnceCell::new();
        let Some(ctx) = Ctx::new(req, &own) else {
            return false;
        };
        self.ref_net_ids(rf, &rf.req, &ctx).into_iter().any(|id| {
            let r = &self.rules[id as usize];
            r.exception && r.value.is_empty() && r.target_mask() & mask != 0
        })
    }

    /// Everything to do to a response. Compute once per response.
    pub(super) fn ref_response_plan<'a>(
        &'a self,
        rf: &RefIdx,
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
        let mut ids = self.ref_net_ids(rf, &rf.resp, &ctx);
        super::response::rehome_inline_script(
            |i| &self.rules[i as usize],
            self.present,
            req,
            &mut ids,
            |c| self.ref_net_ids(rf, &rf.resp, c),
        );
        plan.disabled = ids
            .iter()
            .map(|&i| &self.rules[i as usize])
            .filter(|r| r.exception && r.value.is_empty())
            .filter(|r| matches!(r.action, Action::Disable { .. }))
            .fold(0, |m, r| m | r.target_mask());
        plan.userscripts_off =
            super::response::userscripts_off(ids.iter().map(|&i| &self.rules[i as usize]));
        if is_html {
            let pq = crate::util::path_and_query(ctx.url);
            let mut dom = self.ref_dom_ids(rf, ctx.url, &ctx.host, &pq);
            dom.retain(|&i| {
                let v = self.rules[i as usize].variants;
                v == 0 || v & ctx.variant != 0
            });
            ids.extend(dom);
        }
        if ids.is_empty() {
            return plan;
        }
        let mime = mime_raw.to_ascii_lowercase();
        let mut live = self.ref_survivors(rf, &ids, target::ALL, Some(resp.headers));
        // The page-level exception of the page that made the request.
        live.retain(|&i| self.rules[i as usize].target_mask() & req.page_mask[0] == 0);
        if plan.disabled & target::GENERICHIDE != 0 {
            live.retain(|&i| !self.rules[i as usize].is_generic_cosmetic());
        }
        if plan.disabled & target::SPECIFICHIDE != 0 {
            live.retain(|&i| {
                !matches!(
                    self.rules[i as usize].action,
                    Action::Inject(Injection::ProceduralCss { .. })
                )
            });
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
                    if h.matches(resp.headers) {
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
                    if is_textual_content_type(&mime) && fits(clen, crate::limits::body_cap()) =>
                {
                    plan.body.push(BodyTransform::Replace(s))
                }
                Action::JsonPrune(s)
                    if mime.contains("json") && fits(clen, crate::limits::body_cap()) =>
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
                    if mime.contains("xml") && fits(clen, crate::limits::body_cap()) =>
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
                    if mime.contains("mpegurl") && fits(clen, crate::limits::body_cap()) =>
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
                    if !plan.injections.contains(&i) {
                        plan.injections.push(i)
                    }
                }
                Action::Csp(_) | Action::Inline { .. } | Action::ReferrerPolicy(_) if is_doc => {
                    used = crate::index::collect_header_policy(r, &mut plan, &mut referrer, 0)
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
                let ap = apply_set_cookie_traced(line, &set_cookies);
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
}
