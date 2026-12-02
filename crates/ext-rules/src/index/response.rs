//! What to do to a response, judged over one index or over the lists' and a profile's own (see
//! [`super::layers`] for the precedence and the ids).
//!
//! Merge rule per output, after exceptions have cancelled what they cancel (an own exception
//! beats a list rule, a list exception never cancels an own one):
//!
//! * `$header` block: any survivor blocks; the rule named is the first own one, else the first
//!   list one.
//! * `$removeheader`, `$cookie`, `$permissions`, `$csp`: union (cookies in id order, so for one
//!   cookie the own `Max-Age` / `SameSite` is written last and wins; `$permissions` values merge
//!   into one header, `$csp` is one header per policy).
//! * `$referrerpolicy`: one value; an own rule wins, else the lists'.
//! * Body rewrites (`$replace`, `$jsonprune`, `$xmlprune`, `$hls`): in id order, the lists'
//!   first, then the own ones, over one body.
//! * HTML filters: union; an own filter written exactly like a list's is dropped. Injections:
//!   the lists' then the own, identical ones once.
//! * `$extension` exceptions: union. The page-level `$generichide` / `$specifichide` of a layer
//!   reaches that layer's rules and, from the own layer, the lists' too.

use super::layers::{survivors, Lookup, Stage};
use super::*;

/// Is the rule a body rewrite?
pub(super) fn is_body_action(r: &ParsedRule) -> bool {
    matches!(
        r.action,
        Action::Replace(_) | Action::JsonPrune(_) | Action::XmlPrune(_) | Action::Hls(_)
    )
}

/// The body transforms among `ids`, grouped the way [`response_plan_in`] groups them.
pub(super) fn body_transforms_in<'a, L: Lookup<'a>>(
    l: L,
    ids: &[RuleId],
) -> Vec<BodyTransform<'a>> {
    let mut out: Vec<BodyTransform<'a>> = Vec::new();
    for &id in ids {
        match &l.rule(id).action {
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

/// The userscripts the `$extension` exceptions among `rules` switch off.
pub(crate) fn userscripts_off<'r>(
    rules: impl Iterator<Item = &'r ParsedRule>,
) -> crate::extension::UserscriptOff {
    let mut off = crate::extension::UserscriptOff::default();
    for r in rules {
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

/// uBO judges `$inline-script` on the frame itself, never on the page that embeds it (its
/// `fctxt2.setDocOriginFromURL(fctxt.url)`, uBlock-issues #422): for a sub-frame the rules and
/// exceptions of that type are looked up again as for a top-level document. `rule` resolves an
/// id, `present` is the union of the index's kinds, `lookup` finds the ids that match a context.
pub(super) fn rehome_inline_script<'a>(
    rule: impl Fn(u32) -> &'a ParsedRule,
    present: u32,
    req: &RequestInfo<'_>,
    ids: &mut Vec<u32>,
    lookup: impl FnOnce(&Ctx<'_>) -> Vec<u32>,
) {
    if req.resource_type != ResourceType::Subdocument || present & target::INLINE == 0 {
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
    ids.retain(|&i| !inline_script_rule(rule(i)));
    ids.extend(
        lookup(&ctx)
            .into_iter()
            .filter(|&i| inline_script_rule(rule(i))),
    );
    ids.sort_unstable();
    ids.dedup();
}

/// Everything to do to a response, judged by `l`. Computed once per response.
pub(super) fn response_plan_in<'a, L: Lookup<'a>>(
    l: L,
    req: &RequestInfo<'_>,
    resp: &ResponseInfo<'_>,
) -> ResponsePlan<'a> {
    let mut plan = ResponsePlan::default();
    if !l.has_response() {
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
    let mut ids = l.ids(Stage::Resp, &ctx, &|f| {
        response_cookie_names(resp.headers, f)
    });
    rehome_inline_script(
        |i| l.rule(i),
        l.present(),
        req,
        &mut ids,
        |c| l.ids(Stage::Resp, c, &|_| {}),
    );
    // The page-level exceptions, per layer.
    let mut off = [0u32; 2];
    for &i in &ids {
        let r = l.rule(i);
        if r.exception && r.value.is_empty() && matches!(r.action, Action::Disable { .. }) {
            off[l.layer(i) as usize] |= r.target_mask();
        }
    }
    plan.disabled = off[0] | off[1];
    plan.disabled_own = off[1];
    plan.userscripts_off = userscripts_off(ids.iter().map(|&i| l.rule(i)));
    // What reaches a rule of each layer: the lists' rules see both layers' exceptions, an own
    // rule only its own layer's.
    let reach = [off[0] | off[1], off[1]];
    if is_html {
        let pq = crate::util::path_and_query(ctx.url);
        let mut dom = l.dom_ids(ctx.url, &ctx.host, &pq);
        dom.retain(|&i| {
            let v = l.rule(i).variants;
            v == 0 || v & ctx.variant != 0
        });
        ids.extend(dom);
    }
    if ids.is_empty() {
        return plan;
    }
    let mime = mime_raw.to_ascii_lowercase();
    let mut live = survivors(l, &ids, target::ALL, Some((resp.headers, &ctx)));
    live.retain(|&i| {
        let r = l.rule(i);
        let reach = reach[l.layer(i) as usize];
        // The page-level exception of the page that made the request (AdGuard `$urlblock`,
        // `$content`, `$document`): what it covers is left out.
        if r.target_mask() & req.page_mask[l.layer(i) as usize] != 0 {
            return false;
        }
        let generic_off = reach & target::GENERICHIDE != 0 && r.is_generic_cosmetic();
        // `$specifichide` leaves the generic hides and nothing procedural.
        let procedural_off = reach & target::SPECIFICHIDE != 0
            && matches!(r.action, Action::Inject(Injection::ProceduralCss { .. }));
        !(generic_off || procedural_off)
    });
    let clen = resp.content_length();
    let mut set_cookies: Vec<&CookieSpec> = Vec::new();
    let mut set_cookie_ids: Vec<u32> = Vec::new();
    let (mut perm_restrict, mut perm_trusted): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    // The `$referrerpolicy` chosen so far, per layer (the lists', the own).
    let mut referrer: [Option<(bool, String, bool)>; 2] = [None, None];
    // Where the own layer's `$csp` entries start.
    let mut csp_from = 0;
    let mut inj_from = 0;
    let mut own_started = false;
    let mut inj_started = false;
    // The lists' HTML filters, for dropping an own one that is written the same.
    let mut html_base: Vec<&str> = Vec::new();
    for id in live {
        let r = l.rule(id);
        let layer = l.layer(id);
        if layer == 1 && !own_started {
            own_started = true;
            csp_from = plan.csp.len();
        }
        let mut used = true;
        match &r.action {
            Action::Header(h) => {
                if h.matches_with(resp.headers, &mut crate::re::lock(ctx.budget())) {
                    // Any survivor blocks; the rule named is the first own one, else the first
                    // list one.
                    if plan.block.is_none_or(|c| layer > l.layer(c)) {
                        plan.block = Some(id);
                    }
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
                let bucket = if r.trusted && !crate::permissions::is_restrictive(v) {
                    &mut perm_trusted
                } else {
                    &mut perm_restrict
                };
                if !bucket.contains(&v.as_str()) {
                    bucket.push(v)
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
            Action::Hls(s) if mime.contains("mpegurl") && fits(clen, crate::limits::body_cap()) => {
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
            Action::HtmlRemove(h) => {
                if layer == 0 {
                    html_base.push(&r.raw);
                    plan.html_removals.push(h);
                } else if html_base.contains(&r.raw.as_str()) {
                    used = false;
                } else {
                    plan.html_removals.push(h);
                }
            }
            Action::Inject(i) => {
                if layer == 1 && !inj_started {
                    inj_started = true;
                    inj_from = plan.injections.len();
                }
                if matches!(i, Injection::ProceduralCss { .. })
                    && !r.is_generic_cosmetic()
                    && !plan.site_procedural.contains(&i)
                {
                    plan.site_procedural.push(i);
                }
                // Identical injections count once per layer: the proxy drops the repeat after
                // it has applied a list-engine exception that reaches only the lists' copy.
                if !plan.injections[inj_from..].contains(&i) {
                    plan.injections.push(i)
                }
            }
            Action::Csp(_) | Action::Inline { .. } | Action::ReferrerPolicy(_) if is_doc => {
                used = crate::index::collect_header_policy(
                    r,
                    &mut plan,
                    &mut referrer[layer as usize],
                    csp_from,
                )
            }
            _ => used = false,
        }
        if used {
            plan.matched.push(id);
        }
    }
    if own_started {
        plan.csp_own = plan.csp.len() - csp_from;
    }
    if inj_started {
        plan.injections_own = plan.injections.len() - inj_from;
    }
    // An own `$referrerpolicy` wins over the lists'.
    let [base_ref, own_ref] = referrer;
    plan.referrer_own = own_ref.is_some();
    if let Some((_, v, tighten)) = own_ref.or(base_ref) {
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
