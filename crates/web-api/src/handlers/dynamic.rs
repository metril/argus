//! Dynamic filtering ("the matrix") and URL rules of uBlock Origin's "My rules", per profile.
//!
//! The permanent layer is stored; the session layer is what requests are judged by. The
//! dashboard edits either layer as text; the browser extension edits single cells of the session
//! layer and commits (the padlock) or reverts. Every change is live on the next request. Reading
//! needs `rules:read` (the extension: `rules:ext`); changing needs `rules:write` (or `rules:ext`
//! for the extension's cell edits, commit and revert).

use std::sync::Arc;

use api_types::{
    DynAction, DynLayer, DynamicRules, ExtMatrix, MatrixCell, MatrixRow, PutDynamicRules,
    PutDynamicRulesResult, SetMatrixCell, SkippedRule,
};
use axum::{
    extract::{Query, State},
    Extension, Json,
};
use common::dynamic::{bad_host, Action, DynRules, Layers};
use common::switches::{self as sw, normalize_host};
use serde::Deserialize;
use tracing::info;
use utoipa::IntoParams;

use crate::auth::authz::{AuditTarget, Principal};
use crate::auth::profile::{ProfileParam, ProfileQuery};
use crate::error::{ApiError, ApiJson, ApiResult};
use crate::state::{blocking, AppState};

/// Largest request body (the text is capped at [`sw::MAX_TEXT_BYTES`]; the rest is JSON framing).
pub const MAX_BODY_BYTES: usize = sw::MAX_TEXT_BYTES * 2 + 1024;

fn dto(a: Action) -> DynAction {
    match a {
        Action::Block => DynAction::Block,
        Action::Allow => DynAction::Allow,
        Action::Noop => DynAction::Noop,
    }
}

fn from_dto(a: DynAction) -> Action {
    match a {
        DynAction::Block => Action::Block,
        DynAction::Allow => Action::Allow,
        DynAction::Noop => Action::Noop,
    }
}

fn rules_dto(l: &Layers) -> DynamicRules {
    DynamicRules {
        permanent: l.permanent.to_text(),
        session: l.session.to_text(),
        dirty: l.dirty(),
    }
}

/// Both layers of the profile's dynamic filtering and URL rules, as uBO text.
#[utoipa::path(
    get, path = "/my-rules/dynamic", tag = "rules",
    security(("bearer_auth" = ["rules:read"])),
    params(ProfileQuery),
    responses((status = 200, description = "The permanent and session rules", body = DynamicRules))
)]
pub async fn get_dynamic(
    State(state): State<Arc<AppState>>,
    profile: ProfileParam,
) -> ApiResult<Json<DynamicRules>> {
    let (st, id) = (state.clone(), profile.id);
    let l = blocking(move || Ok(st.profiles.switches().dynamic(id)?)).await?;
    Ok(Json(rules_dto(&l)))
}

/// Replace the permanent or the session layer with uBO text (`src des type action` and `src url
/// type action`; at most 256 KiB and 50000 rules). Lines that are not dynamic rules are reported
/// as skipped and not stored. Replacing the permanent layer also resets the session to it.
#[utoipa::path(
    put, path = "/my-rules/dynamic", tag = "rules",
    security(("bearer_auth" = ["rules:write"])),
    params(ProfileQuery),
    request_body = PutDynamicRules,
    responses(
        (status = 200, description = "What was stored and the layers after the change", body = PutDynamicRulesResult),
        (status = 413, description = "The text is too large"),
    )
)]
pub async fn put_dynamic(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
    ApiJson(req): ApiJson<PutDynamicRules>,
) -> ApiResult<(Extension<AuditTarget>, Json<PutDynamicRulesResult>)> {
    let (st, id, layer) = (state.clone(), profile.id, req.layer);
    let (rep, l) = blocking(move || {
        let (rules, rep) = DynRules::parse(&req.text)?;
        let sw = st.profiles.switches();
        match layer {
            DynLayer::Permanent => sw.dynamic_set_permanent(id, rules)?,
            DynLayer::Session => sw.dynamic_edit(id, |s| {
                *s = rules;
                Ok(())
            })?,
        }
        Ok((rep, sw.dynamic(id)?))
    })
    .await?;
    info!(
        "Dynamic rules ({layer:?}) replaced in profile {} by {} ({} stored, {} skipped)",
        profile.id, p.username, rep.applied, rep.skipped_count
    );
    Ok((
        Extension(AuditTarget(format!("dynamic rules ({layer:?})"))),
        Json(PutDynamicRulesResult {
            applied: rep.applied,
            skipped_count: rep.skipped_count,
            skipped: rep
                .skipped
                .into_iter()
                .map(|s| SkippedRule {
                    line: s.line,
                    text: s.text,
                    reason: s.reason,
                })
                .collect(),
            rules: rules_dto(&l),
        }),
    ))
}

/// Make the session rules permanent (what the extension's padlock does).
#[utoipa::path(
    post, path = "/my-rules/dynamic/commit", tag = "rules",
    security(("bearer_auth" = ["rules:write"])),
    params(ProfileQuery),
    responses((status = 200, description = "The layers after the commit", body = DynamicRules))
)]
pub async fn commit_dynamic(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
) -> ApiResult<(Extension<AuditTarget>, Json<DynamicRules>)> {
    let l = commit(&state, profile.id).await?;
    info!(
        "Dynamic rules committed in profile {} by {}",
        profile.id, p.username
    );
    Ok((
        Extension(AuditTarget("dynamic rules commit".into())),
        Json(rules_dto(&l)),
    ))
}

/// Throw the session edits away: the permanent rules apply again.
#[utoipa::path(
    post, path = "/my-rules/dynamic/revert", tag = "rules",
    security(("bearer_auth" = ["rules:write"])),
    params(ProfileQuery),
    responses((status = 200, description = "The layers after the revert", body = DynamicRules))
)]
pub async fn revert_dynamic(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
) -> ApiResult<(Extension<AuditTarget>, Json<DynamicRules>)> {
    let l = revert(&state, profile.id).await?;
    info!(
        "Dynamic rules reverted in profile {} by {}",
        profile.id, p.username
    );
    Ok((
        Extension(AuditTarget("dynamic rules revert".into())),
        Json(rules_dto(&l)),
    ))
}

async fn commit(state: &Arc<AppState>, id: u64) -> ApiResult<Layers> {
    let st = state.clone();
    blocking(move || {
        let sw = st.profiles.switches();
        sw.dynamic_commit(id)?;
        Ok(sw.dynamic(id)?)
    })
    .await
}

async fn revert(state: &Arc<AppState>, id: u64) -> ApiResult<Layers> {
    let st = state.clone();
    blocking(move || {
        let sw = st.profiles.switches();
        sw.dynamic_revert(id)?;
        Ok(sw.dynamic(id)?)
    })
    .await
}

// --- the extension's matrix ------------------------------------------------------------------

/// The rows of the type cells, in the popup's order (the first is the "all" row).
const TYPE_ROWS: [&str; 7] = [
    "*",
    "3p",
    "image",
    "3p-script",
    "3p-frame",
    "inline-script",
    "1p-script",
];

/// Most host rows one matrix lists.
const MAX_HOST_ROWS: usize = 300;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MatrixQuery {
    /// The page's site (its host name, lowercase punycode): the local column.
    pub site: String,
    /// Comma-separated destination hosts the page has seen: the host rows.
    pub hosts: Option<String>,
}

fn site_of(raw: &str) -> ApiResult<String> {
    let h = normalize_host(raw)?;
    if h == "*" || h == sw::INERT_HOST {
        return Err(ApiError::ValidationError("site must be a host name".into()));
    }
    Ok(h)
}

fn host_list<'a>(it: impl Iterator<Item = &'a str>) -> ApiResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for h in it.map(str::trim).filter(|h| !h.is_empty()) {
        let h = normalize_host(h)?;
        if h != "*" && !out.contains(&h) {
            out.push(h);
        }
        if out.len() > MAX_HOST_ROWS {
            return Err(ApiError::ValidationError(format!(
                "at most {MAX_HOST_ROWS} hosts"
            )));
        }
    }
    Ok(out)
}

fn cell_of(
    rules: &DynRules,
    table: Option<&common::dynamic::DynTable>,
    src: &str,
    dst: &str,
    ty: &str,
) -> MatrixCell {
    let hit = table.and_then(|t| t.evaluate(src, dst, ty));
    MatrixCell {
        own: rules.cell(src, dst, ty).map(dto),
        effective: hit.as_ref().map(|h| dto(h.action)),
        from: hit.map(|h| h.src.to_string()),
    }
}

fn matrix_of(l: &Layers, site: &str, hosts: &[String]) -> ExtMatrix {
    let table = l.session.compile();
    let t = table.as_ref();
    let row = |host: &str, ty: &str| MatrixRow {
        host: host.to_string(),
        ty: ty.to_string(),
        global: cell_of(&l.session, t, "*", host, ty),
        local: cell_of(&l.session, t, site, host, ty),
    };
    let mut rows: Vec<MatrixRow> = TYPE_ROWS.iter().map(|ty| row("*", ty)).collect();
    rows.extend(hosts.iter().map(|h| row(h, "*")));
    ExtMatrix {
        site: site.to_string(),
        dirty: l.dirty(),
        rows,
    }
}

async fn read_matrix(
    state: &Arc<AppState>,
    id: u64,
    site: String,
    hosts: Vec<String>,
) -> ApiResult<ExtMatrix> {
    let st = state.clone();
    blocking(move || {
        Ok(matrix_of(
            &st.profiles.switches().dynamic(id)?,
            &site,
            &hosts,
        ))
    })
    .await
}

/// The page's matrix: the rows of every type and of the hosts the page has seen, each with the
/// rule set at the cell and the rule in force, for the global column (every site) and the local
/// one (this site). Reads the session layer.
#[utoipa::path(
    get, path = "/ext/matrix", tag = "ext",
    security(("bearer_auth" = ["rules:ext"]), ("bearer_auth" = ["rules:read"])),
    params(ProfileQuery, MatrixQuery),
    responses(
        (status = 200, description = "The matrix", body = ExtMatrix),
        (status = 400, description = "Not a host name"),
    )
)]
pub async fn get_matrix(
    State(state): State<Arc<AppState>>,
    profile: ProfileParam,
    Query(q): Query<MatrixQuery>,
) -> ApiResult<Json<ExtMatrix>> {
    let site = site_of(&q.site)?;
    let hosts = host_list(q.hosts.as_deref().unwrap_or("").split(','))?;
    Ok(Json(read_matrix(&state, profile.id, site, hosts).await?))
}

/// Set or clear one cell of the matrix in the session layer: live at once, not yet permanent
/// (commit it with `POST /ext/matrix/commit`). The column is `*` or the page's site.
#[utoipa::path(
    put, path = "/ext/matrix", tag = "ext",
    security(("bearer_auth" = ["rules:ext"]), ("bearer_auth" = ["rules:write"])),
    params(ProfileQuery),
    request_body = SetMatrixCell,
    responses(
        (status = 200, description = "The matrix after the change", body = ExtMatrix),
        (status = 400, description = "Not a valid cell"),
    )
)]
pub async fn put_matrix(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
    ApiJson(req): ApiJson<SetMatrixCell>,
) -> ApiResult<(Extension<AuditTarget>, Json<ExtMatrix>)> {
    let site = site_of(&req.site)?;
    let hosts = host_list(req.hosts.iter().map(String::as_str))?;
    let src = if req.src == "*" {
        "*".to_string()
    } else {
        let s = site_of(&req.src)?;
        if s != site {
            return Err(ApiError::ValidationError(
                "the column must be * or the page's site".into(),
            ));
        }
        s
    };
    let dst = normalize_host(&req.dst)?;
    let ty = req.ty.as_str();
    if !common::dynamic::TYPES.iter().any(|(n, _)| *n == ty) {
        return Err(ApiError::ValidationError(format!("unknown type '{ty}'")));
    }
    if dst != "*" && ty != "*" {
        return Err(ApiError::ValidationError(
            "a host row takes the type *".into(),
        ));
    }
    if dst != "*" && bad_host(&dst) {
        return Err(ApiError::ValidationError("not a host name".into()));
    }
    let action = req.action.map(from_dto);
    let (st, id, ty_s, src_s, dst_s) = (
        state.clone(),
        profile.id,
        req.ty.clone(),
        src.clone(),
        dst.clone(),
    );
    let m = blocking(move || {
        let sw = st.profiles.switches();
        sw.dynamic_edit(id, |r| {
            r.set_cell(&src_s, &dst_s, &ty_s, action);
            Ok(())
        })?;
        Ok(matrix_of(&sw.dynamic(id)?, &site, &hosts))
    })
    .await?;
    let what = action.map_or("clear", Action::name);
    info!(
        "Matrix cell {src} {dst} {} {what} in profile {} by {}",
        req.ty, profile.id, p.username
    );
    Ok((
        Extension(AuditTarget(format!("{src} {dst} {} {what}", req.ty))),
        Json(m),
    ))
}

/// Make the session rules permanent (the padlock).
#[utoipa::path(
    post, path = "/ext/matrix/commit", tag = "ext",
    security(("bearer_auth" = ["rules:ext"]), ("bearer_auth" = ["rules:write"])),
    params(ProfileQuery, MatrixQuery),
    responses((status = 200, description = "The matrix after the commit", body = ExtMatrix))
)]
pub async fn commit_matrix(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
    Query(q): Query<MatrixQuery>,
) -> ApiResult<(Extension<AuditTarget>, Json<ExtMatrix>)> {
    let site = site_of(&q.site)?;
    let hosts = host_list(q.hosts.as_deref().unwrap_or("").split(','))?;
    commit(&state, profile.id).await?;
    info!(
        "Matrix committed in profile {} by {}",
        profile.id, p.username
    );
    Ok((
        Extension(AuditTarget("dynamic rules commit".into())),
        Json(read_matrix(&state, profile.id, site, hosts).await?),
    ))
}

/// Throw the session edits away.
#[utoipa::path(
    post, path = "/ext/matrix/revert", tag = "ext",
    security(("bearer_auth" = ["rules:ext"]), ("bearer_auth" = ["rules:write"])),
    params(ProfileQuery, MatrixQuery),
    responses((status = 200, description = "The matrix after the revert", body = ExtMatrix))
)]
pub async fn revert_matrix(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
    Query(q): Query<MatrixQuery>,
) -> ApiResult<(Extension<AuditTarget>, Json<ExtMatrix>)> {
    let site = site_of(&q.site)?;
    let hosts = host_list(q.hosts.as_deref().unwrap_or("").split(','))?;
    revert(&state, profile.id).await?;
    info!(
        "Matrix reverted in profile {} by {}",
        profile.id, p.username
    );
    Ok((
        Extension(AuditTarget("dynamic rules revert".into())),
        Json(read_matrix(&state, profile.id, site, hosts).await?),
    ))
}
