//! Per-site switches ("My rules"): uBlock Origin's `no-popups`, `no-cosmetic-filtering`,
//! `no-remote-fonts`, `no-large-media`, `no-csp-reports` and `no-scripting`, per profile.
//!
//! A flip is one small write in its own table and is live on the next request; no engine is
//! rebuilt. The browser extension flips one site's switch with `rules:site`; reading or
//! replacing the whole text needs `rules:read` / `rules:write`. Every write is audited by the
//! audit middleware (route, site, token) like the site exceptions.

use std::sync::Arc;

use api_types::{
    ImportMyRules, ImportMyRulesResult, MyRulesSettings, MyRulesText, SetSiteSwitch, SiteSwitches,
    SkippedRule, SwitchKind, SwitchState,
};
use axum::{extract::State, Extension, Json};
use common::switches::{self as sw, Settings, Switch};
use serde::Deserialize;
use tracing::info;
use utoipa::IntoParams;

use crate::auth::authz::Principal;
use crate::auth::profile::{ProfileParam, ProfileQuery};
use crate::error::{ApiError, ApiJson, ApiPath, ApiQuery, ApiResult};
use crate::state::{blocking, AppState};

/// Largest request body of the text endpoint (the text itself is capped at
/// [`sw::MAX_TEXT_BYTES`]; the rest is JSON framing).
pub const MAX_BODY_BYTES: usize = sw::MAX_TEXT_BYTES * 2 + 1024;

fn to_switch(k: SwitchKind) -> Switch {
    match k {
        SwitchKind::NoPopups => Switch::Popups,
        SwitchKind::NoCosmeticFiltering => Switch::Cosmetic,
        SwitchKind::NoRemoteFonts => Switch::RemoteFonts,
        SwitchKind::NoLargeMedia => Switch::LargeMedia,
        SwitchKind::NoCspReports => Switch::CspReports,
        SwitchKind::NoScripting => Switch::Scripting,
    }
}

fn to_kind(s: Switch) -> SwitchKind {
    match s {
        Switch::Popups => SwitchKind::NoPopups,
        Switch::Cosmetic => SwitchKind::NoCosmeticFiltering,
        Switch::RemoteFonts => SwitchKind::NoRemoteFonts,
        Switch::LargeMedia => SwitchKind::NoLargeMedia,
        Switch::CspReports => SwitchKind::NoCspReports,
        Switch::Scripting => SwitchKind::NoScripting,
    }
}

/// The site a path names, normalised; the reserved inert scope is refused.
fn site_of(raw: &str) -> ApiResult<String> {
    let host = sw::normalize_host(raw)?;
    if host == sw::INERT_HOST {
        return Err(ApiError::ValidationError(format!(
            "'{}' is reserved",
            sw::INERT_HOST
        )));
    }
    Ok(host)
}

fn site_state(settings: &Settings, host: &str) -> SiteSwitches {
    SiteSwitches {
        site: host.to_string(),
        switches: Switch::ALL
            .iter()
            .map(|&s| {
                let e = settings.rules.resolve(host, s);
                SwitchState {
                    switch: to_kind(s),
                    on: e.on,
                    explicit: settings.rules.get(host, s),
                    source: e.from,
                }
            })
            .collect(),
    }
}

async fn read_site(state: &Arc<AppState>, id: u64, host: String) -> ApiResult<SiteSwitches> {
    let st = state.clone();
    blocking(move || Ok(site_state(&st.profiles.switches().get(id)?, &host))).await
}

/// The six switches in force for one site: the effective state, the entry set at exactly this
/// site, and which parent (or `*`) decides it. Readable with `rules:site`, so the browser
/// extension needs no access to the rest of the rules.
#[utoipa::path(
    get, path = "/my-rules/switches/site/{host}", tag = "rules",
    security(("bearer_auth" = ["rules:site"]), ("bearer_auth" = ["rules:write"]), ("bearer_auth" = ["rules:read"])),
    params(ProfileQuery, ("host" = String, Path, description = "Host name; lowercased, IDNs converted to punycode")),
    responses(
        (status = 200, description = "Switches of the site", body = SiteSwitches),
        (status = 400, description = "Not a plain host name"),
    )
)]
pub async fn get_site_switches(
    State(state): State<Arc<AppState>>,
    profile: ProfileParam,
    ApiPath(host): ApiPath<String>,
) -> ApiResult<Json<SiteSwitches>> {
    let host = site_of(&host)?;
    Ok(Json(read_site(&state, profile.id, host).await?))
}

/// Turn one switch on or off for a site (the site then sets it, whatever its parents say). The
/// change is live at once. `*` as the host sets it for every site.
#[utoipa::path(
    put, path = "/my-rules/switches/site/{host}", tag = "rules",
    security(("bearer_auth" = ["rules:site"]), ("bearer_auth" = ["rules:write"])),
    params(ProfileQuery, ("host" = String, Path, description = "Host name; lowercased, IDNs converted to punycode")),
    request_body = SetSiteSwitch,
    responses(
        (status = 200, description = "Switches of the site after the change", body = SiteSwitches),
        (status = 400, description = "Not a plain host name"),
        (status = 413, description = "Too many sites"),
    )
)]
pub async fn put_site_switch(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
    ApiPath(host): ApiPath<String>,
    ApiJson(req): ApiJson<SetSiteSwitch>,
) -> ApiResult<Json<SiteSwitches>> {
    let host = site_of(&host)?;
    change_site(
        &state,
        &p,
        &profile,
        host,
        to_switch(req.switch),
        Some(req.on),
    )
    .await
}

/// `?switch=`: which switch to put back to inheriting.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SwitchQuery {
    /// `no-popups`, `no-cosmetic-filtering`, `no-remote-fonts`, `no-large-media`,
    /// `no-csp-reports` or `no-scripting`.
    pub switch: SwitchKind,
}

/// Remove the site's own entry for one switch, so it inherits again from its parent domains or
/// `*`. The change is live at once.
#[utoipa::path(
    delete, path = "/my-rules/switches/site/{host}", tag = "rules",
    security(("bearer_auth" = ["rules:site"]), ("bearer_auth" = ["rules:write"])),
    params(ProfileQuery, SwitchQuery, ("host" = String, Path, description = "Host name; lowercased, IDNs converted to punycode")),
    responses(
        (status = 200, description = "Switches of the site after the change", body = SiteSwitches),
        (status = 400, description = "Not a plain host name"),
    )
)]
pub async fn delete_site_switch(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
    ApiPath(host): ApiPath<String>,
    ApiQuery(q): ApiQuery<SwitchQuery>,
) -> ApiResult<Json<SiteSwitches>> {
    let host = site_of(&host)?;
    change_site(&state, &p, &profile, host, to_switch(q.switch), None).await
}

async fn change_site(
    state: &Arc<AppState>,
    p: &Principal,
    profile: &ProfileParam,
    host: String,
    switch: Switch,
    to: Option<bool>,
) -> ApiResult<Json<SiteSwitches>> {
    let (st, id, h) = (state.clone(), profile.id, host.clone());
    let out = blocking(move || {
        let sw = st.profiles.switches();
        sw.set_site(id, &h, switch, to)?;
        Ok(site_state(&sw.get(id)?, &h))
    })
    .await?;
    info!(
        "{} {} for {host} in profile {} by {}",
        switch.name(),
        match to {
            Some(true) => "turned on",
            Some(false) => "turned off",
            None => "back to inherited",
        },
        profile.id,
        p.username
    );
    Ok(Json(out))
}

/// The profile's switches as uBlock Origin "My rules" text (`name: host true|false`, sorted).
#[utoipa::path(
    get, path = "/my-rules/text", tag = "rules",
    security(("bearer_auth" = ["rules:read"])),
    params(ProfileQuery),
    responses((status = 200, description = "Switch text", body = MyRulesText))
)]
pub async fn get_my_rules_text(
    State(state): State<Arc<AppState>>,
    profile: ProfileParam,
) -> ApiResult<Json<MyRulesText>> {
    let (st, id) = (state.clone(), profile.id);
    let text = blocking(move || Ok(st.profiles.switches().get(id)?.rules.to_text())).await?;
    Ok(Json(MyRulesText { text }))
}

/// Import uBlock Origin "My rules" text (at most 256 KiB, 4096 sites): merge it into the
/// switches or replace them. Dynamic filtering lines, URL rules and unsupported switches are
/// reported as skipped and not stored; `behind-the-scene` lines are kept and never apply.
#[utoipa::path(
    put, path = "/my-rules/text", tag = "rules",
    security(("bearer_auth" = ["rules:write"])),
    params(ProfileQuery),
    request_body = ImportMyRules,
    responses(
        (status = 200, description = "What was stored and what was skipped", body = ImportMyRulesResult),
        (status = 413, description = "The text is too large"),
    )
)]
pub async fn put_my_rules_text(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
    ApiJson(req): ApiJson<ImportMyRules>,
) -> ApiResult<Json<ImportMyRulesResult>> {
    let mode = match req.mode {
        api_types::ImportMode::Merge => sw::ImportMode::Merge,
        api_types::ImportMode::Replace => sw::ImportMode::Replace,
    };
    let (st, id) = (state.clone(), profile.id);
    let rep = blocking(move || Ok(st.profiles.switches().import(id, &req.text, mode)?)).await?;
    info!(
        "My rules imported ({} stored, {} skipped, {:?}) into profile {} by {}",
        rep.applied, rep.skipped_count, mode, profile.id, p.username
    );
    Ok(Json(ImportMyRulesResult {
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
    }))
}

/// Settings of the profile's switches.
#[utoipa::path(
    get, path = "/my-rules/settings", tag = "rules",
    security(("bearer_auth" = ["rules:read"])),
    params(ProfileQuery),
    responses((status = 200, description = "Settings", body = MyRulesSettings))
)]
pub async fn get_my_rules_settings(
    State(state): State<Arc<AppState>>,
    profile: ProfileParam,
) -> ApiResult<Json<MyRulesSettings>> {
    let (st, id) = (state.clone(), profile.id);
    let s = blocking(move || Ok(st.profiles.switches().get(id)?)).await?;
    Ok(Json(MyRulesSettings {
        large_media_kib: s.large_media_kib,
    }))
}

/// Set what "large media" means for the profile (KiB; 0 holds back every image and media
/// element). The setting is stored; holding large media back is not enforced yet.
#[utoipa::path(
    put, path = "/my-rules/settings", tag = "rules",
    security(("bearer_auth" = ["rules:write"])),
    params(ProfileQuery),
    request_body = MyRulesSettings,
    responses(
        (status = 200, description = "Settings after the change", body = MyRulesSettings),
        (status = 400, description = "Threshold out of range"),
    )
)]
pub async fn put_my_rules_settings(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
    ApiJson(req): ApiJson<MyRulesSettings>,
) -> ApiResult<Json<MyRulesSettings>> {
    let (st, id, kib) = (state.clone(), profile.id, req.large_media_kib);
    blocking(move || Ok(st.profiles.switches().set_large_media_kib(id, kib)?)).await?;
    info!(
        "Large media threshold set to {kib} KiB in profile {} by {}",
        profile.id, p.username
    );
    Ok(Json(req))
}
