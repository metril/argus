//! Per-site switches ("My rules"): uBlock Origin's `no-popups`, `no-cosmetic-filtering`,
//! `no-remote-fonts`, `no-large-media`, `no-csp-reports` and `no-scripting`, per profile.
//!
//! A flip is one small write in its own table and is live on the next request; no engine is
//! rebuilt. The browser extension flips one site's switch with `rules:site`; reading or
//! replacing the whole text needs `rules:read` / `rules:write`. Every write is audited by the
//! audit middleware (route, site, token) like the site exceptions.

use std::sync::Arc;

use api_types::{
    ImportMyRules, ImportMyRulesResult, MyRulesSettings, MyRulesText, Scope, SetSiteSwitch,
    SiteSwitches, SkippedRule, SwitchEntry, SwitchKind, SwitchState, SwitchTable,
};
use axum::{extract::State, Extension, Json};
use common::switches::{self as sw, Settings, Switch};
use tracing::info;

use crate::auth::authz::{AuditTarget, Principal};
use crate::auth::profile::{ProfileParam, ProfileQuery};
use crate::error::{ApiError, ApiJson, ApiPath, ApiResult};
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

fn site_state(settings: &Settings, host: &str, close_popups: bool) -> SiteSwitches {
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
                    inert: (s == Switch::Popups && !close_popups).then(|| {
                        "Close pop-ups is off in Settings, so this switch does nothing".to_string()
                    }),
                }
            })
            .collect(),
    }
}

async fn read_site(state: &Arc<AppState>, id: u64, host: String) -> ApiResult<SiteSwitches> {
    let st = state.clone();
    blocking(move || {
        Ok(site_state(
            &st.profiles.switches().get(id)?,
            &host,
            st.proxy_state.config.read().proxy.close_popups,
        ))
    })
    .await
}

/// Every switch entry of the profile, `*` first, then by host, then in uBlock Origin's switch
/// order, with the large-media threshold and the site limit. The dashboard lists and edits
/// these; reading them needs `rules:read`.
#[utoipa::path(
    get, path = "/my-rules/switches", tag = "rules",
    security(("bearer_auth" = ["rules:read"])),
    params(ProfileQuery),
    responses((status = 200, description = "The profile's switch entries", body = SwitchTable))
)]
pub async fn get_switch_table(
    State(state): State<Arc<AppState>>,
    profile: ProfileParam,
) -> ApiResult<Json<SwitchTable>> {
    let (st, id) = (state.clone(), profile.id);
    let s = blocking(move || Ok(st.profiles.switches().get(id)?)).await?;
    Ok(Json(table_of(&s)))
}

fn table_of(s: &Settings) -> SwitchTable {
    let mut entries: Vec<SwitchEntry> = s
        .rules
        .entries()
        .filter(|(h, _)| *h != sw::INERT_HOST)
        .flat_map(|(host, states)| {
            Switch::ALL.iter().zip(states).filter_map(move |(&sw, on)| {
                on.map(|on| SwitchEntry {
                    host: host.to_string(),
                    switch: to_kind(sw),
                    on,
                })
            })
        })
        .collect();
    // `*` first; the store iterates by host and `Switch::ALL` order already, so a stable sort
    // on "is not *" is all that is left.
    entries.sort_by_key(|e| e.host != "*");
    SwitchTable {
        entries,
        large_media_kib: s.large_media_kib,
        max_sites: sw::MAX_SITES as u32,
    }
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
/// change is live at once. With `rules:write` the host may also be `*` (every site), a parent
/// domain or any IPv4 prefix, as in uBlock Origin's "My rules"; with `rules:site` alone only a
/// real site: a full host name that is not a public suffix (`com`, `co.uk`), or a full IPv4
/// address. The audit entry names the site, the switch and its new state.
#[utoipa::path(
    put, path = "/my-rules/switches/site/{host}/{switch}", tag = "rules",
    security(("bearer_auth" = ["rules:site"]), ("bearer_auth" = ["rules:write"])),
    params(ProfileQuery,
        ("host" = String, Path, description = "Host name; lowercased, IDNs converted to punycode"),
        ("switch" = SwitchKind, Path, description = "The switch")),
    request_body = SetSiteSwitch,
    responses(
        (status = 200, description = "Switches of the site after the change", body = SiteSwitches),
        (status = 400, description = "Not a plain host name"),
        (status = 403, description = "The token may only change a real site, not `*`, a public suffix or an IPv4 prefix"),
        (status = 404, description = "No such profile"),
        (status = 413, description = "Too many sites"),
    )
)]
pub async fn put_site_switch(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
    ApiPath((host, switch)): ApiPath<(String, SwitchKind)>,
    ApiJson(req): ApiJson<SetSiteSwitch>,
) -> ApiResult<(Extension<AuditTarget>, Json<SiteSwitches>)> {
    let host = site_of(&host)?;
    change_site(&state, &p, &profile, host, to_switch(switch), Some(req.on)).await
}

/// Remove the site's own entry for one switch, so it inherits again from its parent domains or
/// `*`. The change is live at once. The same host rules as for `PUT` apply.
#[utoipa::path(
    delete, path = "/my-rules/switches/site/{host}/{switch}", tag = "rules",
    security(("bearer_auth" = ["rules:site"]), ("bearer_auth" = ["rules:write"])),
    params(ProfileQuery,
        ("host" = String, Path, description = "Host name; lowercased, IDNs converted to punycode"),
        ("switch" = SwitchKind, Path, description = "The switch")),
    responses(
        (status = 200, description = "Switches of the site after the change", body = SiteSwitches),
        (status = 400, description = "Not a plain host name"),
        (status = 403, description = "The token may only change a real site, not `*`, a public suffix or an IPv4 prefix"),
        (status = 404, description = "No such profile"),
    )
)]
pub async fn delete_site_switch(
    State(state): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    profile: ProfileParam,
    ApiPath((host, switch)): ApiPath<(String, SwitchKind)>,
) -> ApiResult<(Extension<AuditTarget>, Json<SiteSwitches>)> {
    let host = site_of(&host)?;
    change_site(&state, &p, &profile, host, to_switch(switch), None).await
}

/// A principal without `rules:write` may change a real site only: `*` would switch every site
/// of the profile, a public suffix, a bare label (an unknown TLD such as `lan`, `internal`,
/// `corp`) or an IPv4 prefix a whole registry or network. What is allowed: a registrable domain
/// or any subdomain of one, a full host name of at least two labels under a TLD the public
/// suffix list does not know (`router.lan`, `foo.internal`: a private site), `localhost`, and a
/// full IPv4 address.
fn require_real_site(p: &Principal, host: &str) -> ApiResult<()> {
    if p.has(Scope::RulesWrite) {
        return Ok(());
    }
    let numeric = host.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let why = if host == "*" {
        "every site"
    } else if numeric && host.parse::<std::net::Ipv4Addr>().is_err() {
        "an address prefix"
    } else if !numeric && list_service::site_exceptions::is_public_suffix(host) {
        "a public suffix"
    } else if !numeric && host != "localhost" && !host.contains('.') {
        "a whole top-level name"
    } else {
        return Ok(());
    };
    Err(ApiError::AuthorizationFailed(format!(
        "'{host}' covers {why}; changing it needs the rules:write scope"
    )))
}

async fn change_site(
    state: &Arc<AppState>,
    p: &Principal,
    profile: &ProfileParam,
    host: String,
    switch: Switch,
    to: Option<bool>,
) -> ApiResult<(Extension<AuditTarget>, Json<SiteSwitches>)> {
    require_real_site(p, &host)?;
    let (st, id, h) = (state.clone(), profile.id, host.clone());
    let out = blocking(move || {
        let sw = st.profiles.switches();
        sw.set_site(id, &h, switch, to)?;
        Ok(site_state(
            &sw.get(id)?,
            &h,
            st.proxy_state.config.read().proxy.close_popups,
        ))
    })
    .await?;
    let what = match to {
        Some(true) => "on",
        Some(false) => "off",
        None => "inherit",
    };
    info!(
        "{} set to {what} for {host} in profile {} by {}",
        switch.name(),
        profile.id,
        p.username
    );
    Ok((
        Extension(AuditTarget(format!("{host} {}={what}", switch.name()))),
        Json(out),
    ))
}

/// The profile's My rules as uBlock Origin text: the switches (`name: host true|false`), then the
/// permanent dynamic filtering rules (`src des type action`) and URL rules (`src url type action`).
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
    let text = blocking(move || Ok(st.profiles.switches().export_text(id)?)).await?;
    Ok(Json(MyRulesText { text }))
}

/// Import uBlock Origin "My rules" text (at most 256 KiB, 4096 sites): merge it into the
/// switches and dynamic rules or replace them (with `scope` `all`, the permanent and the session
/// dynamic layer both; the default scope `switches` leaves the dynamic rules alone).
/// Unsupported switches and lines that are no rule are reported as skipped and not stored;
/// `behind-the-scene` switch lines are kept and never apply.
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
    let scope = match req.scope {
        api_types::ImportScope::Switches => sw::ImportScope::Switches,
        api_types::ImportScope::All => sw::ImportScope::All,
    };
    let (st, id) = (state.clone(), profile.id);
    let rep = blocking(move || {
        Ok(st
            .profiles
            .switches()
            .import_scoped(id, &req.text, mode, scope)?)
    })
    .await?;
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
/// element).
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
