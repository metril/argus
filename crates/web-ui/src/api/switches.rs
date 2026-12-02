//! Per-site switches ("My rules" switches) API calls. The paths are scoped to the profile chosen
//! in the navbar by [`super::client::scope_to_profile`].

use super::client::{ApiClient, ApiError};
use super::policy::enc;
use api_types::{MyRulesSettings, SetSiteSwitch, SiteSwitches, SwitchKind, SwitchTable};

/// uBlock Origin's name of a switch, as the API takes it in a path.
pub fn kind_name(k: SwitchKind) -> &'static str {
    match k {
        SwitchKind::NoPopups => "no-popups",
        SwitchKind::NoCosmeticFiltering => "no-cosmetic-filtering",
        SwitchKind::NoRemoteFonts => "no-remote-fonts",
        SwitchKind::NoLargeMedia => "no-large-media",
        SwitchKind::NoCspReports => "no-csp-reports",
        SwitchKind::NoScripting => "no-scripting",
    }
}

fn path(host: &str, switch: SwitchKind) -> String {
    format!(
        "/my-rules/switches/site/{}/{}",
        enc(host),
        kind_name(switch)
    )
}

/// A client pinned to `profile`: every call of one action must use the profile it started on.
fn client(profile: &str) -> ApiClient {
    ApiClient::for_profile(profile)
}

/// Every switch entry of `profile`.
pub async fn get_switch_table(profile: &str) -> Result<SwitchTable, ApiError> {
    client(profile).get("/my-rules/switches").await
}

/// The six switches in force for one site of `profile`.
pub async fn get_site_switches(profile: &str, host: &str) -> Result<SiteSwitches, ApiError> {
    client(profile)
        .get(&format!("/my-rules/switches/site/{}", enc(host)))
        .await
}

/// Turn a switch on or off at `host` in `profile`.
pub async fn put_site_switch(
    profile: &str,
    host: &str,
    switch: SwitchKind,
    on: bool,
) -> Result<SiteSwitches, ApiError> {
    client(profile)
        .put(&path(host, switch), &SetSiteSwitch { on })
        .await
}

/// Remove the entry at `host` in `profile`, so the site inherits again.
pub async fn delete_site_switch(
    profile: &str,
    host: &str,
    switch: SwitchKind,
) -> Result<SiteSwitches, ApiError> {
    client(profile).delete(&path(host, switch)).await
}

/// What "large media" means for `profile` (KiB).
pub async fn put_large_media_kib(profile: &str, kib: u32) -> Result<MyRulesSettings, ApiError> {
    client(profile)
        .put(
            "/my-rules/settings",
            &MyRulesSettings {
                large_media_kib: kib,
            },
        )
        .await
}

/// Both layers of `profile`'s dynamic filtering and URL rules.
pub async fn get_dynamic(profile: &str) -> Result<api_types::DynamicRules, ApiError> {
    client(profile).get("/my-rules/dynamic").await
}

/// Replace one layer of `profile`'s dynamic rules with `text`.
pub async fn put_dynamic(
    profile: &str,
    layer: api_types::DynLayer,
    text: &str,
) -> Result<api_types::PutDynamicRulesResult, ApiError> {
    client(profile)
        .put(
            "/my-rules/dynamic",
            &api_types::PutDynamicRules {
                layer,
                text: text.to_string(),
            },
        )
        .await
}

/// Make the session rules of `profile` permanent.
pub async fn commit_dynamic(profile: &str) -> Result<api_types::DynamicRules, ApiError> {
    client(profile).post("/my-rules/dynamic/commit", &()).await
}

/// Drop the session edits of `profile`.
pub async fn revert_dynamic(profile: &str) -> Result<api_types::DynamicRules, ApiError> {
    client(profile).post("/my-rules/dynamic/revert", &()).await
}

/// The profile's whole My rules text (switches, then dynamic and URL rules).
pub async fn get_my_rules_text(profile: &str) -> Result<api_types::MyRulesText, ApiError> {
    client(profile).get("/my-rules/text").await
}

/// Import My rules text into `profile`, merging or replacing.
pub async fn import_my_rules(
    profile: &str,
    text: &str,
    mode: api_types::ImportMode,
) -> Result<api_types::ImportMyRulesResult, ApiError> {
    client(profile)
        .put(
            "/my-rules/text",
            &api_types::ImportMyRules {
                text: text.to_string(),
                mode,
                // The page's text is the whole My rules text, dynamic lines included.
                scope: api_types::ImportScope::All,
            },
        )
        .await
}
