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

impl ApiClient {
    /// Every switch entry of the profile.
    pub async fn get_switch_table(&self) -> Result<SwitchTable, ApiError> {
        self.get("/my-rules/switches").await
    }

    /// The six switches in force for one site.
    pub async fn get_site_switches(&self, host: &str) -> Result<SiteSwitches, ApiError> {
        self.get(&format!("/my-rules/switches/site/{}", enc(host)))
            .await
    }

    /// Turn a switch on or off at `host`.
    pub async fn put_site_switch(
        &self,
        host: &str,
        switch: SwitchKind,
        on: bool,
    ) -> Result<SiteSwitches, ApiError> {
        self.put(&path(host, switch), &SetSiteSwitch { on }).await
    }

    /// Remove the entry at `host`, so the site inherits again.
    pub async fn delete_site_switch(
        &self,
        host: &str,
        switch: SwitchKind,
    ) -> Result<SiteSwitches, ApiError> {
        self.delete(&path(host, switch)).await
    }

    /// What "large media" means for the profile (KiB).
    pub async fn put_large_media_kib(&self, kib: u32) -> Result<MyRulesSettings, ApiError> {
        self.put(
            "/my-rules/settings",
            &MyRulesSettings {
                large_media_kib: kib,
            },
        )
        .await
    }
}
