//! Per-site switches DTOs (`/api/v1/my-rules/...`): uBlock Origin's `no-popups`,
//! `no-cosmetic-filtering`, `no-remote-fonts`, `no-large-media`, `no-csp-reports` and
//! `no-scripting`, set for one site or for every site (`*`), per profile.

use serde::{Deserialize, Serialize};

/// A per-site switch, named as in uBlock Origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub enum SwitchKind {
    #[serde(rename = "no-popups")]
    NoPopups,
    #[serde(rename = "no-cosmetic-filtering")]
    NoCosmeticFiltering,
    #[serde(rename = "no-remote-fonts")]
    NoRemoteFonts,
    #[serde(rename = "no-large-media")]
    NoLargeMedia,
    #[serde(rename = "no-csp-reports")]
    NoCspReports,
    #[serde(rename = "no-scripting")]
    NoScripting,
}

/// Where the state of one switch on a site comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct SwitchState {
    pub switch: SwitchKind,
    /// The state in force for the site: the most specific entry wins, an explicit `false`
    /// beats an inherited `true`, and a switch nothing sets is off.
    pub on: bool,
    /// The entry set at exactly this site; absent when the site inherits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit: Option<bool>,
    /// The host (a parent domain, or `*` for every site) whose entry decides `on`; absent when
    /// nothing sets the switch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Why the switch does nothing at the moment, when it cannot: `no-popups` while Settings
    /// has "Close pop-ups" off. Absent when the switch works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inert: Option<String>,
}

/// The six switches in force for one site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct SiteSwitches {
    /// The site, as stored: lowercase, IDNs as punycode.
    pub site: String,
    pub switches: Vec<SwitchState>,
}

/// One stored switch entry: `switch` is `on` or off at exactly `host`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct SwitchEntry {
    /// A host, a parent domain, an IPv4 prefix or `*` (every site), as stored.
    pub host: String,
    pub switch: SwitchKind,
    pub on: bool,
}

/// Every switch entry of a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct SwitchTable {
    /// Sorted: `*` first, then by host, then in uBlock Origin's switch order. The reserved
    /// `behind-the-scene` scope (kept from an import, never applied) is not listed.
    pub entries: Vec<SwitchEntry>,
    /// What "large media" means, in KiB (see [`MyRulesSettings`]).
    pub large_media_kib: u32,
    /// How many sites (hosts with at least one entry) a profile may hold.
    pub max_sites: u32,
}

/// Turn the switch named in the path on or off for a site (the site then sets it, whatever its
/// parents say).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct SetSiteSwitch {
    pub on: bool,
}

/// The switch text of a profile, in uBlock Origin's "My rules" format (`name: host true|false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct MyRulesText {
    pub text: String,
}

/// How an import combines with the stored switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum ImportMode {
    /// Imported entries override stored ones for the same site and switch; the rest stays.
    #[default]
    Merge,
    /// The import replaces everything.
    Replace,
}

/// Switch text to import (at most 256 KiB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct ImportMyRules {
    pub text: String,
    #[serde(default)]
    pub mode: ImportMode,
}

/// A line the import did not store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct SkippedRule {
    /// 1-based line number.
    pub line: usize,
    pub text: String,
    pub reason: String,
}

/// What an import did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct ImportMyRulesResult {
    /// Switch lines stored.
    pub applied: usize,
    /// Lines not stored: dynamic filtering and URL rules, unsupported switches, bad hosts (at
    /// most 100 listed).
    pub skipped: Vec<SkippedRule>,
    /// Exact number of lines not stored.
    pub skipped_count: usize,
}

/// Settings of the switches of a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct MyRulesSettings {
    /// What "large media" means, in KiB: images and media at or above it are held back where
    /// `no-large-media` is on (0 holds back all of them). Default 50.
    pub large_media_kib: u32,
}
