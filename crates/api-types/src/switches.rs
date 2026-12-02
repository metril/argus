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

/// What an import replaces besides the switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum ImportScope {
    /// The switches only; the dynamic rules (both layers) are left as they are, and the text's
    /// own dynamic lines are merged in. What clients that predate dynamic filtering mean.
    #[default]
    Switches,
    /// The whole My rules text: a `replace` replaces the permanent and the session dynamic
    /// layers too.
    All,
}

/// Switch text to import (at most 256 KiB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct ImportMyRules {
    pub text: String,
    #[serde(default)]
    pub mode: ImportMode,
    /// What a `replace` replaces (default `switches`: the dynamic rules stay).
    #[serde(default)]
    pub scope: ImportScope,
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
    /// Switch, dynamic filtering and URL rule lines stored.
    pub applied: usize,
    /// Lines not stored: unsupported switches, bad hosts, lines that are no rule (at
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

/// What a dynamic filtering or URL rule does (uBlock Origin's `block`, `allow`, `noop`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum DynAction {
    Block,
    Allow,
    /// Static filtering decides; less specific rules are not consulted.
    Noop,
}

/// Which layer of the dynamic rules a request reads or writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum DynLayer {
    /// What requests are judged by: the permanent rules plus the edits not yet committed.
    #[default]
    Session,
    /// What is stored (and what the My rules export holds).
    Permanent,
}

/// The two layers of a profile's dynamic filtering and URL rules, as uBO text (`src des type
/// action`, `src url type action`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct DynamicRules {
    pub permanent: String,
    pub session: String,
    /// The session differs from the permanent rules: there is something to commit or revert.
    pub dirty: bool,
}

/// Replace one layer of the dynamic rules with text (at most 256 KiB, 50000 rules). Replacing
/// the permanent layer makes the session the same; replacing the session leaves the permanent
/// rules alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct PutDynamicRules {
    #[serde(default)]
    pub layer: DynLayer,
    pub text: String,
}

/// What a dynamic rules replacement did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct PutDynamicRulesResult {
    /// Rules stored.
    pub applied: usize,
    /// Lines that are not dynamic rules (at most 100 listed).
    pub skipped: Vec<SkippedRule>,
    /// Exact number of lines not stored.
    pub skipped_count: usize,
    pub rules: DynamicRules,
}

/// One cell of the extension's matrix: the rule set at exactly this cell and the one in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct MatrixCell {
    /// The action set at exactly this cell; absent when the cell has no rule of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own: Option<DynAction>,
    /// What the walk of this column's source finds for the row (an inherited rule included).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective: Option<DynAction>,
    /// The source scope (`*` or a host) of the rule that gives `effective`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

/// One row of the matrix: a destination host (type `*`), or a type row (destination `*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct MatrixRow {
    /// The destination: a host, or `*` for the type rows.
    pub host: String,
    /// `*` for a host row; `3p`, `image`, `3p-script`, `3p-frame`, `inline-script` or
    /// `1p-script` for a type row, and `*` with host `*` for the "all" row.
    #[serde(rename = "type")]
    pub ty: String,
    /// Column of the rules for every site (source `*`).
    pub global: MatrixCell,
    /// Column of the rules for this site.
    pub local: MatrixCell,
}

/// The matrix of one site: the rows of the types and of the hosts the page has seen, with the
/// global and local columns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct ExtMatrix {
    pub site: String,
    /// The session has edits that are not committed.
    pub dirty: bool,
    pub rows: Vec<MatrixRow>,
}

/// Set or clear one matrix cell in the session layer (live at once, not yet stored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "server", derive(utoipa::ToSchema))]
pub struct SetMatrixCell {
    pub site: String,
    /// Hosts of the rows to return (see `GET /ext/matrix`).
    #[serde(default)]
    pub hosts: Vec<String>,
    /// The column: `*` (every site) or the site itself.
    pub src: String,
    /// The row's destination: a host or `*`.
    pub dst: String,
    /// The row's type; a host row takes `*`.
    #[serde(rename = "type")]
    pub ty: String,
    /// The new action; absent clears the cell.
    #[serde(default)]
    pub action: Option<DynAction>,
}
