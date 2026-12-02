//! Per-site switches ("My rules"), after uBlock Origin's `hnswitches.js`.
//!
//! A switch is `name: host true|false`, with `*` for every site. For one host the most specific
//! entry wins (the host itself, then each parent domain, then `*`) and an explicit `false`
//! beats an inherited `true`. The text format is uBO's, so a "My rules" export imports as is:
//! `no-popups: example.com true`. Lines of other kinds (dynamic filtering, URL rules,
//! `no-strict-blocking`) are reported as skipped and never stored; `behind-the-scene` lines are
//! kept (so an export round-trips) but never apply to a page.
//!
//! [`SwitchStore`] persists one row per profile (id 0 included) in its own table, apart from the
//! profile record, so a flip never rebuilds an engine. Every write compiles the rules into a
//! [`SwitchTable`] and swaps it into the profile's [`SwitchCell`]; the proxy reads that cell on the
//! request path (one atomic load, `None` while the profile has no switch turned on).

use crate::db::{tables, Db, DbError};
use arc_swap::ArcSwapOption;
use parking_lot::Mutex;
use redb::{Durability, ReadableTable};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Longest host name (RFC 1035).
pub const MAX_HOST_LEN: usize = 253;
/// Most sites (and `*`) one profile can hold switches for.
pub const MAX_SITES: usize = 4096;
/// Largest switch text accepted, in bytes.
pub const MAX_TEXT_BYTES: usize = 256 * 1024;
/// Skipped lines listed in an import report (the count is exact).
pub const MAX_REPORTED_SKIPS: usize = 100;
/// uBO's default for "large media" (KiB).
pub const DEFAULT_LARGE_MEDIA_KIB: u32 = 50;
/// Largest "large media" threshold (KiB, 1 GiB).
pub const MAX_LARGE_MEDIA_KIB: u32 = 1 << 20;
/// uBO's synthetic scope for requests no page owns; its lines are kept and never applied.
pub const INERT_HOST: &str = "behind-the-scene";

/// A per-site switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Switch {
    Popups,
    Cosmetic,
    RemoteFonts,
    LargeMedia,
    CspReports,
    Scripting,
}

/// Bit of each switch in the masks [`SwitchTable::eval`] takes and returns.
pub mod bits {
    pub const POPUPS: u8 = 1;
    pub const COSMETIC: u8 = 2;
    pub const REMOTE_FONTS: u8 = 4;
    pub const LARGE_MEDIA: u8 = 8;
    pub const CSP_REPORTS: u8 = 16;
    pub const SCRIPTING: u8 = 32;
}

impl Switch {
    /// Every switch, in uBO's export order.
    pub const ALL: [Switch; 6] = [
        Switch::Popups,
        Switch::Cosmetic,
        Switch::RemoteFonts,
        Switch::LargeMedia,
        Switch::CspReports,
        Switch::Scripting,
    ];

    /// uBO's name of the switch.
    pub fn name(self) -> &'static str {
        match self {
            Switch::Popups => "no-popups",
            Switch::Cosmetic => "no-cosmetic-filtering",
            Switch::RemoteFonts => "no-remote-fonts",
            Switch::LargeMedia => "no-large-media",
            Switch::CspReports => "no-csp-reports",
            Switch::Scripting => "no-scripting",
        }
    }

    pub fn from_name(name: &str) -> Option<Switch> {
        Switch::ALL.into_iter().find(|s| s.name() == name)
    }

    fn index(self) -> u32 {
        Switch::ALL.iter().position(|s| *s == self).unwrap_or(0) as u32
    }

    /// The switch's bit in a mask.
    pub fn bit(self) -> u8 {
        1 << self.index()
    }
}

/// Why a switch change was refused.
#[derive(Debug, thiserror::Error)]
pub enum SwitchError {
    /// The input is not acceptable (bad host, state, threshold).
    #[error("{0}")]
    Invalid(String),
    /// The input exceeds a size limit.
    #[error("{0}")]
    TooLarge(String),
    /// The profile no longer exists (deleted while the change was on its way).
    #[error("profile not found")]
    NoProfile,
    #[error(transparent)]
    Db(#[from] DbError),
}

pub type Result<T> = std::result::Result<T, SwitchError>;

fn invalid<T>(m: impl Into<String>) -> Result<T> {
    Err(SwitchError::Invalid(m.into()))
}

/// A host name as the engine sees it: lowercase ASCII (IDNs as punycode), or `*`. Refuses ports,
/// paths, userinfo, brackets, spaces, empty labels and anything over 253 bytes.
pub fn normalize_host(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw == "*" {
        return Ok("*".into());
    }
    let raw = raw.strip_suffix('.').unwrap_or(raw);
    if raw.is_empty() {
        return invalid("host is empty");
    }
    // An IPv4 prefix scope (`192.168`, `10`): uBO broadens an address one number at a time.
    if is_ipv4_prefix(raw) {
        return Ok(raw.to_string());
    }
    // The Host parser would accept more (percent-encoding, bracketed IPv6) than a bare name.
    if raw.len() > MAX_HOST_LEN * 4
        || raw.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(
                    c,
                    '/' | '\\' | ':' | '?' | '#' | '@' | '[' | ']' | '%' | '*' | '"'
                )
        })
    {
        return invalid(format!(
            "'{}' is not a plain host name (no port, path or wildcard)",
            raw.chars().take(64).collect::<String>()
        ));
    }
    let host = match url::Host::parse(raw) {
        Ok(url::Host::Domain(d)) => d,
        Ok(url::Host::Ipv4(a)) => a.to_string(),
        _ => {
            return invalid(format!(
                "'{}' is not a valid host name",
                raw.chars().take(64).collect::<String>()
            ))
        }
    };
    if host.is_empty()
        || host.len() > MAX_HOST_LEN
        || host.split('.').any(|l| l.is_empty() || l.len() > 63)
    {
        return invalid("host name is too long or has an empty label");
    }
    Ok(host)
}

/// One to three decimal numbers up to 255 (`10`, `192.168`, `1.2.3`).
fn is_ipv4_prefix(s: &str) -> bool {
    let mut n = 0;
    for part in s.split('.') {
        n += 1;
        let ok = !part.is_empty()
            && part.len() <= 3
            && part.bytes().all(|b| b.is_ascii_digit())
            && part.parse::<u16>().is_ok_and(|v| v <= 255);
        if !ok {
            return false;
        }
    }
    n <= 3
}

const STATE_ON: u16 = 1;
const STATE_OFF: u16 = 2;

fn field(entry: u16, sw: Switch) -> Option<bool> {
    match (entry >> (2 * sw.index())) & 3 {
        STATE_ON => Some(true),
        STATE_OFF => Some(false),
        _ => None,
    }
}

fn with_field(entry: u16, sw: Switch, state: Option<bool>) -> u16 {
    let shift = 2 * sw.index();
    let v = match state {
        Some(true) => STATE_ON,
        Some(false) => STATE_OFF,
        None => 0,
    };
    (entry & !(3 << shift)) | (v << shift)
}

/// The hosts to consult for `host`, most specific first: the host, each parent domain (down to
/// the top-level label), then `*`. An IPv4 address broadens by dropping its last number
/// (`1.2.3.4`, `1.2.3`, `1.2`, `1`), as uBO's `toBroaderIPv4Address` does; an IPv6 address has no
/// parents. (`host_of` strips the brackets of an IPv6 literal, so it is recognised by its colons.)
struct Scopes<'a> {
    next: Option<&'a str>,
    star: bool,
    v4: bool,
    v6: bool,
}

impl<'a> Scopes<'a> {
    fn new(host: &'a str) -> Self {
        let v4 = host.as_bytes().last().is_some_and(u8::is_ascii_digit)
            && host.parse::<std::net::Ipv4Addr>().is_ok();
        Scopes {
            next: (!host.is_empty()).then_some(host),
            star: !host.is_empty() && host != "*",
            v4,
            v6: host.contains(':'),
        }
    }
}

impl<'a> Iterator for Scopes<'a> {
    type Item = &'a str;
    fn next(&mut self) -> Option<&'a str> {
        if let Some(h) = self.next {
            self.next = if self.v6 {
                None
            } else if self.v4 {
                h.rsplit_once('.').map(|(prefix, _)| prefix)
            } else {
                h.split_once('.').map(|(_, parent)| parent)
            };
            return Some(h);
        }
        if self.star {
            self.star = false;
            return Some("*");
        }
        None
    }
}

/// What a switch resolves to for a host, and where that comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    pub on: bool,
    /// The host or parent (`*` for every site) whose entry decided it; `None`: nothing sets it.
    pub from: Option<String>,
}

/// One import line that was not stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedLine {
    /// 1-based line number.
    pub line: usize,
    pub text: String,
    pub reason: String,
}

/// What an import did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Switch lines stored.
    pub applied: usize,
    /// Lines not stored (at most [`MAX_REPORTED_SKIPS`] listed).
    pub skipped: Vec<SkippedLine>,
    /// Exact number of lines not stored.
    pub skipped_count: usize,
}

impl ImportReport {
    pub(crate) fn skip(&mut self, line: usize, text: &str, reason: impl Into<String>) {
        self.skipped_count += 1;
        if self.skipped.len() < MAX_REPORTED_SKIPS {
            self.skipped.push(SkippedLine {
                line,
                text: text.chars().take(200).collect(),
                reason: reason.into(),
            });
        }
    }
}

/// How an import combines with what is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportMode {
    /// Imported entries override stored ones for the same host and switch; the rest stays.
    Merge,
    /// The import replaces everything.
    Replace,
}

/// What an import touches besides the switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImportScope {
    /// The switches only: dynamic rules and uncommitted session edits are never removed (the
    /// text's own dynamic lines, if any, are merged in). What a client that knows nothing of
    /// dynamic filtering means.
    #[default]
    Switches,
    /// The whole My rules text: with [`ImportMode::Replace`] the permanent and the session
    /// dynamic layers are replaced too.
    All,
}

/// The editable switch set of one profile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwitchRules {
    hosts: BTreeMap<String, u16>,
}

impl SwitchRules {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of hosts with at least one entry (the inert scope included).
    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    /// The explicit state of `sw` at exactly `host` (a normalised name); `None` inherits.
    pub fn get(&self, host: &str, sw: Switch) -> Option<bool> {
        self.hosts.get(host).and_then(|e| field(*e, sw))
    }

    /// Set (`Some`) or clear (`None`) the entry of `sw` at `host`, which must be normalised
    /// ([`normalize_host`]).
    pub fn set(&mut self, host: &str, sw: Switch, state: Option<bool>) -> Result<()> {
        if !self.hosts.contains_key(host) {
            if state.is_none() {
                return Ok(());
            }
            if self.hosts.len() >= MAX_SITES {
                return Err(SwitchError::TooLarge(format!(
                    "at most {MAX_SITES} sites can hold switches"
                )));
            }
        }
        let e = with_field(self.hosts.get(host).copied().unwrap_or(0), sw, state);
        if e == 0 {
            self.hosts.remove(host);
        } else {
            self.hosts.insert(host.to_string(), e);
        }
        Ok(())
    }

    /// What `sw` resolves to for `host` (a normalised name) and which entry decided it.
    pub fn resolve(&self, host: &str, sw: Switch) -> Effective {
        for scope in Scopes::new(host) {
            if let Some(on) = self.hosts.get(scope).and_then(|e| field(*e, sw)) {
                if scope == INERT_HOST {
                    continue;
                }
                return Effective {
                    on,
                    from: Some(scope.to_string()),
                };
            }
        }
        Effective {
            on: false,
            from: None,
        }
    }

    /// Hosts with their explicit states, in export order.
    pub fn entries(&self) -> impl Iterator<Item = (&str, [Option<bool>; 6])> {
        self.hosts
            .iter()
            .map(|(h, e)| (h.as_str(), Switch::ALL.map(|s| field(*e, s))))
    }

    /// uBO "My rules" text: sorted by host, then in uBO's switch order.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for (host, states) in self.entries() {
            for (sw, st) in Switch::ALL.iter().zip(states) {
                if let Some(on) = st {
                    out.push_str(sw.name());
                    out.push_str(": ");
                    out.push_str(host);
                    out.push_str(if on { " true\n" } else { " false\n" });
                }
            }
        }
        out
    }

    /// Read uBO text. Switch lines are stored (`*` and `behind-the-scene` included); everything
    /// else that is not blank or a comment is reported as skipped. Dynamic filtering and URL
    /// rules are dropped (see [`Self::parse_all`]).
    pub fn parse(text: &str) -> Result<(SwitchRules, ImportReport)> {
        let (rules, _, rep) = Self::parse_all(text)?;
        Ok((rules, rep))
    }

    /// Read a whole "My rules" text: the switch lines, and the dynamic filtering and URL rules
    /// (`src des type action`, `src url type action`). The report counts both kinds.
    pub fn parse_all(text: &str) -> Result<(SwitchRules, crate::dynamic::DynRules, ImportReport)> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(SwitchError::TooLarge(format!(
                "the text exceeds {MAX_TEXT_BYTES} bytes"
            )));
        }
        let mut rules = SwitchRules::new();
        let mut dynr = crate::dynamic::DynRules::new();
        let mut rep = ImportReport::default();
        for (i, raw) in text.lines().enumerate() {
            let line = i + 1;
            let t = raw.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with('!') || t.starts_with("//") {
                continue;
            }
            let parts: Vec<&str> = t.split_whitespace().collect();
            let Some(name) = parts[0].strip_suffix(':') else {
                match dynr.add_line(&parts) {
                    Ok(()) => rep.applied += 1,
                    Err(e) => rep.skip(line, t, e),
                }
                continue;
            };
            if parts.len() < 3 {
                rep.skip(line, t, "a switch line is `name: host true|false`");
                continue;
            }
            let Some(sw) = Switch::from_name(name) else {
                rep.skip(
                    line,
                    t,
                    if name == "no-strict-blocking" {
                        "no-strict-blocking: not supported".to_string()
                    } else {
                        format!(
                            "unknown switch '{}'",
                            name.chars().take(40).collect::<String>()
                        )
                    },
                );
                continue;
            };
            let state = match parts[2] {
                "true" | "on" => true,
                "false" | "off" => false,
                _ => {
                    rep.skip(line, t, "the state must be true or false");
                    continue;
                }
            };
            let host = if parts[1] == INERT_HOST {
                INERT_HOST.to_string()
            } else {
                match normalize_host(parts[1]) {
                    Ok(h) => h,
                    Err(e) => {
                        rep.skip(line, t, e.to_string());
                        continue;
                    }
                }
            };
            match rules.set(&host, sw, Some(state)) {
                Ok(()) => rep.applied += 1,
                Err(e) => rep.skip(line, t, e.to_string()),
            }
        }
        if dynr.len() > crate::dynamic::MAX_RULES {
            return Err(SwitchError::TooLarge(format!(
                "at most {} dynamic rules",
                crate::dynamic::MAX_RULES
            )));
        }
        Ok((rules, dynr, rep))
    }

    /// Fold `other` in: its entries override the same host and switch here.
    pub fn merge(&mut self, other: &SwitchRules) -> Result<()> {
        for (host, states) in other.entries() {
            for (sw, st) in Switch::ALL.iter().zip(states) {
                if st.is_some() {
                    self.set(host, *sw, st)?;
                }
            }
        }
        Ok(())
    }

    /// The compiled form for the request path; `None` when no switch is turned on anywhere (so
    /// there is nothing to look up).
    pub fn compile(&self, large_media_kib: u32) -> Option<SwitchTable> {
        let mut map: HashMap<Box<str>, u16> = HashMap::new();
        let mut any_on = 0u8;
        for (host, e) in &self.hosts {
            if host == INERT_HOST {
                continue;
            }
            for sw in Switch::ALL {
                if field(*e, sw) == Some(true) {
                    any_on |= sw.bit();
                }
            }
            map.insert(host.as_str().into(), *e);
        }
        (any_on != 0).then_some(SwitchTable {
            map,
            any_on,
            large_media_kib,
        })
    }
}

/// The compiled switches of a profile, read on the request path.
#[derive(Debug)]
pub struct SwitchTable {
    map: HashMap<Box<str>, u16>,
    any_on: u8,
    /// "Large media" threshold in KiB (0 blocks every image and media element).
    pub large_media_kib: u32,
}

impl SwitchTable {
    /// The switches turned on for some site (or `*`): a request type no set bit can affect needs
    /// no lookup.
    pub fn any_on(&self) -> u8 {
        self.any_on
    }

    /// Which of the switches in `want` ([`bits`]) are on for `host` (lowercase): one walk from the
    /// host up to `*`, each switch taking the most specific entry, an explicit `false` included.
    pub fn eval(&self, host: &str, want: u8) -> u8 {
        let want = want & self.any_on;
        if want == 0 {
            return 0;
        }
        let (mut undecided, mut on) = (want, 0u8);
        for scope in Scopes::new(host) {
            let Some(&e) = self.map.get(scope) else {
                continue;
            };
            for sw in Switch::ALL {
                let b = sw.bit();
                if undecided & b == 0 {
                    continue;
                }
                match field(e, sw) {
                    Some(true) => {
                        on |= b;
                        undecided &= !b;
                    }
                    Some(false) => undecided &= !b,
                    None => {}
                }
            }
            if undecided == 0 {
                break;
            }
        }
        on
    }

    /// The scope whose entry turned `sw` on for `host`, for the log line (`*` for every site).
    pub fn scope_of(&self, host: &str, sw: Switch) -> String {
        for scope in Scopes::new(host) {
            if let Some(on) = self.map.get(scope).and_then(|e| field(*e, sw)) {
                if on {
                    return scope.to_string();
                }
                break;
            }
        }
        "*".to_string()
    }
}

/// A profile's live switch table: what the request path loads. Swapped by [`SwitchStore`] on
/// every change, so a flip is live without rebuilding an engine.
#[derive(Default)]
pub struct SwitchCell {
    table: ArcSwapOption<SwitchTable>,
    walks: AtomicU64,
    /// How many times the profile went from "some switch on" to none (stored, so it survives a
    /// restart). While there is no table the proxy serves pages as without the feature, so a
    /// copy of a page stored then may be fresh: whatever was done for an origin before such a
    /// change (`Clear-Site-Data`) does not hold after it.
    epoch: AtomicU64,
    /// The profile's dynamic filtering and URL rules (session layer), compiled.
    pub(crate) dynamic: crate::dynamic::DynCell,
}

impl SwitchCell {
    /// The live dynamic filtering rules (`None` while the profile has none).
    pub fn dynamic(&self) -> arc_swap::Guard<Option<Arc<crate::dynamic::DynTable>>> {
        self.dynamic.load()
    }

    /// The live table, `None` while no switch is on.
    pub fn load(&self) -> arc_swap::Guard<Option<Arc<SwitchTable>>> {
        self.table.load()
    }

    /// The profile's switch epoch (see the field).
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Relaxed)
    }

    /// Count one walk of the table (a diagnostic; see [`Self::walks`]).
    pub fn note_walk(&self) {
        self.walks.fetch_add(1, Ordering::Relaxed);
    }

    /// How many requests walked the table since the process started.
    pub fn walks(&self) -> u64 {
        self.walks.load(Ordering::Relaxed)
    }

    fn install(&self, t: Option<SwitchTable>) {
        self.table.store(t.map(Arc::new));
    }
}

/// A profile's stored switches and large-media threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub rules: SwitchRules,
    pub large_media_kib: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            rules: SwitchRules::new(),
            large_media_kib: DEFAULT_LARGE_MEDIA_KIB,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    text: String,
    #[serde(default)]
    large_media_kib: Option<u32>,
}

fn encode(s: &Settings) -> Result<Vec<u8>> {
    serde_json::to_vec(&Stored {
        text: s.rules.to_text(),
        large_media_kib: Some(s.large_media_kib),
    })
    .map_err(|e| SwitchError::Db(DbError::Storage(e.to_string())))
}

fn decode(b: &[u8]) -> Result<Settings> {
    let st: Stored = serde_json::from_slice(b)
        .map_err(|e| SwitchError::Db(DbError::Storage(format!("switches: {e}"))))?;
    let (rules, _) = SwitchRules::parse(&st.text)?;
    Ok(Settings {
        rules,
        large_media_kib: st
            .large_media_kib
            .unwrap_or(DEFAULT_LARGE_MEDIA_KIB)
            .min(MAX_LARGE_MEDIA_KIB),
    })
}

/// The key a profile's epoch is stored under, next to its settings (profile ids stay far below).
const EPOCH_KEY: u64 = 1 << 63;

/// Persistent per-profile switches (table `SWITCHES`, key: profile id, 0 is the default
/// profile) and their live cells. Writes are `Immediate` commits; the live cell is swapped after
/// the commit.
pub struct SwitchStore {
    pub(crate) db: Arc<Db>,
    cells: Mutex<HashMap<u64, Arc<SwitchCell>>>,
    /// Orders a write against the cell swap that follows it.
    write: Mutex<()>,
    /// The dynamic filtering layers of every profile that was touched (see [`crate::dynamic`]).
    pub(crate) dyn_layers: Mutex<HashMap<u64, crate::dynamic::Layers>>,
    /// Orders a dynamic-rules write against the cell swap that follows it.
    pub(crate) dyn_write: Mutex<()>,
}

impl SwitchStore {
    pub fn open(db: &Arc<Db>) -> Self {
        Self {
            db: db.clone(),
            cells: Mutex::new(HashMap::new()),
            write: Mutex::new(()),
            dyn_layers: Mutex::new(HashMap::new()),
            dyn_write: Mutex::new(()),
        }
    }

    /// The live cell of profile `id`, loaded from the database on first use.
    pub fn cell(&self, id: u64) -> Arc<SwitchCell> {
        let mut cells = self.cells.lock();
        if let Some(c) = cells.get(&id) {
            return c.clone();
        }
        let cell = Arc::new(SwitchCell::default());
        match self.db.read(|r| {
            let t = r.open_table(tables::SWITCHES).map_err(DbError::from)?;
            let v = t.get(id ^ EPOCH_KEY).map_err(DbError::from)?;
            Ok::<_, SwitchError>(
                v.and_then(|v| v.value().try_into().ok())
                    .map_or(0, u64::from_le_bytes),
            )
        }) {
            Ok(e) => cell.epoch.store(e, Ordering::Relaxed),
            Err(e) => tracing::warn!("switch epoch of profile {id} could not be read: {e}"),
        }
        match self.get(id) {
            Ok(s) => cell.install(s.rules.compile(s.large_media_kib)),
            Err(e) => tracing::warn!("switches of profile {id} could not be read: {e}"),
        }
        self.dyn_install_loaded(id, &cell);
        cells.insert(id, cell.clone());
        cell
    }

    /// The stored switches of profile `id` (empty when it has none).
    pub fn get(&self, id: u64) -> Result<Settings> {
        self.db.read(|r| {
            let t = r.open_table(tables::SWITCHES).map_err(DbError::from)?;
            let v = t.get(id).map_err(DbError::from)?;
            match v {
                Some(v) => decode(v.value()),
                None => Ok(Settings::default()),
            }
        })
    }

    /// Read profile `id`'s settings, apply `f`, write them back in one transaction and swap the
    /// live table. Nothing is written when `f` changes nothing or fails.
    pub fn modify<R>(&self, id: u64, f: impl FnOnce(&mut Settings) -> Result<R>) -> Result<R> {
        let _w = self.write.lock();
        let (out, new) = self.db.write(Durability::Immediate, |txn| {
            // The profile must still exist in this very transaction: a delete that committed
            // after the caller resolved the id must not get its row back (id 0, the default
            // profile, is not stored and cannot be deleted).
            if id != 0
                && txn
                    .open_table(tables::PROFILES)
                    .map_err(DbError::from)?
                    .get(id)
                    .map_err(DbError::from)?
                    .is_none()
            {
                return Err(SwitchError::NoProfile);
            }
            let mut t = txn.open_table(tables::SWITCHES).map_err(DbError::from)?;
            let old = match t.get(id).map_err(DbError::from)? {
                Some(v) => decode(v.value())?,
                None => Settings::default(),
            };
            let mut new = old.clone();
            let out = f(&mut new)?;
            // The last switch went off: pages are served as without the feature from now on.
            let mut epoch = None;
            if new != old
                && old.rules.compile(old.large_media_kib).is_some()
                && new.rules.compile(new.large_media_kib).is_none()
            {
                let cur = t
                    .get(id ^ EPOCH_KEY)
                    .map_err(DbError::from)?
                    .and_then(|v| <[u8; 8]>::try_from(v.value()).ok())
                    .map_or(0, u64::from_le_bytes);
                t.insert(id ^ EPOCH_KEY, (cur + 1).to_le_bytes().as_slice())
                    .map_err(DbError::from)?;
                epoch = Some(cur + 1);
            }
            if new != old {
                if new == Settings::default() {
                    t.remove(id).map_err(DbError::from)?;
                } else {
                    t.insert(id, encode(&new)?.as_slice())
                        .map_err(DbError::from)?;
                }
            }
            Ok::<_, SwitchError>((out, (new != old).then_some((new, epoch))))
        })?;
        if let Some((s, epoch)) = new {
            let cell = self.cell(id);
            if let Some(e) = epoch {
                cell.epoch.store(e, Ordering::Relaxed);
            }
            cell.install(s.rules.compile(s.large_media_kib));
        }
        Ok(out)
    }

    /// Set (`Some`) or clear (`None`) one switch at one host. `host` is normalised here.
    pub fn set_site(&self, id: u64, host: &str, sw: Switch, state: Option<bool>) -> Result<String> {
        let host = normalize_host(host)?;
        if host == INERT_HOST {
            return invalid(format!("'{INERT_HOST}' is reserved"));
        }
        self.modify(id, |s| s.rules.set(&host, sw, state))?;
        Ok(host)
    }

    /// Import uBO text into profile `id`.
    pub fn import(&self, id: u64, text: &str, mode: ImportMode) -> Result<ImportReport> {
        self.import_scoped(id, text, mode, ImportScope::All)
    }

    /// [`Self::import`] with an explicit `scope`: only [`ImportScope::All`] replaces the dynamic
    /// rules on a replace.
    pub fn import_scoped(
        &self,
        id: u64,
        text: &str,
        mode: ImportMode,
        scope: ImportScope,
    ) -> Result<ImportReport> {
        let (rules, dynr, report) = SwitchRules::parse_all(text)?;
        self.modify(id, |s| {
            match mode {
                ImportMode::Replace => s.rules = rules.clone(),
                ImportMode::Merge => s.rules.merge(&rules)?,
            }
            Ok(())
        })?;
        let dyn_mode = match scope {
            ImportScope::All => mode,
            ImportScope::Switches => ImportMode::Merge,
        };
        self.dynamic_import(id, &dynr, dyn_mode)?;
        Ok(report)
    }

    /// Set the large-media threshold (KiB).
    pub fn set_large_media_kib(&self, id: u64, kib: u32) -> Result<()> {
        if kib > MAX_LARGE_MEDIA_KIB {
            return invalid(format!("at most {MAX_LARGE_MEDIA_KIB} KiB"));
        }
        self.modify(id, |s| {
            s.large_media_kib = kib;
            Ok(())
        })
    }

    /// Remove profile `id`'s row inside `txn` (the profile's deletion).
    pub(crate) fn drop_in(
        txn: &redb::WriteTransaction,
        id: u64,
    ) -> std::result::Result<(), DbError> {
        let mut t = txn.open_table(tables::SWITCHES)?;
        t.remove(id)?;
        t.remove(id ^ EPOCH_KEY)?;
        txn.open_table(tables::DYNAMIC)?.remove(id)?;
        Ok(())
    }

    /// Forget the live cell of a deleted profile (its table is emptied first, for anything still
    /// holding the cell).
    pub(crate) fn forget(&self, id: u64) {
        self.dyn_forget(id);
        if let Some(c) = self.cells.lock().remove(&id) {
            c.install(None);
            c.dynamic.install(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(text: &str) -> SwitchRules {
        SwitchRules::parse(text).unwrap().0
    }

    fn store() -> (tempfile::TempDir, Arc<Db>, SwitchStore) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(dir.path()).unwrap();
        let s = SwitchStore::open(&db);
        (dir, db, s)
    }

    /// The epoch moves when the last switch goes off (pages are then served as without the
    /// feature), never while another switch keeps the table, and survives a restart.
    #[test]
    fn the_epoch_moves_when_the_last_switch_goes_off() {
        let (_dir, db, s) = store();
        let c = s.cell(0);
        assert_eq!(c.epoch(), 0);
        s.set_site(0, "a.test", Switch::Scripting, Some(true))
            .unwrap();
        s.set_site(0, "b.test", Switch::Popups, Some(true)).unwrap();
        s.set_site(0, "a.test", Switch::Scripting, None).unwrap();
        assert_eq!(c.epoch(), 0, "popups keep the table");
        s.set_site(0, "b.test", Switch::Popups, None).unwrap();
        assert_eq!(c.epoch(), 1);
        s.set_site(0, "a.test", Switch::Scripting, Some(true))
            .unwrap();
        assert_eq!(c.epoch(), 1, "turning one on moves nothing");
        s.set_site(0, "a.test", Switch::Scripting, Some(false))
            .unwrap();
        assert_eq!(c.epoch(), 2, "an explicit off is no switch on either");
        drop(c);
        let again = SwitchStore::open(&db);
        assert_eq!(again.cell(0).epoch(), 2, "stored");
    }

    /// A switches-only replace (an older client) keeps the dynamic rules; the whole-text one
    /// replaces them.
    #[test]
    fn a_switch_only_replace_keeps_dynamic_rules() {
        let (_dir, _db, s) = store();
        s.import(
            0,
            "no-popups: a.test true\nnews.test * * block\n",
            ImportMode::Replace,
        )
        .unwrap();
        s.import_scoped(
            0,
            "no-scripting: b.test true\n",
            ImportMode::Replace,
            ImportScope::Switches,
        )
        .unwrap();
        let t = s.export_text(0).unwrap();
        assert!(t.contains("news.test * * block"), "{t}");
        assert!(
            t.contains("no-scripting: b.test true") && !t.contains("a.test"),
            "{t}"
        );
        s.import_scoped(
            0,
            "no-scripting: b.test true\n",
            ImportMode::Replace,
            ImportScope::All,
        )
        .unwrap();
        let t = s.export_text(0).unwrap();
        assert!(!t.contains("news.test"), "{t}");
    }

    #[test]
    fn parse_ubo_switch_lines() {
        let (r, rep) = SwitchRules::parse(
            "no-popups: example.com true\nno-scripting: * on\nno-remote-fonts: a.example.com off\n\
             # comment\n\nno-csp-reports: * true\n",
        )
        .unwrap();
        assert_eq!(rep.applied, 4);
        assert_eq!(rep.skipped_count, 0);
        assert_eq!(r.get("example.com", Switch::Popups), Some(true));
        assert_eq!(r.get("*", Switch::Scripting), Some(true));
        assert_eq!(r.get("a.example.com", Switch::RemoteFonts), Some(false));
        assert_eq!(r.get("example.com", Switch::Scripting), None);
    }

    #[test]
    fn export_roundtrips_sorted() {
        let r = rules(
            "no-scripting: z.example true\nno-popups: * true\nno-popups: a.example false\n\
             no-large-media: a.example true\nno-cosmetic-filtering: a.example true\n",
        );
        let text = r.to_text();
        assert_eq!(
            text,
            "no-popups: * true\nno-popups: a.example false\nno-cosmetic-filtering: a.example true\n\
             no-large-media: a.example true\nno-scripting: z.example true\n"
        );
        assert_eq!(rules(&text), r);
        assert_eq!(rules(&text).to_text(), text);
    }

    #[test]
    fn subdomain_inherits_parent() {
        let r = rules("no-scripting: example.com true\nno-popups: * true\n");
        let t = r.compile(50).unwrap();
        assert_eq!(t.eval("www.example.com", bits::SCRIPTING), bits::SCRIPTING);
        assert_eq!(t.eval("a.b.example.com", bits::SCRIPTING), bits::SCRIPTING);
        assert_eq!(t.eval("example.org", bits::SCRIPTING), 0);
        assert_eq!(t.eval("example.org", bits::POPUPS), bits::POPUPS);
        assert_eq!(
            r.resolve("www.example.com", Switch::Scripting),
            Effective {
                on: true,
                from: Some("example.com".into())
            }
        );
        assert_eq!(
            t.scope_of("www.example.com", Switch::Scripting),
            "example.com"
        );
    }

    #[test]
    fn ipv6_has_no_dotted_parents() {
        // `host_of` strips the brackets, so a literal is recognised by its colons
        let r = rules(
            "no-scripting: 4 true\nno-scripting: 3.4 true\nno-scripting: 2.3.4 true\nno-scripting: 1.2 true\n",
        );
        let t = r.compile(50).unwrap();
        // the dotted tail of a mapped address is no IPv4 prefix
        assert_eq!(t.eval("::ffff:1.2.3.4", bits::SCRIPTING), 0);
        assert_eq!(t.eval("1.2.3.4", bits::SCRIPTING), bits::SCRIPTING);
    }

    #[test]
    fn explicit_false_beats_star_true() {
        let r = rules("no-scripting: * true\nno-scripting: good.example false\nno-scripting: x.good.example true\n");
        let t = r.compile(50).unwrap();
        assert_eq!(t.eval("other.test", bits::SCRIPTING), bits::SCRIPTING);
        assert_eq!(t.eval("good.example", bits::SCRIPTING), 0);
        assert_eq!(t.eval("www.good.example", bits::SCRIPTING), 0);
        // the most specific entry wins again below the `false`
        assert_eq!(t.eval("x.good.example", bits::SCRIPTING), bits::SCRIPTING);
        assert_eq!(
            r.resolve("good.example", Switch::Scripting),
            Effective {
                on: false,
                from: Some("good.example".into())
            }
        );
        // each switch resolves on its own: an entry for another switch is not a decision
        let r = rules("no-popups: * true\nno-scripting: a.test true\n");
        let t = r.compile(50).unwrap();
        assert_eq!(
            t.eval("a.test", bits::POPUPS | bits::SCRIPTING),
            bits::POPUPS | bits::SCRIPTING
        );
    }

    #[test]
    fn behind_the_scene_kept_inert() {
        let r =
            rules("no-large-media: behind-the-scene false\nno-scripting: behind-the-scene true\n");
        assert_eq!(r.get(INERT_HOST, Switch::LargeMedia), Some(false));
        assert!(r
            .to_text()
            .contains("no-large-media: behind-the-scene false"));
        // nothing applies: no table at all, and it never resolves for a page
        assert!(r.compile(50).is_none());
        assert!(!r.resolve(INERT_HOST, Switch::Scripting).on);
        assert_eq!(rules(&r.to_text()), r);
    }

    #[test]
    fn my_rules_text_roundtrip_switches_and_dynamic() {
        let text = "no-popups: ok.example true\nbehind-the-scene * * noop\n* * 3p-script block\n\
                    example.com * * allow\nexample.com https://cdn.example/lib/ script allow\n\
                    no-strict-blocking: example.com true\nno-bogus: example.com true\n\
                    no-popups: example.com maybe\nno-popups: bad/host true\n\
                    https-strict: x\nexample.com ads.example script block\n";
        let (r, d, rep) = SwitchRules::parse_all(text).unwrap();
        // 2 switch lines (ok.example, ...) are stored: only `ok.example`; 4 dynamic lines
        assert_eq!(rep.applied, 5);
        assert_eq!(rep.skipped_count, 6);
        assert!(rep
            .skipped
            .iter()
            .any(|s| s.reason.contains("no-strict-blocking")));
        assert!(rep
            .skipped
            .iter()
            .any(|s| s.text.starts_with("example.com ads.example")));
        assert_eq!(r.to_text(), "no-popups: ok.example true\n");
        assert_eq!(d.len(), 4);
        let (r2, d2, rep2) =
            SwitchRules::parse_all(&format!("{}{}", r.to_text(), d.to_text())).unwrap();
        assert_eq!((r2, d2), (r, d));
        assert_eq!(rep2.skipped_count, 0);
    }

    #[test]
    fn hosts_normalized_punycode() {
        assert_eq!(normalize_host("Example.COM").unwrap(), "example.com");
        assert_eq!(
            normalize_host(" WWW.Example.com. ").unwrap(),
            "www.example.com"
        );
        assert_eq!(
            normalize_host("bücher.example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert_eq!(normalize_host("*").unwrap(), "*");
        assert_eq!(normalize_host("127.0.0.1").unwrap(), "127.0.0.1");
        for bad in [
            "",
            ".",
            "example.com:8080",
            "example.com/path",
            "a b.example",
            "user@example.com",
            "[::1]",
            "*.example.com",
            "a..b",
            "example.com?x",
            "ex%41mple.com",
            "a\u{0}b.com",
        ] {
            assert!(normalize_host(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(normalize_host(&format!("{}.com", "a".repeat(64))).is_err());
        assert!(normalize_host(&format!("{}.com", vec!["a".repeat(60); 5].join("."))).is_err());
        // uBO text with an IDN is stored as punycode
        let r = rules("no-popups: bücher.example true\n");
        assert_eq!(r.get("xn--bcher-kva.example", Switch::Popups), Some(true));
    }

    #[test]
    fn empty_table_is_none() {
        assert!(SwitchRules::new().compile(50).is_none());
        // only `false` entries turn nothing on
        assert!(rules("no-scripting: a.test false\n").compile(50).is_none());
        let t = rules("no-scripting: a.test true\n").compile(50).unwrap();
        // a request type no set bit affects needs no walk
        assert_eq!(t.any_on(), bits::SCRIPTING);
        assert_eq!(t.eval("a.test", bits::REMOTE_FONTS), 0);
        assert_eq!(t.large_media_kib, 50);
    }

    #[test]
    fn ipv4_broadens_by_dropping_the_last_number() {
        // uBO: `1.2.3.4`, `1.2.3`, `1.2`, `1`, `*` (a domain's `3.4` is not a parent of it)
        let r = rules("no-popups: 1.2.3 true\nno-scripting: 9.8 true\nno-popups: 4 true\n");
        assert_eq!(r.len(), 3, "prefixes are kept as written");
        let t = r.compile(50).unwrap();
        assert_eq!(t.eval("1.2.3.4", bits::POPUPS), bits::POPUPS);
        assert_eq!(t.eval("1.2.9.4", bits::POPUPS), 0);
        assert_eq!(t.eval("4.4.4.4", bits::POPUPS), bits::POPUPS);
        assert_eq!(t.eval("5.4.4.4", bits::POPUPS), 0);
        assert_eq!(t.eval("9.8.7.6", bits::SCRIPTING), bits::SCRIPTING);
        assert_eq!(t.scope_of("1.2.3.4", Switch::Popups), "1.2.3");
        assert_eq!(normalize_host("192.168").unwrap(), "192.168");
        assert_eq!(normalize_host("0x7f.1").unwrap(), "127.0.0.1");
        assert!(normalize_host("1.2.3.4.5").is_err());
        assert!(normalize_host("300").is_ok_and(|h| h == "0.0.1.44"));
    }

    #[test]
    fn site_limit_and_text_limit() {
        let mut r = SwitchRules::new();
        for i in 0..MAX_SITES {
            r.set(&format!("h{i}.test"), Switch::Popups, Some(true))
                .unwrap();
        }
        assert!(matches!(
            r.set("one-more.test", Switch::Popups, Some(true)),
            Err(SwitchError::TooLarge(_))
        ));
        // an existing site can still change and clear
        r.set("h0.test", Switch::Scripting, Some(true)).unwrap();
        r.set("h0.test", Switch::Scripting, None).unwrap();
        assert!(matches!(
            SwitchRules::parse(&"x".repeat(MAX_TEXT_BYTES + 1)),
            Err(SwitchError::TooLarge(_))
        ));
    }

    #[test]
    fn switches_persist_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let db = Db::open(dir.path()).unwrap();
            let s = SwitchStore::open(&db);
            s.set_site(0, "WWW.Example.com", Switch::Scripting, Some(true))
                .unwrap();
            s.set_large_media_kib(0, 200).unwrap();
            // the live cell followed the write
            let c = s.cell(0);
            assert_eq!(
                c.load()
                    .as_ref()
                    .unwrap()
                    .eval("www.example.com", bits::SCRIPTING),
                bits::SCRIPTING
            );
        }
        let db = Db::open(dir.path()).unwrap();
        let s = SwitchStore::open(&db);
        let got = s.get(0).unwrap();
        assert_eq!(got.rules.to_text(), "no-scripting: www.example.com true\n");
        assert_eq!(got.large_media_kib, 200);
        let c = s.cell(0);
        assert_eq!(c.load().as_ref().unwrap().large_media_kib, 200);
        assert!(s.cell(8).load().is_none());
        assert_eq!(s.get(8).unwrap(), Settings::default());
    }

    #[test]
    fn default_profile_supported() {
        let (_d, _db, s) = store();
        s.set_site(0, "example.com", Switch::Popups, Some(true))
            .unwrap();
        assert_eq!(
            s.get(0).unwrap().rules.get("example.com", Switch::Popups),
            Some(true)
        );
        assert!(s.cell(0).load().is_some());
        // clearing the last entry empties the row and the live table
        s.set_site(0, "example.com", Switch::Popups, None).unwrap();
        assert_eq!(s.get(0).unwrap(), Settings::default());
        assert!(s.cell(0).load().is_none());
    }

    #[test]
    fn import_modes() {
        let (_d, _db, s) = store();
        s.import(
            0,
            "no-popups: a.test true\nno-scripting: a.test true\n",
            ImportMode::Replace,
        )
        .unwrap();
        let rep = s
            .import(
                0,
                "no-scripting: a.test false\nno-popups: b.test true\nno-bogus: a.test true\n",
                ImportMode::Merge,
            )
            .unwrap();
        assert_eq!((rep.applied, rep.skipped_count), (2, 1));
        assert_eq!(
            s.get(0).unwrap().rules.to_text(),
            "no-popups: a.test true\nno-scripting: a.test false\nno-popups: b.test true\n"
        );
        s.import(0, "no-popups: c.test true\n", ImportMode::Replace)
            .unwrap();
        assert_eq!(
            s.get(0).unwrap().rules.to_text(),
            "no-popups: c.test true\n"
        );
    }
}
