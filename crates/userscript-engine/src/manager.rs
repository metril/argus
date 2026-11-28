//! Userscript manager for handling multiple scripts

use crate::{
    backend::{GmBackend, Quotas},
    index::{BuildReport, ScriptIndex},
    matcher::Options,
    script::{Userscript, DEFAULT_PROFILE},
    storage::{ns, UserscriptStorage},
    token::TokenKey,
    Error, Result,
};
use arc_swap::ArcSwap;
use common::db::redb::{Durability, ReadableTable};
use common::db::{tables, Db, DbError};
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, info, warn};

/// Manages a collection of userscripts. Every operation exists in a profile-aware `*_in` form;
/// the plain methods address [`DEFAULT_PROFILE`].
pub struct UserscriptManager {
    /// All installed userscripts indexed by (profile, id)
    scripts: Arc<RwLock<HashMap<(String, String), Userscript>>>,
    /// Storage for script data
    storage: Arc<UserscriptStorage>,
    /// Shared database (userscripts and GM values)
    db: Arc<Db>,
    /// Live per-document index of the default profile, rebuilt (and swapped atomically) after
    /// every change; the proxy reads it lock-free.
    live_index: Arc<ArcSwap<ScriptIndex>>,
    /// Live indexes of the non-default profiles, by profile name.
    profile_indexes: RwLock<HashMap<String, Arc<ArcSwap<ScriptIndex>>>>,
    /// Served for a profile without an index (never mutated).
    empty_index: ArcSwap<ScriptIndex>,
    /// The GM value/xhr/resource logic shared by the proxy endpoints and the management API.
    gm: GmBackend,
    cookies: crate::cookies::GmCookieJar,
    /// Capability-token key: random per process (pages refresh tokens after a restart).
    token_key: TokenKey,
    /// Scripts whose run counters changed since the last write to disk.
    dirty_runs: Arc<parking_lot::Mutex<HashSet<(String, String)>>>,
    /// A delayed flush of `dirty_runs` is already scheduled.
    flush_scheduled: Arc<AtomicBool>,
    /// Milliseconds before a scheduled flush ([`RUN_FLUSH_DELAY`] unless a test shortens it).
    flush_delay_ms: Arc<AtomicU64>,
}

/// Run counters reach the disk this long after the first unsaved run (one batched write for
/// everything counted meanwhile). A crash loses at most this much counting.
pub const RUN_FLUSH_DELAY: Duration = Duration::from_secs(5);
/// Longest error message kept.
pub const MAX_ERROR_LEN: usize = 200;

/// A thrown message made safe to show: control and invisible format characters (bidi marks,
/// zero-width characters, BOM, ...) are dropped, runs of whitespace collapse to one space, and
/// the text is cut to [`MAX_ERROR_LEN`] characters.
pub fn clean_error(e: &str) -> String {
    fn invisible(c: char) -> bool {
        c.is_control()
            || matches!(c as u32,
                0xAD | 0x600..=0x605 | 0x61C | 0x6DD | 0x70F | 0x180E
                | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x206F
                | 0xFEFF | 0xFFF9..=0xFFFB | 0x110BD | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A
                | 0xE0001 | 0xE0020..=0xE007F)
    }
    let mut out = String::new();
    let mut gap = false;
    for c in e.chars() {
        if c.is_whitespace() {
            gap = !out.is_empty();
        } else if !invisible(c) {
            if gap {
                out.push(' ');
                gap = false;
            }
            out.push(c);
        }
    }
    out.chars().take(MAX_ERROR_LEN).collect()
}

fn key(profile: &str, id: &str) -> (String, String) {
    (profile.to_string(), id.to_string())
}

fn check_ids(profile: &str, id: &str) -> Result<()> {
    let bad = |s: &str| s.is_empty() || s.chars().any(|c| c.is_control());
    if bad(profile) || bad(id) {
        return Err(Error::InvalidScript(
            "profile/script id must be non-empty without control characters".into(),
        ));
    }
    Ok(())
}

impl UserscriptManager {
    /// Create a new userscript manager
    pub fn new(data_dir: PathBuf) -> Result<Self> {
        info!(
            "Initializing userscript manager with data dir: {:?}",
            data_dir
        );
        std::fs::create_dir_all(&data_dir)?;
        let db = Db::open(&data_dir)?;
        let storage = Arc::new(UserscriptStorage::with_db(db.clone()));
        Ok(Self {
            scripts: Arc::new(RwLock::new(HashMap::new())),
            db,
            live_index: Arc::new(ArcSwap::from_pointee(ScriptIndex::default())),
            profile_indexes: RwLock::new(HashMap::new()),
            empty_index: ArcSwap::from_pointee(ScriptIndex::default()),
            gm: GmBackend::new(storage.clone(), Quotas::default()),
            cookies: Default::default(),
            token_key: {
                use rand::RngCore;
                let mut k = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut k);
                TokenKey::new(k.to_vec())
            },
            dirty_runs: Default::default(),
            flush_scheduled: Default::default(),
            flush_delay_ms: Arc::new(AtomicU64::new(RUN_FLUSH_DELAY.as_millis() as u64)),
            storage,
        })
    }

    /// The GM cookie jar (what `GM_cookie` and non-anonymous `GM_xmlhttpRequest` use).
    pub fn cookies(&self) -> &crate::cookies::GmCookieJar {
        &self.cookies
    }

    pub fn gm(&self) -> &GmBackend {
        &self.gm
    }

    pub fn token_key(&self) -> &TokenKey {
        &self.token_key
    }

    /// Delete every stored value of a script (and its in-memory accounting and change log).
    pub fn clear_values(&self, profile: &str, script_id: &str) -> Result<()> {
        self.storage.clear_script_storage(&ns(profile, script_id))?;
        self.gm.forget_script(profile, script_id);
        Ok(())
    }

    /// The current index of the default profile (one atomic load).
    pub fn live_index(&self) -> arc_swap::Guard<Arc<ScriptIndex>> {
        self.live_index.load()
    }

    /// The current index of `profile` (one atomic load plus a short read lock). `"default"` is
    /// [`Self::live_index`]; a profile with no scripts (or an unknown one) gets a shared empty
    /// index, with no allocation.
    pub fn index_for(&self, profile: &str) -> arc_swap::Guard<Arc<ScriptIndex>> {
        if profile == DEFAULT_PROFILE {
            return self.live_index.load();
        }
        match self.profile_indexes.read().get(profile) {
            Some(slot) => slot.load(),
            None => self.empty_index.load(),
        }
    }

    /// The swappable handle of `profile`'s live index (created empty when missing). Keep it (a
    /// compiled profile holds one) and `load()` it on the request path: no lock, no hashing.
    /// [`Self::refresh_index_for`] swaps new indexes into the same handle; only
    /// [`Self::drop_profile_index`] detaches it.
    pub fn index_handle(&self, profile: &str) -> Arc<ArcSwap<ScriptIndex>> {
        if profile == DEFAULT_PROFILE {
            return self.live_index.clone();
        }
        if let Some(h) = self.profile_indexes.read().get(profile) {
            return h.clone();
        }
        self.profile_indexes
            .write()
            .entry(profile.to_string())
            .or_insert_with(|| Arc::new(ArcSwap::from_pointee(ScriptIndex::default())))
            .clone()
    }

    /// Rebuild the default profile's live index from its scripts and swap it in. Called after
    /// every mutation (never on the proxy request path).
    pub fn refresh_index(&self) {
        self.refresh_index_for(DEFAULT_PROFILE);
    }

    /// Rebuild `profile`'s live index from its scripts and swap it in.
    pub fn refresh_index_for(&self, profile: &str) {
        let report = self.build_index(profile, Options::default());
        for (id, msg) in &report.problems {
            warn!("userscript {id}: {msg}");
        }
        let index = Arc::new(report.index);
        if profile == DEFAULT_PROFILE {
            self.live_index.store(index);
            return;
        }
        let existing = self.profile_indexes.read().get(profile).cloned();
        match existing {
            Some(slot) => slot.store(index),
            None => {
                self.profile_indexes
                    .write()
                    .entry(profile.to_string())
                    .or_insert_with(|| Arc::new(ArcSwap::from(index.clone())))
                    .store(index);
            }
        }
    }

    /// Forget a non-default profile's live index (it then reads as empty). Does not touch its
    /// scripts; see [`Self::delete_profile_scripts`].
    pub fn drop_profile_index(&self, profile: &str) {
        if profile != DEFAULT_PROFILE {
            self.profile_indexes.write().remove(profile);
        }
    }

    /// Delete every script of a non-default profile with its stored values, change log and
    /// cookies, and drop its index. For when the profile itself is deleted; returns how many
    /// scripts were removed. The default profile is refused.
    pub fn delete_profile_scripts(&self, profile: &str) -> Result<usize> {
        if profile == DEFAULT_PROFILE {
            return Err(Error::InvalidScript(
                "the default profile's scripts cannot be bulk-deleted".into(),
            ));
        }
        let ids: Vec<String> = self.get_all_in(profile).into_iter().map(|s| s.id).collect();
        let mut removed = 0;
        for id in &ids {
            match self.uninstall_in_raw(profile, id) {
                Ok(()) => removed += 1,
                Err(Error::ScriptNotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        self.cookies.forget_profile(profile);
        self.drop_profile_index(profile);
        Ok(removed)
    }

    /// Names of the non-default profiles that own scripts or stored values (for sweeping data of
    /// profiles that no longer exist).
    pub fn stored_profiles(&self) -> Result<std::collections::BTreeSet<String>> {
        let mut out: std::collections::BTreeSet<String> = self
            .scripts
            .read()
            .keys()
            .map(|(p, _)| p.clone())
            .filter(|p| p != DEFAULT_PROFILE)
            .collect();
        out.extend(self.storage.value_profiles()?);
        Ok(out)
    }

    /// Install a new userscript from source code (default profile; no dependencies fetched).
    pub fn install(&self, source: String) -> Result<String> {
        self.install_in(DEFAULT_PROFILE, source)
    }

    pub fn install_in(&self, profile: &str, source: String) -> Result<String> {
        self.install_script(profile, Userscript::new(source)?)
    }

    /// Install a prepared script (e.g. from `install::finish_install`) into `profile`.
    pub fn install_script(&self, profile: &str, script: Userscript) -> Result<String> {
        let r = self.install_script_raw(profile, script);
        if r.is_ok() {
            self.refresh_index_for(profile);
        }
        r
    }

    fn install_script_raw(&self, profile: &str, mut script: Userscript) -> Result<String> {
        check_ids(profile, &script.id)?;
        script.profile = profile.to_string();
        let script_id = script.id.clone();
        info!("Installing userscript: {} ({})", script.name(), script_id);
        if self.scripts.read().contains_key(&key(profile, &script_id)) {
            return Err(Error::InvalidScript(format!(
                "Script {} is already installed",
                script_id
            )));
        }
        self.save_script(&script, Durability::Immediate)?;
        self.scripts
            .write()
            .insert(key(profile, &script_id), script);
        Ok(script_id)
    }

    /// Update an existing userscript (default profile)
    pub fn update(&self, script_id: &str, new_source: String) -> Result<()> {
        self.update_in(DEFAULT_PROFILE, script_id, new_source)
    }

    pub fn update_in(&self, profile: &str, script_id: &str, new_source: String) -> Result<()> {
        let r = self.update_in_raw(profile, script_id, new_source);
        if r.is_ok() {
            self.refresh_index_for(profile);
        }
        r
    }

    fn update_in_raw(&self, profile: &str, script_id: &str, new_source: String) -> Result<()> {
        let mut scripts = self.scripts.write();
        let script = scripts
            .get_mut(&key(profile, script_id))
            .ok_or_else(|| Error::ScriptNotFound(script_id.to_string()))?;
        info!("Updating userscript: {} ({})", script.name(), script_id);
        script.update(new_source)?;
        self.save_script(script, Durability::Immediate)?;
        Ok(())
    }

    /// Replace an installed script with an already verified update (see
    /// `install::finish_update`, which enforces re-approval for widening updates).
    pub fn replace_script(&self, profile: &str, script: Userscript) -> Result<()> {
        let r = self.replace_script_raw(profile, script);
        if r.is_ok() {
            self.refresh_index_for(profile);
        }
        r
    }

    fn replace_script_raw(&self, profile: &str, mut script: Userscript) -> Result<()> {
        let mut scripts = self.scripts.write();
        if !scripts.contains_key(&key(profile, &script.id)) {
            return Err(Error::ScriptNotFound(script.id));
        }
        script.profile = profile.to_string();
        self.save_script(&script, Durability::Immediate)?;
        scripts.insert(key(profile, &script.id), script);
        Ok(())
    }

    /// Mutate an installed script in place and persist it (no index refresh: only for fields
    /// the index does not read, e.g. update-check state).
    pub fn modify_script<R>(
        &self,
        profile: &str,
        script_id: &str,
        f: impl FnOnce(&mut Userscript) -> R,
    ) -> Result<R> {
        let mut scripts = self.scripts.write();
        let script = scripts
            .get_mut(&key(profile, script_id))
            .ok_or_else(|| Error::ScriptNotFound(script_id.to_string()))?;
        let r = f(script);
        self.save_script(script, Durability::Immediate)?;
        Ok(r)
    }

    /// Uninstall a userscript (default profile)
    pub fn uninstall(&self, script_id: &str) -> Result<()> {
        self.uninstall_in(DEFAULT_PROFILE, script_id)
    }

    pub fn uninstall_in(&self, profile: &str, script_id: &str) -> Result<()> {
        let r = self.uninstall_in_raw(profile, script_id);
        if r.is_ok() {
            self.refresh_index_for(profile);
        }
        r
    }

    fn uninstall_in_raw(&self, profile: &str, script_id: &str) -> Result<()> {
        info!("Uninstalling userscript: {}", script_id);
        let script = self
            .scripts
            .write()
            .remove(&key(profile, script_id))
            .ok_or_else(|| Error::ScriptNotFound(script_id.to_string()))?;

        // Remove the script and its stored values in one transaction.
        let namespace = ns(profile, script_id);
        self.storage.flush()?;
        self.db.write::<_, Error>(Durability::Immediate, |t| {
            t.open_table(tables::USERSCRIPTS)
                .map_err(DbError::from)?
                .remove(namespace.as_str())
                .map_err(DbError::from)?;
            UserscriptStorage::clear_in_txn(t, &namespace)
        })?;
        self.storage.drop_cache(&namespace);
        self.gm.forget_script(profile, script_id);
        info!("Uninstalled userscript: {}", script.name());
        Ok(())
    }

    /// Get a userscript by ID (default profile)
    pub fn get(&self, script_id: &str) -> Option<Userscript> {
        self.get_in(DEFAULT_PROFILE, script_id)
    }

    pub fn get_in(&self, profile: &str, script_id: &str) -> Option<Userscript> {
        self.scripts.read().get(&key(profile, script_id)).cloned()
    }

    /// Get all userscripts (all profiles)
    pub fn get_all(&self) -> Vec<Userscript> {
        self.scripts.read().values().cloned().collect()
    }

    /// Scripts of one profile, in install order.
    pub fn get_all_in(&self, profile: &str) -> Vec<Userscript> {
        let mut v: Vec<Userscript> = self
            .scripts
            .read()
            .values()
            .filter(|s| s.profile == profile)
            .cloned()
            .collect();
        v.sort_by(|a, b| {
            a.installed_at
                .cmp(&b.installed_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        v
    }

    /// Build the immutable per-document index of a profile's enabled scripts. Rebuild and swap
    /// it (e.g. into an `ArcSwap`) after any change.
    pub fn build_index(&self, profile: &str, opts: Options) -> BuildReport {
        ScriptIndex::build(profile, &self.get_all_in(profile), opts)
    }

    /// Userscripts of the default profile that should run on a given URL
    pub fn get_scripts_for_url(&self, url: &str) -> Vec<Userscript> {
        self.get_all_in(DEFAULT_PROFILE)
            .into_iter()
            .filter(|script| script.should_run_on(url))
            .collect()
    }

    /// Enable or disable a userscript (default profile)
    pub fn set_enabled(&self, script_id: &str, enabled: bool) -> Result<()> {
        self.set_enabled_in(DEFAULT_PROFILE, script_id, enabled)
    }

    pub fn set_enabled_in(&self, profile: &str, script_id: &str, enabled: bool) -> Result<()> {
        let r = self.set_enabled_in_raw(profile, script_id, enabled);
        if r.is_ok() {
            self.refresh_index_for(profile);
        }
        r
    }

    fn set_enabled_in_raw(&self, profile: &str, script_id: &str, enabled: bool) -> Result<()> {
        let mut scripts = self.scripts.write();
        let script = scripts
            .get_mut(&key(profile, script_id))
            .ok_or_else(|| Error::ScriptNotFound(script_id.to_string()))?;
        info!(
            "{} userscript: {}",
            if enabled { "Enabling" } else { "Disabling" },
            script.name()
        );
        script.enabled = enabled;
        if enabled {
            script.pending_approval = false;
        }
        self.save_script(script, Durability::Immediate)?;
        Ok(())
    }

    /// Approve an imported script: enable it, optionally grant `@connect *`, clear the pending
    /// flag. The caller checks that the script declares `@connect *` before passing true.
    pub fn approve_in(
        &self,
        profile: &str,
        script_id: &str,
        allow_connect_all: bool,
        browser_cookies: bool,
    ) -> Result<()> {
        {
            let mut scripts = self.scripts.write();
            let script = scripts
                .get_mut(&key(profile, script_id))
                .ok_or_else(|| Error::ScriptNotFound(script_id.to_string()))?;
            info!("Approving userscript: {}", script.name());
            script.enabled = true;
            script.pending_approval = false;
            if allow_connect_all {
                script.allow_connect_all = true;
            }
            if browser_cookies {
                script.browser_cookies = true;
            }
            self.save_script(script, Durability::Immediate)?;
        }
        self.refresh_index_for(profile);
        Ok(())
    }

    /// Record script execution (default profile)
    pub fn record_execution(&self, script_id: &str) -> Result<()> {
        self.record_execution_in(DEFAULT_PROFILE, script_id)
    }

    pub fn record_execution_in(&self, profile: &str, script_id: &str) -> Result<()> {
        let mut scripts = self.scripts.write();
        let script = scripts
            .get_mut(&key(profile, script_id))
            .ok_or_else(|| Error::ScriptNotFound(script_id.to_string()))?;
        script.record_execution();
        drop(scripts);
        self.mark_runs_dirty(vec![key(profile, script_id)]);
        Ok(())
    }

    /// Count reported runs: `(script id, thrown message)` per script that ran. Updates memory at
    /// once and schedules one batched write ([`RUN_FLUSH_DELAY`]); unknown (uninstalled) ids are
    /// skipped. Returns how many were counted.
    pub fn record_runs_in(&self, profile: &str, runs: &[(String, Option<String>)]) -> usize {
        let mut touched = Vec::new();
        {
            let mut scripts = self.scripts.write();
            for (id, err) in runs {
                if let Some(s) = scripts.get_mut(&key(profile, id)) {
                    s.record_run(err.as_deref().map(clean_error));
                    touched.push(key(profile, id));
                }
            }
        }
        let n = touched.len();
        if n > 0 {
            self.mark_runs_dirty(touched);
        }
        n
    }

    /// Record an error for runs that were already counted (an async rejection after the first
    /// report, or an error that follows a clean report for the same document). Counts nothing.
    pub fn record_run_errors_in(&self, profile: &str, errs: &[(String, String)]) {
        let mut touched = Vec::new();
        {
            let mut scripts = self.scripts.write();
            for (id, e) in errs {
                if let Some(s) = scripts.get_mut(&key(profile, id)) {
                    s.last_error = Some(clean_error(e));
                    touched.push(key(profile, id));
                }
            }
        }
        if !touched.is_empty() {
            self.mark_runs_dirty(touched);
        }
    }

    fn mark_runs_dirty(&self, keys: Vec<(String, String)>) {
        self.dirty_runs.lock().extend(keys);
        if self.flush_scheduled.swap(true, Ordering::AcqRel) {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                let delay = Duration::from_millis(self.flush_delay_ms.load(Ordering::Relaxed));
                let (scripts, dirty, db, sched) = (
                    self.scripts.clone(),
                    self.dirty_runs.clone(),
                    self.db.clone(),
                    self.flush_scheduled.clone(),
                );
                rt.spawn(async move {
                    tokio::time::sleep(delay).await;
                    sched.store(false, Ordering::Release);
                    flush_runs(&scripts, &dirty, &db);
                });
            }
            // No runtime (a plain thread): write right away.
            Err(_) => {
                self.flush_scheduled.store(false, Ordering::Release);
                self.flush_runs();
            }
        }
    }

    /// Queue the unsaved run counters for the background writer now (also called at shutdown,
    /// before the database is synced).
    pub fn flush_runs(&self) {
        flush_runs(&self.scripts, &self.dirty_runs, &self.db);
    }

    /// Load all userscripts from the database. Rows that no longer parse (the pre-rewrite
    /// format kept `@resource`s in a `resources` map) are dropped with a log line: there is
    /// nothing to migrate them to, and a row that never loads would be re-reported forever.
    pub fn load_all(&self) -> Result<usize> {
        info!("Loading userscripts");
        let (loaded, stale): (Vec<Userscript>, Vec<String>) = self.db.read(|r| {
            let t = r.open_table(tables::USERSCRIPTS).map_err(DbError::from)?;
            let (mut out, mut stale) = (Vec::new(), Vec::new());
            for item in t.iter().map_err(DbError::from)? {
                let (k, v) = item.map_err(DbError::from)?;
                match serde_json::from_slice::<Userscript>(v.value()) {
                    Ok(s) => out.push(s),
                    Err(e) => {
                        warn!(
                            "Dropping stored userscript {} (old or unreadable format: {e})",
                            k.value()
                        );
                        stale.push(k.value().to_string());
                    }
                }
            }
            Ok::<_, Error>((out, stale))
        })?;
        if !stale.is_empty() {
            self.db.write::<_, Error>(Durability::Immediate, |t| {
                let mut tbl = t.open_table(tables::USERSCRIPTS).map_err(DbError::from)?;
                for k in &stale {
                    tbl.remove(k.as_str()).map_err(DbError::from)?;
                }
                Ok(())
            })?;
        }
        let count = loaded.len();
        {
            let mut scripts = self.scripts.write();
            for script in loaded {
                debug!("Loaded userscript: {}", script.name());
                scripts.insert(key(&script.profile, &script.id), script);
            }
        }
        let profiles: std::collections::HashSet<String> =
            self.scripts.read().keys().map(|(p, _)| p.clone()).collect();
        self.refresh_index();
        for p in profiles.iter().filter(|p| *p != DEFAULT_PROFILE) {
            self.refresh_index_for(p);
        }
        info!("Loaded {} userscripts", count);
        Ok(count)
    }

    /// Get storage instance reference
    pub fn storage(&self) -> &UserscriptStorage {
        &self.storage
    }

    /// Get storage instance as Arc (for sharing with runtime)
    pub fn storage_arc(&self) -> Arc<UserscriptStorage> {
        Arc::clone(&self.storage)
    }

    /// Persist a script
    fn save_script(&self, script: &Userscript, durability: Durability) -> Result<()> {
        let json = serde_json::to_vec(script)?;
        let k = ns(&script.profile, &script.id);
        self.db.write::<_, Error>(durability, |t| {
            t.open_table(tables::USERSCRIPTS)
                .map_err(DbError::from)?
                .insert(k.as_str(), json.as_slice())
                .map_err(DbError::from)?;
            Ok(())
        })
    }

    /// Get statistics
    pub fn stats(&self) -> UserscriptStats {
        let scripts = self.scripts.read();
        let total = scripts.len();
        let enabled = scripts.values().filter(|s| s.enabled).count();
        let disabled = total - enabled;
        let total_executions: u64 = scripts.values().map(|s| s.execution_count).sum();
        UserscriptStats {
            total_scripts: total,
            enabled_scripts: enabled,
            disabled_scripts: disabled,
            total_executions,
        }
    }
}

/// A script's namespaced key, run count, last run and last error.
type RunRow = (
    String,
    u64,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<String>,
);

/// Write the run counters of every dirty script in one deferred transaction. The stored row is
/// patched, not replaced, so a concurrent edit (enabled flag, update) is never overwritten.
fn flush_runs(
    scripts: &RwLock<HashMap<(String, String), Userscript>>,
    dirty: &parking_lot::Mutex<HashSet<(String, String)>>,
    db: &Db,
) {
    let keys: Vec<_> = std::mem::take(&mut *dirty.lock()).into_iter().collect();
    let rows: Vec<RunRow> = {
        let g = scripts.read();
        keys.iter()
            .filter_map(|k| g.get(k))
            .map(|s| {
                (
                    ns(&s.profile, &s.id),
                    s.execution_count,
                    s.last_executed,
                    s.last_error.clone(),
                )
            })
            .collect()
    };
    if rows.is_empty() {
        return;
    }
    db.defer_keep(move |t| {
        let mut tbl = t.open_table(tables::USERSCRIPTS)?;
        for (k, count, last, err) in rows {
            let Some(cur) = tbl.get(k.as_str())?.map(|v| v.value().to_vec()) else {
                continue;
            };
            let Ok(mut s) = serde_json::from_slice::<Userscript>(&cur) else {
                continue;
            };
            s.execution_count = count;
            s.last_executed = last;
            s.last_error = err;
            if let Ok(json) = serde_json::to_vec(&s) {
                tbl.insert(k.as_str(), json.as_slice())?;
            }
        }
        Ok(())
    });
}

/// Statistics about userscripts
#[derive(Debug, Clone)]
pub struct UserscriptStats {
    pub total_scripts: usize,
    pub enabled_scripts: usize,
    pub disabled_scripts: usize,
    pub total_executions: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const TEST_SCRIPT: &str = r#"
// ==UserScript==
// @name         Test Script
// @namespace    http://example.com
// @version      1.0.0
// @match        *://example.com/*
// ==/UserScript==

console.log('test');
"#;

    #[test]
    fn test_install_uninstall() {
        let temp_dir = tempdir().unwrap();
        let manager = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();

        let script_id = manager.install(TEST_SCRIPT.to_string()).unwrap();
        assert!(manager.get(&script_id).is_some());

        manager.uninstall(&script_id).unwrap();
        assert!(manager.get(&script_id).is_none());
    }

    #[test]
    fn test_get_scripts_for_url() {
        let temp_dir = tempdir().unwrap();
        let manager = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();

        manager.install(TEST_SCRIPT.to_string()).unwrap();

        let scripts = manager.get_scripts_for_url("https://example.com/page");
        assert_eq!(scripts.len(), 1);

        let scripts = manager.get_scripts_for_url("https://other.com/page");
        assert_eq!(scripts.len(), 0);
    }

    #[test]
    fn test_approve_clears_pending_and_grants_connect() {
        let temp_dir = tempdir().unwrap();
        let manager = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();
        let id = manager.install(TEST_SCRIPT.to_string()).unwrap();
        let mut s = manager.get(&id).unwrap();
        s.enabled = false;
        s.pending_approval = true;
        manager.replace_script(DEFAULT_PROFILE, s).unwrap();
        assert!(manager.get(&id).unwrap().pending_approval);

        manager
            .approve_in(DEFAULT_PROFILE, &id, true, false)
            .unwrap();
        let s = manager.get(&id).unwrap();
        assert!(s.enabled && !s.pending_approval && s.allow_connect_all);
        assert!(manager
            .approve_in(DEFAULT_PROFILE, "nope", false, false)
            .is_err());
    }

    #[test]
    fn test_enable_disable() {
        let temp_dir = tempdir().unwrap();
        let manager = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();

        let script_id = manager.install(TEST_SCRIPT.to_string()).unwrap();

        manager.set_enabled(&script_id, false).unwrap();
        let script = manager.get(&script_id).unwrap();
        assert!(!script.enabled);

        // Disabled script should not run
        let scripts = manager.get_scripts_for_url("https://example.com/page");
        assert_eq!(scripts.len(), 0);
    }

    #[test]
    fn profiles_are_isolated() {
        let temp_dir = tempdir().unwrap();
        let m = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();
        let id = m.install_in("a", TEST_SCRIPT.to_string()).unwrap();
        m.install_in("b", TEST_SCRIPT.to_string()).unwrap();
        assert!(m.get(&id).is_none());
        m.storage()
            .set_raw(&ns("a", &id), "k", serde_json::json!(1))
            .unwrap();
        assert!(m.storage().get_raw(&ns("b", &id), "k").unwrap().is_none());
        m.set_enabled_in("a", &id, false).unwrap();
        assert!(m.build_index("a", Options::default()).index.is_empty());
        assert_eq!(m.build_index("b", Options::default()).index.len(), 1);
        m.uninstall_in("a", &id).unwrap();
        assert!(m.storage().get_raw(&ns("a", &id), "k").unwrap().is_none());
        assert_eq!(m.get_all_in("b").len(), 1);
        drop(m);
        let m = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();
        m.load_all().unwrap();
        assert!(m.get_all_in("a").is_empty());
        assert_eq!(m.get_all_in("b").len(), 1);
    }

    #[test]
    fn index_handles_follow_every_refresh() {
        let temp_dir = tempdir().unwrap();
        let m = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();
        let (kids, def) = (m.index_handle("kids"), m.index_handle(DEFAULT_PROFILE));
        assert!(kids.load().is_empty() && def.load().is_empty());
        let id = m.install_in("kids", TEST_SCRIPT.to_string()).unwrap();
        m.install(TEST_SCRIPT.to_string()).unwrap();
        assert_eq!(kids.load().len(), 1, "same handle after refresh");
        assert_eq!(def.load().len(), 1);
        assert!(Arc::ptr_eq(&kids, &m.index_handle("kids")));
        m.set_enabled_in("kids", &id, false).unwrap();
        assert!(kids.load().is_empty());
    }

    #[test]
    fn per_profile_live_indexes_are_isolated() {
        let temp_dir = tempdir().unwrap();
        let m = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();
        assert!(
            m.index_for("kids").is_empty(),
            "unknown profile reads empty"
        );
        assert!(m.index_for(DEFAULT_PROFILE).is_empty());
        let id = m.install_in("kids", TEST_SCRIPT.to_string()).unwrap();
        assert_eq!(m.index_for("kids").len(), 1);
        assert!(m.index_for("guests").is_empty());
        assert!(m.index_for(DEFAULT_PROFILE).is_empty());
        assert!(m.live_index().is_empty());
        m.install(TEST_SCRIPT.to_string()).unwrap();
        assert_eq!(m.index_for(DEFAULT_PROFILE).len(), 1);
        assert_eq!(m.live_index().len(), 1);
        m.set_enabled_in("kids", &id, false).unwrap();
        assert!(m.index_for("kids").is_empty());
        assert_eq!(m.index_for(DEFAULT_PROFILE).len(), 1, "default unaffected");
        m.set_enabled_in("kids", &id, true).unwrap();
        assert_eq!(m.index_for("kids").len(), 1);
        // Indexes come back after a restart.
        drop(m);
        let m = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();
        m.load_all().unwrap();
        assert_eq!(m.index_for("kids").len(), 1);
        m.drop_profile_index("kids");
        assert!(m.index_for("kids").is_empty());
        m.refresh_index_for("kids");
        assert_eq!(m.index_for("kids").len(), 1);
    }

    #[test]
    fn delete_profile_scripts_removes_scripts_values_and_cookies() {
        let temp_dir = tempdir().unwrap();
        let m = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();
        let id = m.install_in("kids", TEST_SCRIPT.to_string()).unwrap();
        let keep = m.install_in("other", TEST_SCRIPT.to_string()).unwrap();
        m.storage()
            .set_raw(&ns("kids", &id), "k", serde_json::json!(1))
            .unwrap();
        m.storage()
            .set_raw(&ns("other", &keep), "k", serde_json::json!(2))
            .unwrap();
        let url = url::Url::parse("https://example.com/").unwrap();
        m.cookies()
            .store_response("kids", &id, &url, ["a=1"].into_iter());
        assert!(m.cookies().header_for("kids", &id, &url).is_some());
        assert!(m.delete_profile_scripts(DEFAULT_PROFILE).is_err());
        assert_eq!(m.delete_profile_scripts("kids").unwrap(), 1);
        assert!(m.get_all_in("kids").is_empty());
        assert!(m.index_for("kids").is_empty());
        assert!(m
            .storage()
            .get_raw(&ns("kids", &id), "k")
            .unwrap()
            .is_none());
        assert!(m.cookies().header_for("kids", &id, &url).is_none());
        assert_eq!(m.index_for("other").len(), 1);
        assert!(m
            .storage()
            .get_raw(&ns("other", &keep), "k")
            .unwrap()
            .is_some());
        assert_eq!(m.delete_profile_scripts("kids").unwrap(), 0);
    }

    #[test]
    fn test_load_save() {
        let temp_dir = tempdir().unwrap();
        let script_id;

        {
            // Create first manager and install script
            let manager = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();
            script_id = manager.install(TEST_SCRIPT.to_string()).unwrap();
            // manager is dropped here, closing the database
        }

        // Create new manager instance - now the lock is released
        let manager2 = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();
        manager2.load_all().unwrap();

        assert!(manager2.get(&script_id).is_some());
    }

    #[test]
    fn test_stats() {
        let temp_dir = tempdir().unwrap();
        let manager = UserscriptManager::new(temp_dir.path().to_path_buf()).unwrap();

        let script_id = manager.install(TEST_SCRIPT.to_string()).unwrap();

        let stats = manager.stats();
        assert_eq!(stats.total_scripts, 1);
        assert_eq!(stats.enabled_scripts, 1);
        assert_eq!(stats.disabled_scripts, 0);

        manager.set_enabled(&script_id, false).unwrap();

        let stats = manager.stats();
        assert_eq!(stats.enabled_scripts, 0);
        assert_eq!(stats.disabled_scripts, 1);
    }

    #[test]
    fn reported_runs_count_with_error_state_per_profile() {
        let d = tempdir().unwrap();
        let m = UserscriptManager::new(d.path().to_path_buf()).unwrap();
        let a = m.install_in("default", TEST_SCRIPT.to_string()).unwrap();
        m.install_in("work", TEST_SCRIPT.to_string()).unwrap();
        let n = m.record_runs_in(
            "default",
            &[
                (a.clone(), Some("boom\n\u{7}x\u{202e}y\u{200b}  z".into())),
                ("gone".into(), None),
            ],
        );
        assert_eq!(n, 1, "unknown ids are skipped");
        let s = m.get_in("default", &a).unwrap();
        assert_eq!(s.execution_count, 1);
        assert!(s.last_executed.is_some());
        assert_eq!(
            s.last_error.as_deref(),
            Some("boom xy z"),
            "control and bidi characters stripped, whitespace collapsed"
        );
        assert_eq!(
            m.get_in("work", &a).unwrap().execution_count,
            0,
            "profiles are separate"
        );
        m.record_runs_in("default", &[(a.clone(), None)]);
        let s = m.get_in("default", &a).unwrap();
        assert_eq!(
            (s.execution_count, s.last_error),
            (2, None),
            "a clean run clears the error"
        );
        assert_eq!(m.stats().total_executions, 2);
        m.record_runs_in("default", &[(a.clone(), Some("e".repeat(1000)))]);
        assert_eq!(
            m.get_in("default", &a).unwrap().last_error.unwrap().len(),
            MAX_ERROR_LEN
        );
    }

    #[test]
    fn run_counters_persist_without_clobbering_other_edits() {
        let d = tempdir().unwrap();
        let id;
        {
            let m = UserscriptManager::new(d.path().to_path_buf()).unwrap();
            id = m.install(TEST_SCRIPT.to_string()).unwrap();
            m.record_runs_in(
                "default",
                &[(id.clone(), Some("bad".into())), (id.clone(), None)],
            );
            m.record_runs_in("default", &[(id.clone(), Some("last".into()))]);
            // an edit made after counting (immediate write) must survive the flush
            m.set_enabled(&id, false).unwrap();
            m.flush_runs();
            m.db.flush_deferred();
        }
        let m = UserscriptManager::new(d.path().to_path_buf()).unwrap();
        m.load_all().unwrap();
        let s = m.get(&id).unwrap();
        assert_eq!(s.execution_count, 3);
        assert!(s.last_executed.is_some());
        assert_eq!(s.last_error.as_deref(), Some("last"));
        assert!(!s.enabled);
    }

    #[tokio::test]
    async fn run_flush_is_batched_and_delayed() {
        let d = tempdir().unwrap();
        let m = UserscriptManager::new(d.path().to_path_buf()).unwrap();
        m.flush_delay_ms.store(100, Ordering::Relaxed);
        let id = m.install(TEST_SCRIPT.to_string()).unwrap();
        for _ in 0..50 {
            m.record_runs_in("default", &[(id.clone(), None)]);
        }
        assert_eq!(
            m.dirty_runs.lock().len(),
            1,
            "dirty until the delayed flush"
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(m.dirty_runs.lock().is_empty(), "flushed after the delay");
        assert!(!m.flush_scheduled.load(Ordering::Acquire));
        m.db.flush_deferred();
        let row =
            m.db.read(|r| {
                let t = r.open_table(tables::USERSCRIPTS).map_err(DbError::from)?;
                let v = t.get(ns("default", &id).as_str()).map_err(DbError::from)?;
                Ok::<_, Error>(v.map(|v| v.value().to_vec()))
            })
            .unwrap()
            .unwrap();
        let s: Userscript = serde_json::from_slice(&row).unwrap();
        assert_eq!(s.execution_count, 50);
    }
}
