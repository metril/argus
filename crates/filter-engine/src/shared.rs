//! Shared adblock engine: one `Arc<Engine>` behind an `ArcSwap`.
//!
//! `adblock::Engine` is `Send + Sync` (the workspace builds it without the `single-thread`
//! feature), and every query method takes `&self`. The request path therefore does one atomic
//! load and calls the engine directly; there is no per-thread copy and no deserialization after a
//! reload. Reloads build the new engine off the request path and swap the pointer; in-flight
//! requests keep the old engine alive until they finish.
//!
//! The compiled blob is kept next to the live engine so it can be persisted
//! ([`SharedEngine::serialized`]) and so the resource library can be re-applied.

use adblock::resources::Resource;
use adblock::Engine as AdblockEngine;
use arc_swap::ArcSwap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tracing::{debug, info, warn};

use crate::compile::compile_lists;
use crate::dnsrules::DnsRules;
use crate::domainset::{DomainHit, DomainSet, Scheme};
use crate::events::{
    BlockLog, EventAction, EventMode, EventOutcome, EventRef, RequestEvent, DEFAULT_CAPACITY,
};
use crate::formats::{ExtRule, IpRange, IpSet};
use crate::matcher::{MatchResult, RequestMatcher};
use crate::precheck;
use crate::redirect_resources::builtin_redirect_resources;
use crate::stats::FilterStats;
use crate::ubo_redirects::{ScriptletPolicy, ScriptletVerdict};
use crate::variantset::GenExtras;

/// What the resource library says about a scriptlet call an extended rule makes (see
/// [`SharedEngine::scriptlet_script`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtScriptlet {
    /// The code to inject.
    Script(String),
    /// The library has the scriptlet but the rule's list is not trusted: inject nothing, and do
    /// not fall back to the page runtime either.
    NeedsTrust,
    /// Not a scriptlet the library lets a list run (unknown, or a resource uBO does not run as
    /// one): the page runtime may still know it.
    Missing,
}

impl ExtScriptlet {
    fn of(js: &str) -> Self {
        if js.is_empty() {
            Self::Missing
        } else {
            Self::Script(js.to_string())
        }
    }

    /// The code, if any.
    pub fn script(self) -> Option<String> {
        match self {
            Self::Script(s) => Some(s),
            _ => None,
        }
    }
}

/// Cosmetic resources for a page: element-hiding selectors + scriptlet JS to inject.
#[derive(Debug, Clone, Default)]
pub struct Cosmetics {
    /// CSS selectors to hide with `{ display: none !important; }`.
    pub hide_selectors: Vec<String>,
    /// JavaScript scriptlet code to inject (empty unless the scriptlet resource library is loaded).
    pub injected_script: String,
    /// JSON-encoded procedural cosmetic filters (`:has-text`, `:matches-css`, `:upward`, actions,
    /// etc.) to be evaluated client-side.
    pub procedural_actions: Vec<String>,
    /// True if this page is excepted from generic (class/id) hiding.
    pub generichide: bool,
    /// Selectors the page's `site#@#selector` rules except, so another engine's hides of the
    /// same selector can be cancelled (see `merge_cosmetics` in proxy-core).
    pub exceptions: Vec<String>,
}

/// IP-literal host matcher (CIDR lists cannot be hostname rules); `allow` wins over `block`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpFilter {
    pub block: IpSet,
    pub allow: IpSet,
}

impl IpFilter {
    pub fn from_ranges(block: &[IpRange], allow: &[IpRange]) -> Self {
        Self {
            block: IpSet::from_ranges(block),
            allow: IpSet::from_ranges(allow),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.block.is_empty()
    }
}

/// Outcome of loading a resource library: how many resources are served and which were dropped
/// by validation (see [`crate::validate_resources`]), with the reason.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceReport {
    pub loaded: usize,
    pub dropped: Vec<crate::scriptlet_resources::DroppedResource>,
}

/// Handle to the live compiled engine, shared by all workers via `Arc<SharedEngine>`.
pub struct SharedEngine {
    /// The live engine generation (engine + opaque companion data). Readers do one `load()`;
    /// writers swap in a fully built generation.
    engine: ArcSwap<Generation>,
    /// Source of [`Generation::id`].
    next_gen: std::sync::atomic::AtomicU64,
    /// Serialized form of the installed rules (empty = empty engine).
    blob: ArcSwap<Vec<u8>>,
    /// Extended rules the engine cannot express (hand-off for later phases).
    ext_rules: ArcSwap<Vec<ExtRule>>,
    /// Blocked / allowed IP ranges, checked for requests to IP-literal hosts.
    ip_filter: ArcSwap<IpFilter>,
    /// Pure domain / exact-host block rules kept out of the engine (see [`crate::domainset`]).
    domains: ArcSwap<DomainSet>,
    /// Ring of recent block events.
    block_log: Arc<BlockLog>,
    /// Master on/off switch, shared (see [`Self::enabled_flag`]) so the web UI toggle is live.
    enabled: Arc<AtomicBool>,
    /// User-loaded scriptlet/redirect resource library (overrides built-ins by name).
    resources: ArcSwap<Vec<Resource>>,
    /// What the library lets lists run (see [`ScriptletPolicy`]); swapped with `resources`.
    policy: ArcSwap<ScriptletPolicy>,
    /// What the last [`Self::set_resources_from_json`] kept and dropped.
    resource_report: ArcSwap<ResourceReport>,
    /// The redirect resources (user library plus built-ins) as the engine serves them, for
    /// `$redirect` rules the extended index matches; built on first use, together with the library
    /// it was built from so a stale build can never be served (see [`Self::redirect_store`]).
    redirect_store: ArcSwap<Option<RedirectStore>>,
    /// Generated scriptlet code per call (empty when the library has no such scriptlet); cleared
    /// whenever the library changes. See [`Self::scriptlet_script`].
    scriptlet_cache: Mutex<std::collections::HashMap<String, Arc<str>>>,
    /// The `site#@#+js(x)` exceptions of an overlay, for cancelling another engine's scriptlets.
    script_exc: std::sync::OnceLock<ScriptletExceptions>,
    /// What a host with no rules of its own gets (see [`Self::generic_cosmetics`]), with the id
    /// of the generation it was computed from.
    generic_cache: ArcSwap<Option<(u64, Arc<std::collections::HashSet<String>>)>>,
    /// The engine of the generation's overlap rules (see [`Self::site_overlap`]), with the id of
    /// the generation it was built from; `None` inside when the build has none.
    #[allow(clippy::type_complexity)]
    overlap_cache: ArcSwap<Option<(u64, Option<Arc<AdblockEngine>>)>>,
    /// Serializes writers (install / resource load); never taken on the request path.
    write_lock: Mutex<()>,
    /// Shared, thread-safe blocking statistics.
    stats: FilterStats,
}

/// One installed engine together with data built from the same rules (the extended-rule index),
/// swapped as a unit: a reader holding a `Generation` never sees a mix of builds.
/// How far a `$genericblock` exception reaches (AdGuard: an `$important` exception outranks the
/// `$important` generic blocks too, a plain one does not).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GenericOff {
    /// Generic blocking rules are left out, except the `$important` ones.
    Normal,
    /// Generic blocking rules are left out, `$important` ones included.
    Important,
}

pub struct Generation {
    pub engine: Arc<AdblockEngine>,
    /// Companion built from the same build, opaque here (downcast by the owner of the type).
    pub aux: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// The list of each compiled rule of this build (see [`crate::origins`]).
    pub origins: Arc<crate::origins::RuleOrigins>,
    /// The pure domain rules of this build: part of the generation, so a reader holding it
    /// cannot see another build's set (the separate [`SharedEngine::domains`] swap lags it).
    pub domains: Arc<DomainSet>,
    /// The build's network rules minus the generic blocking ones, serialized (empty: none were
    /// left out). A page covered by a `$genericblock` exception is judged by this engine.
    specific_blob: Arc<Vec<u8>>,
    /// [`Self::specific_blob`] as an engine, built by the first page a `$genericblock` exception
    /// covers: a profile with no such exception keeps the serialized bytes and never builds it.
    specific: std::sync::OnceLock<Option<Arc<AdblockEngine>>>,
    /// The thread that built [`Self::specific`] (a diagnostic: tests check it was not a worker).
    specific_by: std::sync::OnceLock<std::thread::ThreadId>,
    /// An engine of just this build's `@@...$document` exceptions, built on first use (see
    /// [`SharedEngine::document_exception`]).
    doc_engine: std::sync::OnceLock<Option<Arc<AdblockEngine>>>,
    /// The build's browser-variant overlays and DNS rules (empty for most builds).
    extras: Arc<GenExtras>,
    /// Strictly increasing per install; equal ids mean the same build.
    pub id: u64,
}

impl Drop for Generation {
    /// Hand the heavy parts to the reaper: the last request-side reference must not free them.
    fn drop(&mut self) {
        if let Some(aux) = self.aux.take() {
            crate::reaper::retire(aux);
        }
        if let Some(Some(e)) = self.specific.take() {
            crate::reaper::retire(e);
        }
        if let Some(Some(e)) = self.doc_engine.take() {
            crate::reaper::retire(e);
        }
        crate::reaper::retire(std::mem::take(&mut self.extras));
        // A shared empty engine takes the real one's place so it can move out of `self`.
        static EMPTY: std::sync::OnceLock<Arc<AdblockEngine>> = std::sync::OnceLock::new();
        let empty = EMPTY.get_or_init(|| build_engine(&[], &[])).clone();
        crate::reaper::retire(std::mem::replace(&mut self.engine, empty));
    }
}

impl Generation {
    /// Does this build hold an `@@...$document` exception? Without one no page is excepted by
    /// the engine (see [`SharedEngine::document_exception`]).
    pub fn has_document_exceptions(&self) -> bool {
        self.origins.has_document_exceptions()
    }

    /// The engine of this build's `@@...$document` exceptions alone: the main engine reports no
    /// exception when an `$important` rule of the lists matches the page, which must not hide a
    /// page-level exception (AdGuard: `$important` is ignored on a document-level exception).
    fn doc_engine(&self) -> Option<&Arc<AdblockEngine>> {
        self.doc_engine
            .get_or_init(|| {
                let rules = self.origins.document_exceptions();
                if rules.is_empty() {
                    return None;
                }
                // `true` keeps the rule text: the lookup reports the exception by its raw rule.
                let mut set = adblock::lists::FilterSet::new(true);
                set.add_filters(rules, adblock::lists::ParseOptions::default());
                Some(Arc::new(AdblockEngine::from_filter_set(set, true)))
            })
            .as_ref()
    }

    /// Does this build have generic blocking rules to leave out on a `$genericblock` page?
    pub fn has_specific(&self) -> bool {
        !self.specific_blob.is_empty()
    }

    /// The thread that built the second engine, if it is built.
    #[doc(hidden)]
    pub fn specific_built_by(&self) -> Option<std::thread::ThreadId> {
        self.specific_by.get().copied()
    }

    /// Is the second engine built already? (Else the next page a `$genericblock` exception covers
    /// builds it: see [`SharedEngine::ensure_specific`].)
    pub fn specific_ready(&self) -> bool {
        self.specific.get().is_some()
    }

    /// The engine of the rules that stay in force on a `$genericblock` page (see
    /// [`Self::has_specific`]), built on first use with the loaded resources; `None` when the
    /// blob does not load (logged once): the caller keeps the verdict it has.
    fn specific_engine(&self, resources: &[Resource]) -> Option<&Arc<AdblockEngine>> {
        self.specific
            .get_or_init(|| match try_build_engine(&self.specific_blob, resources) {
                Ok(e) => {
                    let _ = self.specific_by.set(std::thread::current().id());
                    Some(e)
                }
                Err(e) => {
                    warn!("The engine for $genericblock pages does not load: {e}");
                    None
                }
            })
            .as_ref()
    }

    /// Does this build have rules for some browser variants only (see [`crate::variant`])?
    pub fn has_variants(&self) -> bool {
        !self.extras.variants.is_empty()
    }

    /// The build's DNS rules (`$dnsrewrite`, `$dnstype`, ...; see [`crate::dnsrules`]).
    pub fn dns(&self) -> &Arc<DnsRules> {
        &self.extras.dns
    }

    /// The build's variant overlays and DNS rules, as built (for persisting).
    pub fn extras(&self) -> &Arc<GenExtras> {
        &self.extras
    }

    /// Scriptlet exception texts (`name, arg, ...`) of the base's rules and the overlays that a
    /// browser of `variant` sees, that cover the page at `url`; an empty text excepts every
    /// scriptlet. Nothing is looked up for a build without overlays.
    pub fn variant_scriptlet_exceptions(&self, url: &str, variant: u8) -> Vec<String> {
        if self.extras.variants.is_empty() {
            return Vec::new();
        }
        self.extras.variants.scriptlet_exceptions(url, variant)
    }

    /// The companion data as `T`, if present and of that type.
    pub fn aux<T: std::any::Any + Send + Sync>(&self) -> Option<&T> {
        self.aux.as_deref().and_then(|a| a.downcast_ref::<T>())
    }
}

impl Default for SharedEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// Deserialize `blob` (if non-empty) and apply built-in plus user resources. CPU-bound: call it
/// from `spawn_blocking` for large lists.
pub fn build_engine(blob: &[u8], user_resources: &[Resource]) -> Arc<AdblockEngine> {
    match try_build_engine(blob, user_resources) {
        Ok(e) => e,
        Err(e) => {
            warn!("{e}; using empty engine");
            apply_resources(AdblockEngine::default(), user_resources)
        }
    }
}

/// Like [`build_engine`] but reports a blob that fails to deserialize instead of falling back to
/// an empty engine.
pub fn try_build_engine(
    blob: &[u8],
    user_resources: &[Resource],
) -> Result<Arc<AdblockEngine>, String> {
    let mut engine = AdblockEngine::default();
    if !blob.is_empty() {
        engine
            .deserialize(blob)
            .map_err(|e| format!("failed to deserialize filter engine: {e:?}"))?;
    }
    Ok(apply_resources(engine, user_resources))
}

fn merged_resources(user_resources: &[Resource]) -> Vec<Resource> {
    // The reserved marks are policy data, never names the engine can resolve.
    let mut all: Vec<Resource> = crate::ubo_redirects::without_flags(user_resources);
    for mut b in builtin_redirect_resources() {
        // The library wins by name and alias; a built-in only loses the aliases it clashes
        // with (a name clash would make the engine reject the whole resource).
        let taken = |id: &String| all.iter().any(|r| r.name == *id || r.aliases.contains(id));
        if taken(&b.name) {
            continue;
        }
        b.aliases.retain(|a| !taken(a));
        all.push(b);
    }
    all
}

fn apply_resources(mut engine: AdblockEngine, user_resources: &[Resource]) -> Arc<AdblockEngine> {
    engine.use_resources(merged_resources(user_resources));
    Arc::new(engine)
}

/// Build a small engine from a profile's custom overlay rules (adblock syntax), or `None` when
/// `rules` has no rules. The text is treated as trusted custom rules, exactly like the global
/// custom rules. CPU-bound: call from `spawn_blocking`.
///
/// The engine runs network, cosmetic and exception rules. Extended rules (`$replace`,
/// `$urltransform`, `#%#` scripts, snippets, scriptlets needing the extended index) are kept in
/// [`SharedEngine::ext_rules`] for the caller to index (the proxy gives the overlay an extended-rule
/// index of its own); the engine does not apply them.
///
/// The result has its own statistics and no block log; the caller records matches itself.
pub fn overlay_from_rules(rules: &str) -> Result<Option<Arc<SharedEngine>>, String> {
    overlay_with(rules, || SharedEngine::with_event_capacity(0))
}

/// [`overlay_from_rules`] over an engine that records into `base`'s statistics and block log and
/// obeys its master switch.
pub fn overlay_from_rules_shared(
    rules: &str,
    base: &SharedEngine,
) -> Result<Option<Arc<SharedEngine>>, String> {
    overlay_with(rules, || {
        SharedEngine::with_shared(
            base.stats_handle(),
            base.block_log_handle(),
            base.enabled_flag(),
        )
    })
}

/// The scriptlet exceptions (`hosts#@#+js(args)`) of an overlay's text. A scriptlet exception
/// can only cancel a scriptlet of its own engine inside adblock-rust, so the overlay keeps them
/// to cancel the lists' engine's too: a probe engine holds one marker hide rule per exception
/// (the engine's own host matching decides which apply to a page).
struct ScriptletExceptions {
    probe: Arc<SharedEngine>,
    /// The exception's scriptlet text (`name, arg, ...`; empty: every scriptlet of the page).
    args: Vec<String>,
}

fn scriptlet_exceptions_of(rules: &str) -> Option<ScriptletExceptions> {
    let mut args = Vec::new();
    let mut probe = String::new();
    for line in rules.lines().map(str::trim) {
        let Some((hosts, rest)) = line.split_once("#@#+js(") else {
            continue;
        };
        let Some(inner) = rest.strip_suffix(')') else {
            continue;
        };
        probe.push_str(&format!("{hosts}##[argus-sx-{}]\n", args.len()));
        args.push(inner.trim().to_string());
    }
    if args.is_empty() {
        return None;
    }
    let probe = overlay_from_rules(&probe).ok().flatten()?;
    Some(ScriptletExceptions { probe, args })
}

fn overlay_with(
    rules: &str,
    make: impl FnOnce() -> SharedEngine,
) -> Result<Option<Arc<SharedEngine>>, String> {
    // Cheap guard for text with nothing in it (blank lines, `!` comments); whether a `#` line is a
    // rule (`#%#`, `#$#`, `#?#`, `#@#` as well as `##`) or a comment is the parser's to say.
    if !rules
        .lines()
        .map(str::trim)
        .any(|l| !l.is_empty() && !l.starts_with('!'))
    {
        return Ok(None);
    }
    let mut built = crate::build_set(&[crate::ListInput {
        id: crate::origins::OVERLAY_ID.into(),
        content: rules.to_string(),
        format: crate::ListFormat::Abp,
        allowlist: false,
        trusted: true,
        includes: Default::default(),
        source_url: None,
    }]);
    // Nothing the parser took as a rule: no overlay.
    if built
        .reports
        .first()
        .is_none_or(|r| r.network + r.cosmetic + r.ext == 0)
    {
        return Ok(None);
    }
    let engine = make();
    let live = try_build_engine(&built.blob, &engine.resources())?;
    // The text is trusted (see above): its extended rules carry the flag the list service sets.
    let mut ext = built.ext;
    for e in &mut ext {
        e.trusted = true;
    }
    let extras = GenExtras::from_parts(
        std::mem::take(&mut built.variants),
        std::mem::take(&mut built.base_sx),
        &ext,
    );
    engine.install_set_extras(
        Arc::new(built.blob),
        Arc::new(built.specific),
        live,
        None,
        Arc::new(ext),
        Arc::new(built.ip),
        Arc::new(built.domains),
        Arc::new(built.origins),
        extras,
    );
    engine.warm_variants(&engine.generation());
    if let Some(x) = scriptlet_exceptions_of(rules) {
        let _ = engine.script_exc.set(x);
    }
    Ok(Some(Arc::new(engine)))
}

/// A built redirect table and the exact library (by identity) it was built from.
type RedirectStore = (Arc<Vec<Resource>>, Arc<adblock::resources::ResourceStorage>);

/// What the rule text of a block by the IP-range lists starts with (they are not filter rules).
const IP_LIST_RULE: &str = "ip-list:";

/// URL probed by [`SharedEngine::site_off`]; the sentinel rule `||adblock.invalid^` blocks it.
pub const SITE_OFF_PROBE: &str = "https://adblock.invalid/__site_off__";

impl SharedEngine {
    /// Create an empty shared engine (allows everything until rules are installed).
    pub fn new() -> Self {
        Self::with_event_capacity(DEFAULT_CAPACITY)
    }

    /// Like [`Self::new`] with a recent-blocked ring of `capacity` events (0 disables it).
    pub fn with_event_capacity(capacity: usize) -> Self {
        Self::with_shared(
            FilterStats::new(),
            Arc::new(BlockLog::new(capacity)),
            Arc::new(AtomicBool::new(true)),
        )
    }

    /// An empty engine that records into the given statistics and block log and obeys the given
    /// master switch, so several engines (one per list set) share them: counters, the recent
    /// blocked ring and the on/off toggle stay global.
    pub fn with_shared(stats: FilterStats, log: Arc<BlockLog>, enabled: Arc<AtomicBool>) -> Self {
        Self {
            engine: ArcSwap::new(Arc::new(Generation {
                engine: build_engine(&[], &[]),
                aux: None,
                origins: Arc::default(),
                domains: Arc::new(DomainSet::empty()),
                specific_blob: Arc::default(),
                specific_by: std::sync::OnceLock::new(),
                specific: std::sync::OnceLock::new(),
                doc_engine: std::sync::OnceLock::new(),
                extras: Arc::default(),
                id: 0,
            })),
            next_gen: std::sync::atomic::AtomicU64::new(1),
            blob: ArcSwap::new(Arc::new(Vec::new())),
            ext_rules: ArcSwap::new(Arc::new(Vec::new())),
            ip_filter: ArcSwap::new(Arc::new(IpFilter::default())),
            domains: ArcSwap::new(Arc::new(DomainSet::empty())),
            block_log: log,
            enabled,
            resources: ArcSwap::new(Arc::new(Vec::new())),
            policy: ArcSwap::new(Arc::new(ScriptletPolicy::default())),
            resource_report: ArcSwap::new(Arc::new(ResourceReport::default())),
            redirect_store: ArcSwap::new(Arc::new(None)),
            scriptlet_cache: Mutex::default(),
            script_exc: std::sync::OnceLock::new(),
            generic_cache: ArcSwap::new(Arc::new(None)),
            overlap_cache: ArcSwap::new(Arc::new(None)),
            write_lock: Mutex::new(()),
            stats,
        }
    }

    /// The shared block log (pass to [`Self::with_shared`]).
    pub fn block_log_handle(&self) -> Arc<BlockLog> {
        self.block_log.clone()
    }

    /// Load the scriptlet/redirect resource library from a JSON array of uBO-compatible resources
    /// (e.g. Brave's `resources.json`) and rebuild the engine. Returns the number served.
    ///
    /// Every JavaScript resource is validated first (see [`crate::validate_resources`]): one that
    /// does not parse, or whose dependencies do not resolve, is dropped and listed in
    /// [`Self::resource_report`] instead of being served.
    pub fn set_resources_from_json(&self, json: &str) -> Result<usize, serde_json::Error> {
        let parsed: Vec<Resource> = serde_json::from_str(json)?;
        let v = crate::scriptlet_resources::validate_resources(parsed);
        let resources = v.resources;
        let n = resources.len();
        for d in v.dropped.iter().take(20) {
            warn!("Dropped scriptlet resource `{}`: {}", d.name, d.reason);
        }
        if v.dropped.len() > 20 {
            warn!("... and {} more dropped resources", v.dropped.len() - 20);
        }
        let _g = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.resource_report.store(Arc::new(ResourceReport {
            loaded: n,
            dropped: v.dropped,
        }));
        self.policy
            .store(Arc::new(ScriptletPolicy::from_resources(&resources)));
        self.resources.store(Arc::new(resources));
        self.scriptlet_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let cur = self.engine.load_full();
        crate::reaper::retire(self.engine.swap(Arc::new(Generation {
            engine: build_engine(&self.blob.load(), &self.resources.load()),
            aux: cur.aux.clone(),
            origins: cur.origins.clone(),
            domains: cur.domains.clone(),
            specific_blob: cur.specific_blob.clone(),
            specific: std::sync::OnceLock::new(),
            specific_by: std::sync::OnceLock::new(),
            doc_engine: std::sync::OnceLock::new(),
            // The overlays' engines are built again with the new library.
            extras: Arc::new(cur.extras.rebuilt()),
            id: self.next_gen.fetch_add(1, Ordering::Relaxed),
        })));
        info!("Loaded {n} scriptlet/redirect resources");
        Ok(n)
    }

    /// Does an exception rule (`@@...`) of this engine match `q`? The engine itself reports an
    /// exception only inside a verdict that would otherwise block; this asks for it alone.
    pub fn request_exception(&self, q: &Query<'_>) -> bool {
        if !self.enabled.load(Ordering::Relaxed) {
            return false;
        }
        q.request().is_some_and(|request| {
            self.engine
                .load()
                .engine
                .check_network_request_subset(request, true, true)
                .exception
                .is_some()
        })
    }

    /// The `$redirect-rule` resource this engine would answer `q` with if something else blocked
    /// it, as a `data:` URI (`None`: no such rule, an exception covers the request, or the
    /// resource is missing or a scriptlet). The engine itself reports it only inside a verdict it
    /// blocked; this asks for it as if another filter (here: an extended rule it cannot see) had
    /// matched.
    pub fn redirect_rule_uri(&self, q: &Query<'_>) -> Option<String> {
        if !self.enabled.load(Ordering::Relaxed) {
            return None;
        }
        let request = q.request()?;
        let r = self
            .engine
            .load()
            .engine
            .check_network_request_subset(request, true, true);
        if r.exception.is_some() {
            return None;
        }
        let uri = r.redirect?;
        let res = crate::MatchResult::redirect(uri.clone(), "").redirect_resource()?;
        (!crate::ubo_redirects::looks_like_scriptlet(&res.body)).then_some(uri)
    }

    /// The `$redirect` resource `name` (or an alias of it) as a `data:` URI, exactly as the engine
    /// serves it for a rule it matches itself: same library, same built-ins, same content type.
    /// `None` when no such resource exists, or the name resolves to a scriptlet (never served as
    /// a stub).
    pub fn redirect_uri(&self, name: &str) -> Option<String> {
        let store = self.redirect_store(self.resources.load_full());
        let uri = store.get_redirect_resource(name)?;
        let res = crate::MatchResult::redirect(uri.clone(), name).redirect_resource()?;
        (!crate::ubo_redirects::looks_like_scriptlet(&res.body)).then_some(uri)
    }

    /// The redirect table for `library`: the cached one when it was built from this very library
    /// (`Arc::ptr_eq`), else a fresh build that replaces the cache. A caller holding a library
    /// that was replaced meanwhile only caches its own build under its own tag, so the next caller
    /// with the current library rebuilds: stale resources are never served.
    fn redirect_store(
        &self,
        library: Arc<Vec<Resource>>,
    ) -> Arc<adblock::resources::ResourceStorage> {
        if let Some((built_from, store)) = &**self.redirect_store.load() {
            if Arc::ptr_eq(built_from, &library) {
                return store.clone();
            }
        }
        let store = Arc::new(adblock::resources::ResourceStorage::from_backend(
            adblock::resources::InMemoryResourceStorage::from_resources(merged_resources(&library)),
        ));
        self.redirect_store
            .store(Arc::new(Some((library, store.clone()))));
        store
    }

    /// JavaScript for one scriptlet call (`name` and its arguments, uBO spelling) from the loaded
    /// resource library, as the engine would emit it for a rule on a host. Used for rules the
    /// engine cannot hold (generic `##+js(...)`, rules with modifiers, AdGuard spellings).
    ///
    /// This is a second door into injection next to the compile gate, so it applies the same
    /// [`ScriptletPolicy::verdict`] with the trust of the rule's own list (`trusted`): a name the
    /// policy refuses is never returned, whatever the resource's own permission says.
    pub fn scriptlet_script(&self, name: &str, args: &[String], trusted: bool) -> ExtScriptlet {
        let first = self.scriptlet_call(name, args, trusted);
        // A name that needs trust is refused for this list whatever it routes to.
        if matches!(first, ExtScriptlet::Script(_) | ExtScriptlet::NeedsTrust) {
            return first;
        }
        // An AdGuard spelling the converter did not rewrite (the rule came in as written): the
        // same route as the converter takes (endorsed uBO alias, uBO's own name, else `ag:`).
        let rest: Vec<&str> = args.iter().map(String::as_str).collect();
        let second = match crate::formats::scriptlet_target(name, &rest) {
            Some(target) if target != name.trim() => self.scriptlet_call(&target, args, trusted),
            _ => ExtScriptlet::Missing,
        };
        second
    }

    fn scriptlet_call(&self, name: &str, args: &[String], trusted: bool) -> ExtScriptlet {
        let bare = name.trim().trim_end_matches(".js");
        match self.policy.load().verdict(bare, trusted) {
            ScriptletVerdict::Runs => {}
            ScriptletVerdict::NeedsTrust => return ExtScriptlet::NeedsTrust,
            ScriptletVerdict::Unsupported => return ExtScriptlet::Missing,
        }
        let Ok(call) = crate::formats::scriptlet_call_text(bare, args) else {
            return ExtScriptlet::Missing;
        };
        let key = format!("{}{call}", if trusted { "T" } else { "U" });
        {
            let c = self
                .scriptlet_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(v) = c.get(&key) {
                return ExtScriptlet::of(v);
            }
        }
        let rule = format!("argus-scriptlet.invalid##+js({call})");
        let mut set = adblock::lists::FilterSet::new(false);
        let js = set
            .add_filter(
                &rule,
                adblock::lists::ParseOptions {
                    // The resource says whether it needs trust; adblock-rust withholds it
                    // from rules parsed without the permission.
                    permissions: if trusted {
                        crate::scriptlet_resources::TRUSTED_PERMISSION
                    } else {
                        Default::default()
                    },
                    ..Default::default()
                },
            )
            .ok()
            .map(|_| {
                let mut e = AdblockEngine::from_filter_set(set, false);
                e.use_resources(merged_resources(&self.resources.load()));
                e.url_cosmetic_resources("https://argus-scriptlet.invalid/")
                    .injected_script
            })
            .unwrap_or_default();
        let mut c = self
            .scriptlet_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if c.len() >= 1024 {
            c.clear();
        }
        let js: Arc<str> = Arc::from(js.as_str());
        c.insert(key, js.clone());
        ExtScriptlet::of(&js)
    }

    /// The code the engine emits for the scriptlet call `text` (the inside of a rule's `+js(...)`,
    /// as written), parsed by adblock-rust itself: its argument splitting, unquoting and alias
    /// resolution, so the result is byte-for-byte what a list rule written the same way gets.
    /// `None`: not a scriptlet the loaded library has.
    pub fn scriptlet_for_text(&self, text: &str) -> Option<String> {
        let mut set = adblock::lists::FilterSet::new(false);
        set.add_filter(
            &format!("argus-scriptlet.invalid##+js({text})"),
            adblock::lists::ParseOptions {
                permissions: crate::scriptlet_resources::TRUSTED_PERMISSION,
                ..Default::default()
            },
        )
        .ok()?;
        let mut e = AdblockEngine::from_filter_set(set, false);
        e.use_resources(merged_resources(&self.resources.load()));
        let js = e
            .url_cosmetic_resources("https://argus-scriptlet.invalid/")
            .injected_script;
        (!js.is_empty()).then_some(js)
    }

    /// What the loaded library lets lists run (see [`ScriptletPolicy`]); the same policy the
    /// builds and the extended-rule path apply.
    pub fn scriptlet_policy(&self) -> Arc<ScriptletPolicy> {
        self.policy.load_full()
    }

    /// Serve `library` (the list service's, for the engines of list sets): the code `+js()`
    /// resolves from, and the policy that decides what runs. No rebuild: call it together with
    /// installing rules compiled under that same library, never before.
    pub fn adopt_library(&self, library: Arc<Vec<Resource>>, report: Arc<ResourceReport>) {
        let _g = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.policy
            .store(Arc::new(ScriptletPolicy::from_resources(&library)));
        self.resources.store(library);
        self.resource_report.store(report);
        self.scriptlet_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// What the last resource-library load kept and dropped.
    pub fn resource_report(&self) -> Arc<ResourceReport> {
        self.resource_report.load_full()
    }

    /// The scriptlet/redirect resources currently loaded (pass to [`build_engine`] off-thread).
    pub fn resources(&self) -> Arc<Vec<Resource>> {
        self.resources.load_full()
    }

    /// Install a freshly compiled, serialized engine (from [`compile_engine`]) and swap it in.
    ///
    /// Deserializes on the calling thread; from async code use `spawn_blocking`, or build with
    /// [`build_engine`] there and call [`Self::install_built`].
    pub fn install(&self, serialized: Vec<u8>) {
        let engine = build_engine(&serialized, &self.resources.load());
        self.install_built(Arc::new(serialized), engine);
    }

    /// Swap in an engine already built from `blob` by [`build_engine`] (no work on this thread).
    pub fn install_built(&self, blob: Arc<Vec<u8>>, engine: Arc<AdblockEngine>) {
        self.install_full(blob, engine, Arc::default(), Arc::default());
    }

    /// Like [`Self::install_built`], also replacing the extended-rule list and IP filter. The
    /// domain set is emptied (all rules are expected to be in the engine).
    pub fn install_full(
        &self,
        blob: Arc<Vec<u8>>,
        engine: Arc<AdblockEngine>,
        ext: Arc<Vec<ExtRule>>,
        ip: Arc<IpFilter>,
    ) {
        self.install_set(blob, engine, ext, ip, Arc::default());
    }

    /// Install everything a build produced: engine, extended rules, IP filter and domain set,
    /// swapped in one writer critical section.
    pub fn install_set(
        &self,
        blob: Arc<Vec<u8>>,
        engine: Arc<AdblockEngine>,
        ext: Arc<Vec<ExtRule>>,
        ip: Arc<IpFilter>,
        domains: Arc<DomainSet>,
    ) {
        self.install_set_with(blob, engine, None, ext, ip, domains, Arc::default());
    }

    /// [`Self::install_set`] plus companion data (`aux`) swapped atomically with the engine.
    #[allow(clippy::too_many_arguments)]
    pub fn install_set_with(
        &self,
        blob: Arc<Vec<u8>>,
        engine: Arc<AdblockEngine>,
        aux: Option<Arc<dyn std::any::Any + Send + Sync>>,
        ext: Arc<Vec<ExtRule>>,
        ip: Arc<IpFilter>,
        domains: Arc<DomainSet>,
        origins: Arc<crate::origins::RuleOrigins>,
    ) {
        self.install_set_full(blob, Arc::default(), engine, aux, ext, ip, domains, origins);
    }

    /// [`Self::install_set_with`] plus the build's `specific` blob (see
    /// [`crate::BuiltSet::specific`]; empty: nothing to leave out on a `$genericblock` page).
    #[allow(clippy::too_many_arguments)]
    pub fn install_set_full(
        &self,
        blob: Arc<Vec<u8>>,
        specific: Arc<Vec<u8>>,
        engine: Arc<AdblockEngine>,
        aux: Option<Arc<dyn std::any::Any + Send + Sync>>,
        ext: Arc<Vec<ExtRule>>,
        ip: Arc<IpFilter>,
        domains: Arc<DomainSet>,
        origins: Arc<crate::origins::RuleOrigins>,
    ) {
        self.install_set_extras(
            blob,
            specific,
            engine,
            aux,
            ext,
            ip,
            domains,
            origins,
            GenExtras::default(),
        );
    }

    /// [`Self::install_set_full`] plus the build's browser-variant overlays and DNS rules,
    /// swapped in with the engine.
    #[allow(clippy::too_many_arguments)]
    pub fn install_set_extras(
        &self,
        blob: Arc<Vec<u8>>,
        specific: Arc<Vec<u8>>,
        engine: Arc<AdblockEngine>,
        aux: Option<Arc<dyn std::any::Any + Send + Sync>>,
        ext: Arc<Vec<ExtRule>>,
        ip: Arc<IpFilter>,
        domains: Arc<DomainSet>,
        origins: Arc<crate::origins::RuleOrigins>,
        extras: GenExtras,
    ) {
        let _g = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = blob.len();
        let n = domains.len();
        let gen_domains = domains.clone();
        // Old values go to the reaper: a request may still hold them, and whoever drops last
        // must not free a large structure on a request thread.
        crate::reaper::retire(self.blob.swap(blob));
        crate::reaper::retire(self.engine.swap(Arc::new(Generation {
            engine,
            aux,
            origins,
            domains: gen_domains,
            specific_blob: specific,
            specific: std::sync::OnceLock::new(),
            specific_by: std::sync::OnceLock::new(),
            doc_engine: std::sync::OnceLock::new(),
            extras: Arc::new(extras),
            id: self.next_gen.fetch_add(1, Ordering::Relaxed),
        })));
        crate::reaper::retire(self.ext_rules.swap(ext));
        crate::reaper::retire(self.ip_filter.swap(ip));
        crate::reaper::retire(self.domains.swap(domains));
        info!("Installed compiled filter engine ({bytes} bytes, {n} domain-set entries)");
    }

    /// The installed domain set.
    pub fn domains(&self) -> Arc<DomainSet> {
        self.domains.load_full()
    }

    /// The most recent blocked requests, newest first (at most `limit`, at most the ring
    /// capacity).
    pub fn recent_blocked(&self, limit: usize) -> Vec<RequestEvent> {
        self.block_log.recent(limit)
    }

    /// Keep query strings in the recent-blocked ring (default off: they may hold secrets).
    pub fn set_recent_keep_query(&self, keep: bool) {
        self.block_log.set_keep_query(keep);
    }

    /// Resize the request log's rings live (newest entries kept when shrinking).
    pub fn set_event_capacity(&self, capacity: usize) {
        self.block_log.set_capacity(capacity);
    }

    /// Capacity of the recent-blocked ring.
    pub fn recent_blocked_capacity(&self) -> usize {
        self.block_log.capacity()
    }

    /// Record a block that happened outside [`Self::check`] (for example a request the proxy
    /// refused for another reason) in the recent-blocked ring.
    pub fn record_block(&self, event: &RequestEvent) {
        self.block_log.record_event(&EventRef {
            action: EventAction::Blocked,
            method: &event.method,
            url: &event.url,
            source_host: &event.source_host,
            request_type: &event.request_type,
            rule: event.rule.as_deref().unwrap_or(""),
            list_id: event.list_id.as_deref(),
            client: event.client.as_deref(),
            status: event.status,
            mode: event.mode,
            error_kind: event.error_kind,
            cert_fp: event.cert_fp.as_deref(),
            outcome: event.outcome,
            session: None,
        });
    }

    /// Recent events of every action (newest first, at most `limit`).
    pub fn recent_requests(&self, limit: usize) -> Vec<RequestEvent> {
        self.block_log.recent_all(limit)
    }

    /// Live request events from now on.
    pub fn subscribe_requests(
        &self,
    ) -> tokio::sync::broadcast::Receiver<std::sync::Arc<crate::events::LiveEvent>> {
        self.block_log.subscribe()
    }

    /// Record a request event (allowed, errored, ...) in the request log and live broadcast.
    pub fn record_request(&self, event: &EventRef<'_>) {
        self.block_log.record_event(event);
    }

    /// Extended rules (`$replace`, HTML filters, ...) found in the installed lists.
    pub fn ext_rules(&self) -> Arc<Vec<ExtRule>> {
        self.ext_rules.load_full()
    }

    /// The installed IP block / allow ranges.
    pub fn ip_filter(&self) -> Arc<IpFilter> {
        self.ip_filter.load_full()
    }

    /// The serialized rules currently installed (for persisting to disk).
    pub fn serialized(&self) -> Arc<Vec<u8>> {
        self.blob.load_full()
    }

    /// The live engine (one atomic load + refcount bump).
    pub fn engine(&self) -> Arc<AdblockEngine> {
        self.engine.load().engine.clone()
    }

    /// Replace the companion data of the live generation, keeping its engine and everything else
    /// (a profile's rules get an index of the exceptions that need one this way).
    pub fn set_aux(&self, aux: Option<Arc<dyn std::any::Any + Send + Sync>>) {
        let _g = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let cur = self.engine.load_full();
        let specific = std::sync::OnceLock::new();
        let specific_by = std::sync::OnceLock::new();
        if let Some(e) = cur.specific.get() {
            let _ = specific.set(e.clone());
            if let Some(t) = cur.specific_by.get() {
                let _ = specific_by.set(*t);
            }
        }
        crate::reaper::retire(self.engine.swap(Arc::new(Generation {
            engine: cur.engine.clone(),
            aux,
            origins: cur.origins.clone(),
            domains: cur.domains.clone(),
            specific_blob: cur.specific_blob.clone(),
            specific,
            specific_by,
            doc_engine: std::sync::OnceLock::new(),
            extras: cur.extras.clone(),
            id: self.next_gen.fetch_add(1, Ordering::Relaxed),
        })));
    }

    /// Run `f` on the live generation without taking a reference to it (one atomic load).
    #[inline]
    pub fn with_generation<R>(&self, f: impl FnOnce(&Generation) -> R) -> R {
        f(&self.engine.load())
    }

    /// The live generation (engine + companion), one atomic load.
    pub fn generation(&self) -> Arc<Generation> {
        self.engine.load_full()
    }

    /// Id of the live generation (cheap; no refcount traffic). A check that reads this before
    /// and after its work and sees the same value ran against one build throughout.
    pub fn generation_id(&self) -> u64 {
        self.engine.load().id
    }

    /// Enable or disable blocking globally.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Whether blocking is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// The shared on/off flag, for components that want to flip or read it directly.
    pub fn enabled_flag(&self) -> Arc<AtomicBool> {
        self.enabled.clone()
    }

    /// Get a cloneable handle to the shared statistics tracker.
    pub fn stats_handle(&self) -> FilterStats {
        self.stats.clone()
    }

    /// Run `f` with the live engine: a single atomic load, no clone, no lock.
    #[inline]
    fn with_engine<R>(&self, f: impl FnOnce(&AdblockEngine) -> R) -> R {
        let guard = self.engine.load();
        f(&guard.engine)
    }

    /// Cosmetic resources (element-hiding CSS + scriptlet JS) for a page URL.
    ///
    /// Same engine as [`Self::check`]. `generichide` is true when the page
    /// is excepted from generic (class/id) hiding — callers can use it to skip the dynamic helper.
    pub fn cosmetic_for(&self, url: &str) -> Cosmetics {
        if !self.enabled.load(Ordering::Relaxed) {
            return Cosmetics::default();
        }
        self.with_engine(|engine| {
            let res = engine.url_cosmetic_resources(url);
            Cosmetics {
                hide_selectors: res.hide_selectors.into_iter().collect(),
                injected_script: res.injected_script,
                procedural_actions: res.procedural_actions.into_iter().collect(),
                generichide: res.generichide,
                exceptions: res.exceptions.into_iter().collect(),
            }
        })
    }

    /// The engines of the overlays of `g` that a browser of `variant` is also judged by (see
    /// [`crate::variant`]), built on first use with the loaded resources. Empty for a build with
    /// no browser-variant rules.
    pub fn variant_engines(&self, g: &Generation, variant: u8) -> Vec<Arc<AdblockEngine>> {
        if g.extras.variants.is_empty() {
            return Vec::new();
        }
        g.extras.variants.engines(variant, &self.resources.load())
    }

    /// Build every variant overlay of `g` now (blocking: for `spawn_blocking`, right after an
    /// install, so no request pays for it).
    pub fn warm_variants(&self, g: &Generation) {
        for v in 0..8 {
            let _ = self.variant_engines(g, 1 << v);
        }
    }

    /// The scriptlet text (`name, arg, ...`) of every `#@#+js(...)` exception in this overlay's
    /// rules that covers the page at `url`; an empty text excepts every scriptlet. Nothing is
    /// allocated for an overlay without such exceptions.
    pub fn scriptlet_exceptions(&self, url: &str) -> Vec<&str> {
        let Some(x) = self.script_exc.get().filter(|_| self.is_enabled()) else {
            return Vec::new();
        };
        let hides = x.probe.cosmetic_for(url).hide_selectors;
        x.args
            .iter()
            .enumerate()
            .filter(|(i, _)| {
                let m = format!("[argus-sx-{i}]");
                hides.contains(&m)
            })
            .map(|(_, a)| a.as_str())
            .collect()
    }

    /// The hide selectors and procedural actions a host with no rules of its own gets: the
    /// generic ones. Cached per installed generation.
    pub fn generic_cosmetics(&self) -> Arc<std::collections::HashSet<String>> {
        if !self.enabled.load(Ordering::Relaxed) {
            return Arc::default();
        }
        let id = self.engine.load().id;
        if let Some((cached, set)) = self.generic_cache.load().as_ref() {
            if *cached == id {
                return set.clone();
            }
        }
        let c = self.cosmetic_for("https://argus-generic-hide.invalid/");
        let set: Arc<std::collections::HashSet<String>> = Arc::new(
            c.hide_selectors
                .into_iter()
                .chain(c.procedural_actions)
                .collect(),
        );
        self.generic_cache.store(Arc::new(Some((id, set.clone()))));
        set
    }

    /// The hide selectors and procedural actions that host-scoped rules give the page at `url`
    /// among those a generic rule also has (same selector text). adblock-rust returns one merged
    /// set, so a page cannot tell `##.ad-x` from `site.test##.ad-x` by the selector alone; the
    /// build keeps the second kind (see [`crate::origins::RuleOrigins::overlap`]) and this asks an
    /// engine made of just those rules, where the answer is exactly what the site's own rules
    /// (and its `#@#` exceptions) say. Empty for a build with no such rule.
    pub fn site_overlap(&self, url: &str) -> Vec<String> {
        if !self.enabled.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let gen = self.engine.load();
        let engine = match self.overlap_cache.load().as_ref() {
            Some((id, e)) if *id == gen.id => e.clone(),
            _ => {
                let rules = gen.origins.overlap();
                let e = (!rules.is_empty()).then(|| {
                    Arc::new(AdblockEngine::from_rules(
                        rules,
                        adblock::lists::ParseOptions::default(),
                    ))
                });
                self.overlap_cache
                    .store(Arc::new(Some((gen.id, e.clone()))));
                e
            }
        };
        let Some(e) = engine else {
            return Vec::new();
        };
        let r = e.url_cosmetic_resources(url);
        r.hide_selectors
            .into_iter()
            .chain(r.procedural_actions)
            .collect()
    }

    /// Generic element-hiding selectors triggered by the given class/id tokens on a page.
    ///
    /// Used by the dynamic (MutationObserver) hiding path: the page reports the classes/ids it
    /// contains and gets back any generic hide selectors that apply. Recomputes the page's
    /// cosmetic exceptions/`generichide` so it stays stateless.
    pub fn dynamic_hide_selectors(
        &self,
        page_url: &str,
        classes: &[String],
        ids: &[String],
        variant: u8,
    ) -> Vec<String> {
        if !self.enabled.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let g = self.generation();
        if g.has_variants() {
            // The overlays the browser sees add generic hides, and their exceptions and
            // `generichide` apply to the base's too.
            let mut res = self.with_engine(|e| e.url_cosmetic_resources(page_url));
            let engines = self.variant_engines(&g, variant);
            let extra: Vec<_> = engines
                .iter()
                .map(|e| e.url_cosmetic_resources(page_url))
                .collect();
            for r in &extra {
                res.generichide |= r.generichide;
                res.exceptions.extend(r.exceptions.iter().cloned());
            }
            if res.generichide {
                return Vec::new();
            }
            let mut out =
                self.with_engine(|e| e.hidden_class_id_selectors(classes, ids, &res.exceptions));
            for e in &engines {
                for s in e.hidden_class_id_selectors(classes, ids, &res.exceptions) {
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
            return out;
        }
        self.with_engine(|engine| {
            let res = engine.url_cosmetic_resources(page_url);
            if res.generichide {
                return Vec::new();
            }
            engine.hidden_class_id_selectors(classes, ids, &res.exceptions)
        })
    }

    /// Has the user switched ad blocking off for the page at `page_url`? Probes a sentinel rule
    /// (`||adblock.invalid^`, kept in the custom rules next to the per-site `@@$domain=` lines)
    /// as if the page requested it: an exception matching means the page is excepted. Records
    /// nothing. One engine lookup; call it for documents only.
    pub fn site_off(&self, page_url: &str) -> bool {
        self.site_off_with(&Self::site_probe(page_url))
    }

    /// Does a `@@...$document` exception (the option itself; a plain `@@||host^` does not count)
    /// cover the document at `url`? Also returns the generation judged, so a caller can consult
    /// its ext index without a race.
    pub fn document_excepted(&self, url: &str) -> (bool, Arc<Generation>) {
        let (rule, g) = self.document_exception(url);
        (rule.is_some(), g)
    }

    /// [`Self::document_excepted`] naming the exception: its rule text and the list it came from
    /// (when known).
    pub fn document_exception(
        &self,
        url: &str,
    ) -> (Option<(String, Option<String>)>, Arc<Generation>) {
        let guard = self.engine.load();
        let hit = if self.enabled.load(Ordering::Relaxed) {
            adblock::request::Request::new(url, url, "document")
                .ok()
                .and_then(|r| {
                    // A build with no rule table (an engine installed from a bare blob) has
                    // no list of its exceptions: ask the engine itself.
                    let e = if guard.origins.is_empty() {
                        &guard.engine
                    } else {
                        guard.doc_engine()?
                    };
                    e.check_network_request_subset(&r, true, true).exception
                })
                .filter(|e| rule_has_document_option(e))
                .map(|e| {
                    let list = guard.origins.lookup(&e).map(str::to_string);
                    (e, list)
                })
        } else {
            None
        };
        (hit, arc_swap::Guard::into_inner(guard))
    }

    /// The probe [`Self::site_off_with`] takes; one probe serves several engines.
    pub fn site_probe(page_url: &str) -> Query<'_> {
        Query::new(SITE_OFF_PROBE, page_url, "other")
    }

    /// [`Self::site_off`] with a prebuilt probe from [`Self::site_probe`].
    pub fn site_off_with(&self, probe: &Query<'_>) -> bool {
        self.enabled.load(Ordering::Relaxed)
            && self
                .decide_q(&self.engine.load().engine, probe)
                .exception_rule
                .is_some()
    }

    /// [`Self::site_off_with`] for a decision that must not be forged by a list: true only when
    /// the user's own rules (the custom rules, a profile overlay) carry the per-site "Argus off"
    /// line for the page's host or a parent domain. Decided by the rule's source, so no
    /// subscribed list can turn a site off, whatever it spells, and a list exception that wins
    /// over the user's line in the engine's answer does not hide it.
    pub fn site_switched_off_with(&self, probe: &Query<'_>) -> bool {
        self.enabled.load(Ordering::Relaxed)
            && self
                .engine
                .load()
                .origins
                .site_is_off(crate::matcher::RequestMatcher::host_of(probe.source))
    }

    /// Check whether a network request should be blocked, recording statistics and (on a block)
    /// the recent-blocked event.
    ///
    /// `resource_type` is the adblock resource type (e.g. `script`, `image`, `document`,
    /// `websocket`, `other`). Atomic loads only; no lock. Order: IP ranges, then the domain
    /// set, then the engine (see [`Self::check_for`] to attach a client label).
    pub fn check(&self, url: &str, source_url: &str, resource_type: &str) -> MatchResult {
        self.check_inner(url, source_url, resource_type, None)
    }

    /// [`Self::check`] with an opaque client / profile label stored in the block event.
    pub fn check_for(
        &self,
        url: &str,
        source_url: &str,
        resource_type: &str,
        client: &str,
    ) -> MatchResult {
        self.check_inner(url, source_url, resource_type, Some(client))
    }

    /// [`Self::check_gen`] without the statistics and block-log bookkeeping. The caller combines
    /// several verdicts (for example a base and an overlay engine) and records the final one once
    /// with [`Self::record_verdict`].
    pub fn check_gen_deferred(
        &self,
        url: &str,
        source_url: &str,
        resource_type: &str,
    ) -> (MatchResult, Arc<Generation>) {
        self.check_gen_deferred_q(&Query::new(url, source_url, resource_type))
    }

    /// [`Self::check_gen_deferred`] for a [`Query`] shared with other engines.
    pub fn check_gen_deferred_q(&self, q: &Query<'_>) -> (MatchResult, Arc<Generation>) {
        self.check_gen_deferred_gb_q(q, &|_| None)
    }

    /// [`Self::check_gen_deferred_q`] for a page that a `$genericblock` exception may cover.
    /// `page_has_genericblock` is asked (with the generation that judged the request) only when
    /// the verdict is a block and the build has generic blocking rules to leave out; when it
    /// names a reach the request is judged again without them (see [`Self::generic_off_verdict`]).
    /// Every other request costs one test of the generation's blob length. The second engine is
    /// built here, on the calling thread, when nothing warmed it; async callers use
    /// [`Self::check_gen_deferred_gb_ready_q`] and build it off their worker.
    pub fn check_gen_deferred_gb_q(
        &self,
        q: &Query<'_>,
        page_has_genericblock: &dyn Fn(&Generation) -> Option<GenericOff>,
    ) -> (MatchResult, Arc<Generation>) {
        loop {
            match self.gb_inner(q, page_has_genericblock, true) {
                Ok(v) => return v,
                // Not reached (it builds the engine itself); building it and asking again is safe.
                Err(g) => self.ensure_specific(&g),
            }
        }
    }

    /// [`Self::check_gen_deferred_gb_q`] that never builds the second engine: when the page needs
    /// it and it is not built yet, the generation that needs it comes back as the error, to be
    /// built off the caller's worker with [`Self::ensure_specific`] before asking again.
    pub fn check_gen_deferred_gb_ready_q(
        &self,
        q: &Query<'_>,
        page_has_genericblock: &dyn Fn(&Generation) -> Option<GenericOff>,
    ) -> Result<(MatchResult, Arc<Generation>), Arc<Generation>> {
        self.gb_inner(q, page_has_genericblock, false)
    }

    fn gb_inner(
        &self,
        q: &Query<'_>,
        page_has_genericblock: &dyn Fn(&Generation) -> Option<GenericOff>,
        build: bool,
    ) -> Result<(MatchResult, Arc<Generation>), Arc<Generation>> {
        loop {
            let guard = self.engine.load();
            let r = if self.enabled.load(Ordering::Relaxed) {
                let r = self.decide_q(&guard.engine, q);
                let level = if r.blocked && guard.has_specific() {
                    page_has_genericblock(&guard)
                } else {
                    None
                };
                let r = match level {
                    Some(level) => match self.generic_off_verdict(&guard, r, q, level, build) {
                        Some(r) => r,
                        None => return Err(arc_swap::Guard::into_inner(guard)),
                    },
                    None => r,
                };
                Self::attributed(&guard, r)
            } else {
                MatchResult::allowed()
            };
            if self.engine.load().id == guard.id {
                return Ok((r, arc_swap::Guard::into_inner(guard)));
            }
        }
    }

    /// Build `g`'s second engine now (blocking: run it where blocking is fine, such as
    /// `spawn_blocking`). A no-op when it is built or the build has none.
    pub fn ensure_specific(&self, g: &Generation) {
        if g.has_specific() {
            let _ = g.specific_engine(&self.resources.load());
        }
    }

    /// Build the live generation's second engine when `needs` says its page set can need it (it
    /// has an index with `$genericblock` exceptions, or the profile's other layer has), so no
    /// request pays for it. Blocking, like [`Self::ensure_specific`]: call it off the async
    /// workers, right after an install.
    pub fn warm_specific(&self, needs: &dyn Fn(&Generation) -> bool) {
        let g = self.engine.load_full();
        if g.has_specific() && needs(&g) {
            self.ensure_specific(&g);
        }
    }

    /// The verdict `first` (a block) becomes on a page covered by a `$genericblock` exception of
    /// reach `level`: AdGuard drops the generic blocking rules from the request's basic-rule slot
    /// and nothing else, so the request is judged again by the build's engine without them. That
    /// engine keeps every exception, `$badfilter`, `$redirect`, `$csp` and `$removeparam` rule, so
    /// those, and the rules with a permitted `$domain=`, behave as before. The domain set is
    /// skipped (its rules are all generic). A block by an `$important` rule stays unless the
    /// exception is `$important` too (the second engine has no generic `$important` block).
    /// `None`: the second engine is not built and `build` is off.
    fn generic_off_verdict(
        &self,
        g: &Generation,
        first: MatchResult,
        q: &Query<'_>,
        level: GenericOff,
        build: bool,
    ) -> Option<MatchResult> {
        // An `$important` block outranks a plain exception; an IP-range list is no filter rule.
        if (first.important && level < GenericOff::Important)
            || first
                .matched_rule
                .as_deref()
                .is_some_and(|r| r.starts_with(IP_LIST_RULE))
        {
            return Some(first);
        }
        let Some(request) = q.request() else {
            return Some(first);
        };
        if !build && !g.specific_ready() {
            return None;
        }
        let Some(eng) = g.specific_engine(&self.resources.load()) else {
            return Some(first);
        };
        Some(RequestMatcher::to_match_result(
            eng.check_network_request(request),
        ))
    }

    /// [`Self::check_deferred_q`] for a page that a `$genericblock` exception may cover (see
    /// [`Self::check_gen_deferred_gb_q`]).
    pub fn check_deferred_gb_q(
        &self,
        q: &Query<'_>,
        page_has_genericblock: &dyn Fn(&Generation) -> Option<GenericOff>,
    ) -> MatchResult {
        self.check_gen_deferred_gb_q(q, page_has_genericblock).0
    }

    /// [`Self::check`] without the bookkeeping (see [`Self::check_gen_deferred`]).
    pub fn check_deferred(&self, url: &str, source_url: &str, resource_type: &str) -> MatchResult {
        self.check_deferred_q(&Query::new(url, source_url, resource_type))
    }

    /// [`Self::check_deferred`] for a [`Query`] shared with other engines. One engine load: the
    /// whole decision uses that generation (the pre-check sets are separate swaps).
    pub fn check_deferred_q(&self, q: &Query<'_>) -> MatchResult {
        if self.enabled.load(Ordering::Relaxed) {
            let g = self.engine.load();
            Self::attributed(&g, self.decide_q(&g.engine, q))
        } else {
            MatchResult::allowed()
        }
    }

    /// Name the list of an engine rule hit (`list_id`), from the build's rule table. Hits of the
    /// domain set and extended rules already carry theirs.
    fn attributed(g: &Generation, mut r: MatchResult) -> MatchResult {
        if r.list_id.is_none() {
            let rule = if r.blocked {
                r.matched_rule.as_deref()
            } else {
                r.exception_rule.as_deref()
            };
            if let Some(rule) = rule {
                r.list_id = g.origins.lookup(rule).map(str::to_string);
            }
        }
        r
    }

    /// Record a finished verdict (statistics and, on a block, the recent-blocked event).
    pub fn record_verdict(
        &self,
        r: MatchResult,
        url: &str,
        source_url: &str,
        resource_type: &str,
        client: &str,
    ) -> MatchResult {
        self.record(
            r,
            url,
            source_url,
            resource_type,
            Some(client),
            "",
            EventMode::Explicit,
            None,
            None,
        )
    }

    /// [`Self::record_verdict`] that also stamps the request method and entry mode on the
    /// recorded block event.
    #[allow(clippy::too_many_arguments)]
    pub fn record_verdict_meta(
        &self,
        r: MatchResult,
        url: &str,
        source_url: &str,
        resource_type: &str,
        client: &str,
        method: &str,
        mode: EventMode,
        outcome: Option<EventOutcome>,
        session: Option<u64>,
    ) -> MatchResult {
        self.record(
            r,
            url,
            source_url,
            resource_type,
            Some(client),
            method,
            mode,
            outcome,
            session,
        )
    }

    /// [`Self::check_for`] that also returns the [`Generation`] the verdict was computed
    /// against: the caller can read the companion data (extended-rule index) of the very build
    /// that produced the verdict, never one from before or after a concurrent swap.
    pub fn check_gen(
        &self,
        url: &str,
        source_url: &str,
        resource_type: &str,
        client: &str,
    ) -> (MatchResult, Arc<Generation>) {
        loop {
            let guard = self.engine.load();
            let generation = &*guard;
            let r = if self.enabled.load(Ordering::Relaxed) {
                Self::attributed(
                    generation,
                    self.decide(&generation.engine, url, source_url, resource_type),
                )
            } else {
                MatchResult::allowed()
            };
            // `decide` reads the live engine itself: if a swap slipped in meanwhile the verdict
            // may be from the newer build, so redo it (ids only ever grow: no ABA).
            if self.engine.load().id == generation.id {
                return (
                    self.record(
                        r,
                        url,
                        source_url,
                        resource_type,
                        Some(client),
                        "",
                        EventMode::Explicit,
                        None,
                        None,
                    ),
                    arc_swap::Guard::into_inner(guard),
                );
            }
        }
    }

    fn check_inner(
        &self,
        url: &str,
        source_url: &str,
        resource_type: &str,
        client: Option<&str>,
    ) -> MatchResult {
        let r = if self.enabled.load(Ordering::Relaxed) {
            let g = self.engine.load();
            Self::attributed(&g, self.decide(&g.engine, url, source_url, resource_type))
        } else {
            MatchResult::allowed()
        };
        self.record(
            r,
            url,
            source_url,
            resource_type,
            client,
            "",
            EventMode::Explicit,
            None,
            None,
        )
    }

    /// Statistics and block-log bookkeeping for a finished verdict.
    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        r: MatchResult,
        url: &str,
        source_url: &str,
        resource_type: &str,
        client: Option<&str>,
        method: &str,
        mode: EventMode,
        outcome: Option<EventOutcome>,
        session: Option<u64>,
    ) -> MatchResult {
        if r.blocked {
            self.stats.record_blocked_by(
                resource_type,
                RequestMatcher::host_of(url),
                r.list_id.as_deref(),
                r.matched_rule.as_deref(),
            );
            let cname_rule = r.via_cname.as_ref().map(|c| format!("cname:{c}"));
            self.block_log.record_event(&EventRef {
                action: EventAction::Blocked,
                method,
                url,
                source_host: RequestMatcher::host_of(source_url),
                request_type: resource_type,
                rule: cname_rule
                    .as_deref()
                    .or(r.matched_rule.as_deref())
                    .unwrap_or(""),
                list_id: r.list_id.as_deref(),
                client,
                status: None,
                mode,
                error_kind: None,
                cert_fp: None,
                outcome,
                session,
            });
        } else {
            self.stats.record_allowed();
        }
        r
    }

    /// The decision, without side effects.
    fn decide(
        &self,
        eng: &AdblockEngine,
        url: &str,
        source_url: &str,
        resource_type: &str,
    ) -> MatchResult {
        self.decide_q(eng, &Query::new(url, source_url, resource_type))
    }

    /// [`Self::decide`] for a [`Query`], whose adblock request is built at most once however many
    /// engines and layers look at it.
    fn decide_q(&self, eng: &AdblockEngine, q: &Query<'_>) -> MatchResult {
        let (url, resource_type) = (q.url, q.rtype);
        // Pre-check layer: IP literals, then the domain set.
        let ipf = self.ip_filter.load();
        let ds = self.domains.load();
        let host = RequestMatcher::host_of(url);
        if !ipf.is_empty()
            && (host.contains(':') || host.bytes().last().is_some_and(|b| b.is_ascii_digit()))
        {
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                if !ipf.allow.contains(ip) && ipf.block.contains(ip) {
                    return MatchResult::blocked(format!("{IP_LIST_RULE}{ip}"));
                }
            }
        }
        let fast = if ds.is_empty() {
            None
        } else {
            precheck::fast(url, resource_type)
        };
        if let Some(f) = &fast {
            // adblock-rust matches `||host^` against the case-preserved hostname (so never a
            // mixed-case one) but exact rules against the lowercased URL.
            let found = if f.lower {
                ds.lookup(f.host, f.scheme)
            } else {
                ds.lookup_exact(f.host, f.scheme)
            };
            if let Some(hit) = found {
                let ok = match hit.exact {
                    // An exact rule needs the scheme to lead the URL: not with `user@`.
                    Some(_) => !f.userinfo && precheck::applies(true, f.scheme, f.rt),
                    None => precheck::applies(false, f.scheme, f.rt),
                };
                if ok {
                    return self.domain_block(eng, &ds, hit, f.host, q);
                }
            }
        }

        if !ds.is_empty() && !ds.engine_has_network_rules() && fast.is_some() {
            // The set missed and the engine has no network rules: nothing can block this.
            return MatchResult::allowed();
        }

        let Some(request) = q.request() else {
            return MatchResult::allowed();
        };
        if fast.is_none()
            && !ds.is_empty()
            && request.is_supported
            && !request.hostname.bytes().any(|c| c.is_ascii_uppercase())
        {
            // Unusual URL: probe with the parsed hostname (suffix rules only).
            let scheme = if request.is_http {
                Scheme::Http
            } else if request.is_https {
                Scheme::Https
            } else if request.url.as_bytes().get(2) == Some(&b's') {
                Scheme::Wss
            } else {
                Scheme::Ws
            };
            // A fully-qualified trailing dot names the same host (adblock-rust's own handling of
            // it is inconsistent, so rules in the set follow DNS semantics instead).
            let name = request
                .hostname
                .strip_suffix('.')
                .unwrap_or(&request.hostname);
            if let Some(hit) = ds.lookup(name, scheme) {
                if hit.exact.is_none()
                    && precheck::applies(false, scheme, precheck::idx(&request.request_type))
                {
                    let host = name.to_string();
                    return self.domain_block(eng, &ds, hit, &host, q);
                }
            }
        }
        let result = eng.check_network_request(request);
        RequestMatcher::to_match_result(result)
    }

    /// A domain-set hit: the block, unless the engine's exceptions / `$important` rules say
    /// otherwise (`check_network_request_subset` with "something already matched" evaluates exactly
    /// those, as the full engine would after a normal block match).
    fn domain_block(
        &self,
        eng: &AdblockEngine,
        ds: &DomainSet,
        hit: DomainHit,
        host: &str,
        q: &Query<'_>,
    ) -> MatchResult {
        let mut rule = String::with_capacity(host.len() + 12);
        match hit.exact {
            Some(s) => {
                rule.push('|');
                rule.push_str(s.as_str());
                rule.push_str("://");
                rule.push_str(host);
            }
            None => {
                rule.push_str("||");
                rule.push_str(&host[hit.start..]);
            }
        }
        rule.push('^');
        // The prefix is already lowercase; only an exact rule's host may be mixed case.
        rule.make_ascii_lowercase();
        let list = ds.list_id(hit.list).map(str::to_string);
        let plain = |rule: String, list: Option<String>| MatchResult {
            blocked: true,
            matched_rule: Some(rule),
            list_id: list,
            ..MatchResult::default()
        };
        if !ds.engine_overrides() {
            return plain(rule, list);
        }
        let Some(request) = q.request() else {
            return plain(rule, list);
        };
        // The caller's engine, not a fresh load: one check, one generation.
        let res = eng.check_network_request_subset(request, true, true);
        let mut r = RequestMatcher::to_match_result(res);
        if r.blocked && !r.important {
            r.matched_rule = Some(rule);
            r.list_id = list;
        }
        r
    }
}

/// One request to judge, with its adblock `Request` built lazily and at most once: the base
/// engine, an overlay, the domain-set pre-check and exception lookups all share it.
pub struct Query<'a> {
    url: &'a str,
    source: &'a str,
    rtype: &'a str,
    req: std::cell::OnceCell<Option<adblock::request::Request>>,
}

impl<'a> Query<'a> {
    pub fn new(url: &'a str, source: &'a str, resource_type: &'a str) -> Self {
        Self {
            url,
            source,
            rtype: resource_type,
            req: std::cell::OnceCell::new(),
        }
    }

    /// The adblock request (`None`, logged, when the URL does not parse: such a request is
    /// allowed).
    pub fn request(&self) -> Option<&adblock::request::Request> {
        self.req
            .get_or_init(|| {
                crate::matcher::make_request(self.url, self.source, self.rtype)
                    .map_err(|e| debug!("Filter check error for {}: {e}; allowing", self.url))
                    .ok()
            })
            .as_ref()
    }
}

/// Compile ABP/uBO rule text (one string per list) into a serialized adblock engine.
///
/// Thin wrapper over [`compile_lists`] that discards the per-list accounting. Pure-CPU and
/// `Send`-safe: call it from `spawn_blocking`.
pub fn compile_engine(list_contents: &[String]) -> Vec<u8> {
    let refs: Vec<&str> = list_contents.iter().map(String::as_str).collect();
    compile_lists(&refs).blob
}

/// Does the exception rule carry the `$document` / `$doc` option?
pub fn rule_has_document_option(rule: &str) -> bool {
    let Some((_, opts)) = rule.rsplit_once('$') else {
        return false;
    };
    opts.split(',')
        .any(|o| matches!(o.trim(), "document" | "doc"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_set_hit_consults_the_engine_the_check_started_with() {
        let mut b = crate::DomainSetBuilder::new(vec!["l".into()]);
        b.add_suffix("ads.example.com", 0);
        let set = Arc::new(b.finish(true, false).set);
        let old = build_engine(
            &compile_engine(&["@@||ads.example.com^\n".to_string()]),
            &[],
        );
        let shared = SharedEngine::new();
        let new = build_engine(&compile_engine(&["||other.test^\n".to_string()]), &[]);
        shared.install_set(
            Arc::new(Vec::new()),
            new,
            Arc::default(),
            Arc::default(),
            set,
        );
        // A check that began on the old generation (which excepts the host) must stay on it even
        // though a newer one is already live.
        let r = shared.decide(
            &old,
            "https://ads.example.com/a.js",
            "https://p.test/",
            "script",
        );
        assert!(!r.blocked, "{r:?}");
        // The live generation has no exception: it blocks.
        let r = shared.decide(
            &shared.engine.load().engine,
            "https://ads.example.com/a.js",
            "https://p.test/",
            "script",
        );
        assert!(r.blocked);
    }

    #[test]
    fn empty_engine_allows_everything() {
        let shared = SharedEngine::new();
        let r = shared.check(
            "https://ads.example.com/banner.jpg",
            "https://example.com",
            "image",
        );
        assert!(!r.blocked);
    }

    #[test]
    fn overlay_rules_block_and_except() {
        assert!(overlay_from_rules("").unwrap().is_none());
        assert!(overlay_from_rules("! only a comment\n\n")
            .unwrap()
            .is_none());
        let o = overlay_from_rules("||ads.test^\n||x.test^\n@@||x.test^$domain=ok.test\n")
            .unwrap()
            .unwrap();
        let chk = |u: &str, src: &str| o.check(u, src, "image").blocked;
        assert!(chk("https://ads.test/a.gif", "https://page.test/"));
        assert!(chk("https://x.test/a.gif", "https://page.test/"));
        assert!(!chk("https://x.test/a.gif", "https://ok.test/"));
        assert!(!chk("https://fine.test/a.gif", "https://page.test/"));
    }

    /// Own rules made only of generic `#%#`, `#$#`, `#?#` or `#@#` lines used to get no overlay at
    /// all (the text guard skipped every `#` line that was not `##`); the parser decides now.
    #[test]
    fn an_overlay_exists_for_any_rule_the_parser_takes() {
        for rules in [
            "#%#//scriptlet('abort-on-property-read', 'x')\n",
            "example.com#$#body { margin: 0 !important }\n",
            "example.com#?#div:has(> .ad)\n",
            "example.com#@#.ad\n",
            "example.com##.ad\n",
        ] {
            assert!(overlay_from_rules(rules).unwrap().is_some(), "{rules}");
        }
        for rules in ["# a hosts-style comment\n", "! comment\n\n   \n", ""] {
            assert!(overlay_from_rules(rules).unwrap().is_none(), "{rules:?}");
        }
    }

    #[test]
    fn aborted_blocks_reach_the_recent_blocked_ring_with_their_url() {
        use crate::events::{EventAction, EventMode, EventOutcome, EventRef};
        let e = SharedEngine::new();
        e.install(compile_engine(&["||ads.test^$script\n".to_string()]));
        // The engine records the block itself, whatever the proxy then does with the response.
        assert!(
            e.check("https://ads.test/p.js?id=1", "https://page.test/", "script")
                .blocked
        );
        // The proxy records the abort for the extended-rule path with the Aborted outcome.
        e.record_request(&EventRef {
            action: EventAction::Blocked,
            method: "GET",
            url: "https://trk.test/b.js?x=1#f",
            source_host: "page.test",
            request_type: "script",
            rule: "||trk.test^",
            list_id: None,
            client: None,
            status: None,
            mode: EventMode::Explicit,
            error_kind: None,
            cert_fp: None,
            outcome: Some(EventOutcome::Aborted),
            session: None,
        });
        let urls: Vec<String> = e.recent_blocked(10).into_iter().map(|r| r.url).collect();
        // Query strings and fragments are stripped before storage (they can hold secrets).
        assert!(
            urls.contains(&"https://ads.test/p.js".to_string()),
            "{urls:?}"
        );
        assert!(
            urls.contains(&"https://trk.test/b.js".to_string()),
            "{urls:?}"
        );
    }

    #[test]
    fn shared_stats_log_and_switch_across_engines() {
        let a = SharedEngine::new();
        let b = SharedEngine::with_shared(a.stats_handle(), a.block_log_handle(), a.enabled_flag());
        a.install(compile_engine(&["||ad.test^\n".to_string()]));
        b.install(compile_engine(&["||tracker.test^\n".to_string()]));
        assert!(
            a.check("https://ad.test/x", "https://p.test/", "image")
                .blocked
        );
        assert!(
            b.check("https://tracker.test/x", "https://p.test/", "image")
                .blocked
        );
        assert_eq!(a.stats_handle().snapshot().blocked_requests, 2);
        assert_eq!(b.recent_blocked(10).len(), 2);
        a.set_enabled(false);
        assert!(!b.is_enabled());
        assert!(
            !b.check("https://tracker.test/x", "https://p.test/", "image")
                .blocked
        );
    }

    #[test]
    fn compiled_rule_blocks_then_allows() {
        let shared = SharedEngine::new();
        // Block any request to ad.example.com; a classic adblock network rule.
        let list = "||ad.example.com^\n".to_string();
        let bytes = compile_engine(&[list]);
        assert!(!bytes.is_empty());
        shared.install(bytes);

        let blocked = shared.check(
            "https://ad.example.com/track.gif",
            "https://news.example/page",
            "image",
        );
        assert!(blocked.blocked, "ad host should be blocked");

        let allowed = shared.check(
            "https://cdn.example/app.js",
            "https://news.example/page",
            "script",
        );
        assert!(!allowed.blocked, "unrelated host should be allowed");
    }

    #[test]
    fn cosmetic_hide_selectors_for_domain() {
        let shared = SharedEngine::new();
        // A generic + a domain-specific element-hiding rule.
        let list = "##.generic-ad\nexample.com##.sponsored\n".to_string();
        shared.install(compile_engine(&[list]));

        let cos = shared.cosmetic_for("https://example.com/page");
        assert!(
            cos.hide_selectors.iter().any(|s| s.contains(".sponsored")),
            "expected domain-specific selector, got {:?}",
            cos.hide_selectors
        );

        // Dynamic: reporting the generic class yields its hide selector.
        let dyn_sel = shared.dynamic_hide_selectors(
            "https://example.com/page",
            &["generic-ad".to_string()],
            &[],
            0,
        );
        assert!(
            dyn_sel.iter().any(|s| s.contains(".generic-ad")),
            "expected generic selector from dynamic lookup, got {dyn_sel:?}"
        );
    }

    #[test]
    fn procedural_filters_exposed() {
        let shared = SharedEngine::new();
        shared.install(compile_engine(&[
            // A procedural *selector* (no action) → comes back in hide_selectors as a raw string.
            "example.com##.box:has-text(Sponsored)\n\
             // An *action* filter → comes back in procedural_actions as JSON.\n\
             example.com##.ad:remove()\n"
                .to_string(),
        ]));

        let cos = shared.cosmetic_for("https://example.com/");
        assert!(
            cos.hide_selectors.iter().any(|s| s.contains(":has-text(")),
            "procedural selector should appear in hide_selectors, got {:?}",
            cos.hide_selectors
        );
        assert!(
            !cos.procedural_actions.is_empty(),
            "action filter should populate procedural_actions"
        );
        let v: serde_json::Value =
            serde_json::from_str(&cos.procedural_actions[0]).expect("procedural action is JSON");
        assert_eq!(v["action"]["type"], "remove");
    }

    #[test]
    fn scriptlet_injects_only_after_resources_loaded() {
        use base64::Engine as _;
        let shared = SharedEngine::new();
        shared.install(compile_engine(&["example.com##+js(noopjs)\n".to_string()]));

        // Without the resource library, scriptlets resolve to nothing (graceful degradation).
        assert!(shared
            .cosmetic_for("https://example.com/")
            .injected_script
            .is_empty());

        // Load a uBO-style resource named `noopjs.js` (lookup applies a `.js` extension).
        let content = base64::engine::general_purpose::STANDARD.encode("(function(){})();");
        let json = serde_json::json!([{
            "name": "noopjs.js",
            "aliases": [],
            "kind": {"mime": "application/javascript"},
            "content": content,
        }])
        .to_string();
        assert_eq!(shared.set_resources_from_json(&json).unwrap(), 1);

        let cos = shared.cosmetic_for("https://example.com/");
        assert!(
            !cos.injected_script.is_empty(),
            "scriptlet should inject once the resource library is loaded"
        );
    }

    #[test]
    fn allow_exception_overrides_block() {
        // A custom `@@` exception (a separate source, like user custom rules) wins over a block.
        let shared = SharedEngine::new();
        shared.install(compile_engine(&[
            "||ads.example^\n".to_string(),
            "@@||ads.example/ok^\n".to_string(),
        ]));
        assert!(
            shared
                .check("https://ads.example/track", "https://site/", "image")
                .blocked
        );
        assert!(
            !shared
                .check("https://ads.example/ok", "https://site/", "image")
                .blocked,
            "@@ exception should allow this URL"
        );
    }

    fn engine_with(rules: &[&str]) -> SharedEngine {
        let shared = SharedEngine::new();
        let lines: Vec<String> = rules.iter().map(|r| format!("{r}\n")).collect();
        shared.install(compile_engine(&lines));
        shared
    }

    #[test]
    fn engine_is_send_sync() {
        fn assert_ss<T: Send + Sync>() {}
        assert_ss::<AdblockEngine>();
        assert_ss::<SharedEngine>();
    }

    #[test]
    fn blocked_result_carries_rule_text() {
        let s = engine_with(&["||ads.test^"]);
        let r = s.check("https://ads.test/x.js", "https://site.test/", "script");
        assert!(r.blocked && !r.important);
        assert_eq!(r.matched_rule.as_deref(), Some("||ads.test^"));
    }

    #[test]
    fn exception_beats_block() {
        let s = engine_with(&["||ads.test^", "@@||ads.test/ok^"]);
        let r = s.check("https://ads.test/ok", "https://site.test/", "image");
        assert!(!r.blocked);
        assert_eq!(r.exception_rule.as_deref(), Some("@@||ads.test/ok^"));
    }

    #[test]
    fn important_beats_exception() {
        let s = engine_with(&["||ads.test^$important", "@@||ads.test^"]);
        let r = s.check("https://ads.test/x", "https://site.test/", "image");
        assert!(r.blocked && r.important, "{r:?}");
        // Without $important the exception wins.
        let s = engine_with(&["||ads.test^", "@@||ads.test^"]);
        assert!(
            !s.check("https://ads.test/x", "https://site.test/", "image")
                .blocked
        );
    }

    #[test]
    fn redirect_result_is_served_from_builtin_resource() {
        let s = engine_with(&["||ads.test/p.gif$redirect=1x1.gif"]);
        let r = s.check("https://ads.test/p.gif", "https://site.test/", "image");
        assert!(r.blocked);
        let res = r.redirect_resource().expect("redirect resource");
        assert_eq!(res.mime, "image/gif");
        assert!(res.body.starts_with(b"GIF8"));
    }

    #[test]
    fn builtin_keeps_its_name_when_the_library_takes_its_aliases() {
        let s = SharedEngine::new();
        let lib = serde_json::json!([{
            "name": "2x2.png", "aliases": ["32x32.png"], "kind": {"mime": "image/png"},
            "content": "AAAA"
        }]);
        s.set_resources_from_json(&lib.to_string()).unwrap();
        s.install(compile_engine(&[
            "||ads.test/p.png$redirect=1x1.png\n".to_string()
        ]));
        let r = s.check("https://ads.test/p.png", "https://site.test/", "image");
        let res = r
            .redirect_resource()
            .expect("built-in 1x1.png still served");
        assert_eq!(res.mime, "image/png");
        assert_eq!(&res.body[1..4], b"PNG");
    }

    #[test]
    fn adguard_list_redirect_stub_becomes_a_block_ubo_list_keeps_stub() {
        use crate::{build_set, ListFormat, ListInput};
        let rules = "||mc.yandex.ru^\n\
                     ||mc.yandex.ru/metrika/tag.js$script,redirect=noopjs\n\
                     ||pagead2.test/adsbygoogle.js$xhr,redirect=noop.js,script\n";
        for (id, stub) in [("adguard-tracking", false), ("ublock-filters", true)] {
            let s = SharedEngine::new();
            build_set(&[ListInput {
                id: id.into(),
                content: rules.into(),
                format: ListFormat::Auto,
                ..Default::default()
            }])
            .install_into(&s);
            for url in [
                "https://mc.yandex.ru/metrika/tag.js",
                "https://pagead2.test/adsbygoogle.js",
            ] {
                let r = s.check(url, "https://site.test/", "script");
                assert!(r.blocked, "{id} {url}");
                assert_eq!(r.redirect.is_some(), stub, "{id} {url}");
            }
        }
    }

    #[test]
    fn redirect_rule_applies_only_with_a_block() {
        let s = engine_with(&["||ads.test^$script", "||ads.test^$redirect-rule=noop.js"]);
        let r = s.check("https://ads.test/a.js", "https://site.test/", "script");
        assert_eq!(
            r.redirect_resource().unwrap().mime,
            "application/javascript"
        );
        let r = s.check("https://ads.test/a.png", "https://site.test/", "image");
        assert!(!r.blocked && r.redirect.is_none());
    }

    #[test]
    fn removeparam_rewrites_url() {
        let s = engine_with(&["||site.test^$removeparam=utm_source"]);
        let r = s.check(
            "https://site.test/p?a=1&utm_source=x",
            "https://site.test/",
            "document",
        );
        assert!(!r.blocked);
        assert_eq!(r.rewritten_url.as_deref(), Some("https://site.test/p?a=1"));
    }

    #[test]
    fn reload_swaps_engine_without_stale_readers() {
        let s = engine_with(&["||a.test^"]);
        assert!(
            s.check("https://a.test/", "https://x.test/", "image")
                .blocked
        );
        s.install(compile_engine(&["||b.test^\n".to_string()]));
        assert!(
            !s.check("https://a.test/", "https://x.test/", "image")
                .blocked
        );
        assert!(
            s.check("https://b.test/", "https://x.test/", "image")
                .blocked
        );
        assert!(!s.serialized().is_empty());
    }

    #[test]
    fn enabled_flag_is_shared() {
        let s = engine_with(&["||a.test^"]);
        s.enabled_flag().store(false, Ordering::Relaxed);
        assert!(!s.is_enabled());
        assert!(
            !s.check("https://a.test/", "https://x.test/", "image")
                .blocked
        );
    }

    #[test]
    fn disabled_allows_everything() {
        let shared = SharedEngine::new();
        shared.install(compile_engine(&["||ad.example.com^\n".to_string()]));
        shared.set_enabled(false);
        let r = shared.check("https://ad.example.com/x", "https://example.com", "image");
        assert!(!r.blocked);
    }

    fn library(name: &str, body: &str) -> String {
        use base64::Engine as _;
        serde_json::json!([{
            "name": name, "aliases": [], "kind": {"mime": "text/plain"},
            "content": base64::engine::general_purpose::STANDARD.encode(body),
        }])
        .to_string()
    }

    fn served(s: &SharedEngine, name: &str) -> Option<String> {
        use base64::Engine as _;
        let uri = s.redirect_uri(name)?;
        let b64 = uri.split_once("base64,")?.1;
        let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        String::from_utf8(bytes).ok()
    }

    #[test]
    fn a_library_update_replaces_the_served_redirect_resources() {
        let s = SharedEngine::new();
        s.set_resources_from_json(&library("stub.txt", "one"))
            .unwrap();
        assert_eq!(served(&s, "stub.txt").as_deref(), Some("one"));
        s.set_resources_from_json(&library("stub.txt", "two"))
            .unwrap();
        assert_eq!(served(&s, "stub.txt").as_deref(), Some("two"));
    }

    /// A caller that read the old library and finishes building after the update must not leave
    /// its table behind as the current one.
    #[test]
    fn a_stale_build_finishing_after_an_update_is_not_served() {
        let s = SharedEngine::new();
        s.set_resources_from_json(&library("stub.txt", "one"))
            .unwrap();
        let old = s.resources.load_full();
        s.set_resources_from_json(&library("stub.txt", "two"))
            .unwrap();
        // The straggler stores its build of the old library last.
        let _ = s.redirect_store(old);
        assert_eq!(served(&s, "stub.txt").as_deref(), Some("two"));
    }

    #[test]
    fn concurrent_updates_never_leave_a_stale_table() {
        let s = Arc::new(SharedEngine::new());
        s.set_resources_from_json(&library("stub.txt", "v0"))
            .unwrap();
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let s = s.clone();
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        assert!(served(&s, "stub.txt").is_some());
                    }
                })
            })
            .collect();
        for i in 1..=20 {
            s.set_resources_from_json(&library("stub.txt", &format!("v{i}")))
                .unwrap();
        }
        for r in readers {
            r.join().unwrap();
        }
        assert_eq!(served(&s, "stub.txt").as_deref(), Some("v20"));
    }

    #[test]
    fn redirect_rule_uri_answers_for_a_request_the_engine_did_not_block() {
        let s = SharedEngine::new();
        s.install(compile_engine(&[
            "/a.js$script,redirect-rule=noopjs\n@@/b.js$script\n/b.js$script,redirect-rule=noopjs\n"
                .to_string(),
        ]));
        let uri = |u: &str| s.redirect_rule_uri(&Query::new(u, "https://p.test/", "script"));
        // Not blocked by the engine (a `redirect-rule` never blocks), yet the resource is known.
        assert!(
            !s.check("https://x.test/a.js", "https://p.test/", "script")
                .blocked
        );
        assert!(uri("https://x.test/a.js")
            .is_some_and(|u| u.starts_with("data:application/javascript")));
        assert!(uri("https://x.test/other.js").is_none());
        assert!(
            uri("https://x.test/b.js").is_none(),
            "an exception covers it"
        );
        s.set_enabled(false);
        assert!(uri("https://x.test/a.js").is_none());
    }
}
