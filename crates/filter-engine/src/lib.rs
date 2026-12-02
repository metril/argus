//! Adblocking filter engine with AdBlock Plus and AdGuard syntax support
//!
//! This module provides comprehensive adblocking capabilities using Brave's adblock-rust
//! engine as the foundation, with extensions for AdGuard-specific syntax.

/// Version of the adblock-rust crate whose engine serialization is persisted (part of the
/// persisted-engine cache key; a test checks it against `Cargo.lock`).
pub const ADBLOCK_CRATE_VERSION: &str = "0.12.5";

pub mod adguard_scriptlets;
pub mod bundled;
pub mod compile;
pub mod cookie_log;
pub mod dnsrules;
pub mod domainset;
pub mod error;
pub mod events;
pub mod formats;
pub mod inspect;
pub mod list;
pub mod matcher;
pub mod origins;
pub mod pipeline;
pub(crate) mod precheck;
pub mod reaper;
pub mod redirect_resources;
pub mod scriptlet_resources;
pub mod session_log;
pub mod shared;
pub mod stats;
pub mod ubo_redirects;
pub mod variant;
pub(crate) mod variantbuild;
pub mod variantset;

pub use adguard_scriptlets::{
    adguard_snapshot_to_json, bundled_adguard_snapshot, bundled_extras_json,
    convert_adguard_scriptlets, merge_with_bundled_extras, AdguardConversion, AdguardSnapshot,
    AG_PREFIX,
};
pub use arc_swap::{self, ArcSwap};
pub use bundled::{
    BUNDLED_ADGUARD_JSON, BUNDLED_AVAILABLE, BUNDLED_REDIRECTS_JSON, BUNDLED_RESOURCES_COMMIT,
    BUNDLED_RESOURCES_JSON,
};
pub use compile::{
    compile_lists, compile_lists_checked, compile_lists_with, route_domain_rules, Compiled,
    DomainRouted, ListCompileStats,
};
pub use cookie_log::{cookie_log, CookieLog};
pub use domainset::{DomainHit, DomainSet, DomainSetBuilder, Scheme};
pub use error::{Error, Result};
pub use events::{
    BlockLog, ErrorKind, EventAction, EventMode, EventOutcome, EventRef, LiveEvent, RequestEvent,
    RequestLog,
};
pub use formats::{
    convert, detect, ConvertOptions, ConvertStats, Converted, ExtKind, ExtRule, IpRange, IpSet,
    ListFormat, ListMeta, Origin,
};
pub use list::{is_known_trusted_source, FilterList};
pub use matcher::{MatchResult, RedirectResource, RequestMatcher};
pub use pipeline::{
    build_set, build_set_checked, BuiltSet, IssueStage, ListInput, ListReport, ReportIssue,
    ATTENTION_PERCENT,
};
pub use redirect_resources::builtin_redirect_resources;
pub use scriptlet_resources::{
    convert_ubo_scriptlets, convert_ubo_sources, ubo_scriptlets_to_json, ubo_sources_to_json,
    validate_resources, DroppedResource, ScriptletConversion, Validated, TRUSTED_PERMISSION,
};
pub use session_log::{session_log, SessionEntry, SessionKind, SessionLog};
pub use shared::{
    build_engine, compile_engine, overlay_from_rules, overlay_from_rules_shared, try_build_engine,
    Cosmetics, ExtScriptlet, Generation, GenericOff, IpFilter, Query, ResourceReport, SharedEngine,
};
pub use stats::{BlockingStats, FilterStats};
pub use ubo_redirects::{
    convert_adguard_redirects, convert_ubo_redirects, known_redirect_names, looks_like_scriptlet,
    merge_resources_json, parse_redirect_map, redirect_file_names, restrict_library_flags,
    ubo_redirects_to_json, with_adguard_redirects, RedirectEntry, ScriptletPolicy,
    ScriptletVerdict, ADGUARD_REDIRECT_ALIASES,
};
pub use variantset::{GenExtras, VariantSet, VariantSource};
