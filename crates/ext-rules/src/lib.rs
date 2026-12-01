//! Pure evaluation of the extended (uBO / AdGuard) filter rules the network engine cannot run.
//!
//! `filter-engine` hands such rules off as [`filter_engine::ExtRule`]. This crate parses them into
//! typed rules ([`parse_rule`]), indexes them ([`ExtIndex`]) and evaluates them over plain data:
//! [`ExtIndex::request_decision`] before a request is sent, [`ExtIndex::response_plan`] once per
//! response. No I/O, no async, no HTTP types: callers adapt their own request / response types to
//! [`RequestInfo`] / [`ResponseInfo`] and apply the returned [`HeaderEdit`]s, [`BodyTransform`]s,
//! [`HtmlRemoval`]s and [`Injection`]s.
//!
//! # Trust
//! `$replace`, `$urltransform`, `#%#` scripts, unknown scriptlets and snippets let a list author
//! run code in every page or rewrite content arbitrarily. They are dropped at build time unless the
//! rule's list is trusted ([`ExtRule::trusted`] or [`BuildOptions::trusted_lists`]); drops are
//! counted per list in [`ExtStats`]. Exceptions never need trust.
//!
//! # Not detectable here
//! `$popup`: request headers carry no opener information, so [`RequestInfo::opened_as_popup`] must
//! be supplied by the caller; it is `false` by default and `$popup` rules are then inert.
//! `$popunder` works the same way through [`RequestInfo::popunder`] (the opener's new URL is the
//! request, the new tab's URL its source); only such a request matches `$popunder` rules.

mod cookie;
mod extension;
mod headers;
mod hls;
pub mod htmlfilter;
mod index;
mod jsonprune;
mod location;
mod meter;
pub use location::APP_BLIND_WHY;
mod parse;
mod pattern;
mod permissions;
mod re;
pub mod referrer;
/// Merge `Permissions-Policy` headers restrictively (never widening the site's own).
pub use permissions::merge as merge_permissions_policy;
mod removeparam;
mod replace;
pub mod stealth;
mod style;
mod types;
mod urlskip;
mod util;
mod xmlprune;
mod xpath;

pub use cookie::{
    apply_set_cookie, apply_set_cookie_traced, apply_set_cookie_traced_with, filter_request_cookie,
    filter_request_cookie_with, removed_request_cookies, removed_request_cookies_with, Applied,
    CookieName, CookieSpec, SameSite, SetCookie,
};
pub use extension::{UserscriptOff, UserscriptSpec};
pub use filter_engine::formats::{ExtKind, ExtRule};
pub use headers::{is_removable_header, HeaderEdit};
pub use hls::{apply_hls, apply_hls_with, HlsPrune, MAX_HLS_BYTES};
#[cfg(feature = "regex-stats")]
pub use index::CAND;
pub use index::{
    set_origin_ip_unknown, BuildOptions, CnameDecision, Excepted, ExtIndex, ExtLayers, ExtStats,
    HeavyRegex, KindStats, NetworkVerdict, RuleIssue, RuleState, IP_BLIND_WHY, NETWORK_BLIND_WHY,
};
pub use jsonprune::{apply_jsonprune, JsonPrune, MAX_JSON_BYTES};
pub use parse::{
    parse_rule, target, Action, Endpoint, HeaderMatch, HtmlRemoval, Injection, ParsedRule,
    RuleError, TextPred, DEFAULT_MAX_ELEMENT_LEN,
};
pub use re::{
    cache_cap, cache_stats, set_cache_cap, set_time_bound, time_bound, Budget, SharedBudget,
    EAGER_BYTES,
};
#[cfg(feature = "regex-stats")]
pub use re::{regex_stats, regex_stats_by_rule, reset_regex_stats};
pub use removeparam::{apply as apply_removeparam, restore_exempt, RemoveParam};
pub use replace::{
    apply_replace, apply_replace_with, is_textual_content_type, ReplaceSpec, MAX_REPLACE_BYTES,
};
pub use style::{is_safe_media_query, is_safe_style};
pub use types::{
    BodyTransform, CookieTouch, PageExceptions, PageOff, RequestDecision, RequestInfo,
    ResourceType, ResponseInfo, ResponsePlan, RuleId,
};
pub use urlskip::UrlSkip;
pub use xmlprune::{apply_xmlprune, XmlPrune, MAX_XML_BYTES};

/// Does the extended-rule index of `g` hold a rule that needs the request's top page (`top=`)?
pub fn generation_has_top_rules(g: &filter_engine::Generation) -> bool {
    g.aux::<ExtIndex>().is_some_and(|i| i.has_top_rules())
}

/// Does the extended-rule index of `g` hold a `$genericblock` exception (so a page can need the
/// build's second engine)?
pub fn generation_has_genericblock(g: &filter_engine::Generation) -> bool {
    g.aux::<ExtIndex>().is_some_and(|i| i.has_genericblock())
}

/// Does the extended-rule index of `g` hold a page-level `@@...$urlblock` / `@@...$document`
/// exception (so a block of the page's subrequests can be lifted)?
pub fn generation_has_page_exceptions(g: &filter_engine::Generation) -> bool {
    g.aux::<ExtIndex>().is_some_and(|i| i.has_page_exceptions())
}
