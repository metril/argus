//! Parallel rule parsing and engine compilation with per-list accounting.
//!
//! Converted rule text (see [`crate::formats`]) is parsed with adblock-rust's `parse_filter` in
//! parallel chunks across all cores, so every list reports how many rules the engine accepted
//! (network / cosmetic), how many were diverted to the extended-rule side list, and how many were
//! rejected, with the first few reasons. The single-threaded part is the final index build.
//!
//! CPU-bound: call from `spawn_blocking`, never from an async worker.

use std::collections::HashSet;

use adblock::filters::cosmetic::CosmeticFilter;
use adblock::filters::network::{NetworkFilter, NetworkFilterMask};
use adblock::lists::{parse_filter, FilterParseError, FilterSet, ParseOptions, ParsedFilter};
use adblock::resources::PermissionMask;
use adblock::Engine;
use rayon::prelude::*;

use crate::domainset::{is_set_host, DomainSetBuilder, Entry, Scheme};
use crate::formats::{classify_rejected, ExtRule, MAX_ERRORS};
use crate::ubo_redirects::{ScriptletPolicy, ScriptletVerdict};

const CHUNK: usize = 16 * 1024;

/// What the engine made of one list's rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListCompileStats {
    pub network: usize,
    pub cosmetic: usize,
    /// Rejected by the engine but classified as an extended rule (see `ext_rules`).
    pub ext: usize,
    /// Rejected and not recoverable.
    pub rejected: usize,
    /// First [`MAX_ERRORS`] rejections as `(line in the converted rule text, reason)`.
    pub errors: Vec<(usize, String)>,
    /// The rejected rule text of each entry of [`Self::errors`].
    pub error_rules: Vec<String>,
    pub ext_rules: Vec<ExtRule>,
    /// `$redirect` / `$redirect-rule` rules naming a resource that is not loaded (only counted
    /// when the known names were supplied, see [`compile_lists_checked`]). adblock-rust turns
    /// such a redirect into a plain block.
    pub redirect_missing: usize,
    /// First few distinct missing resource names.
    pub redirect_missing_names: Vec<String>,
    /// `##+js(name, ...)` rules naming a scriptlet the loaded library does not have (only counted
    /// when the known names were supplied). The engine injects nothing for such a rule.
    pub scriptlet_missing: usize,
    /// First few distinct missing scriptlet names.
    pub scriptlet_missing_names: Vec<String>,
    /// `##+js(name, ...)` rules of an untrusted list naming a scriptlet uBO requires trust for
    /// (the `trusted-*` ones, `google-ima-dai`): they inject nothing until the list is trusted.
    pub scriptlet_needs_trust: usize,
    /// First few distinct such names.
    pub scriptlet_needs_trust_names: Vec<String>,
}

/// A compiled engine.
pub struct Compiled {
    /// Serialized engine (feed to [`crate::SharedEngine::install`]).
    pub blob: Vec<u8>,
    /// The engine holds exception, `$important` or redirect rules (a domain-set hit must then
    /// still consult it; see [`crate::DomainSet::engine_overrides`]).
    pub engine_overrides: bool,
    /// The same rules minus the generic blocking ones, serialized (see [`specific_filters`]);
    /// what a page with a `$genericblock` exception is judged by. Empty when there is nothing to
    /// leave out (no generic blocking rule), so no second engine is ever built for it.
    pub specific: Vec<u8>,
    /// One entry per input list, in order.
    pub per_list: Vec<ListCompileStats>,
}

/// Is `f` a generic blocking rule in AdGuard's sense (tsurlfilter `isGeneric` over the rules that
/// reach its `basicRule` slot): not an exception, no permitted `$domain=` / `from=` (`~domain`
/// entries do not restrict a rule), and not one of the kinds AdGuard files elsewhere, which
/// `$genericblock` leaves alone: `$redirect` / `$redirect-rule`, `$csp`, `$removeparam`, and
/// `$badfilter` (it only cancels). `$important` rules are left out of the second engine too: a
/// plain exception does not reach them, so the caller keeps the first engine's verdict when it is
/// a block by one, while an `$important` exception does (see
/// [`crate::SharedEngine::check_gen_deferred_gb_q`]).
fn is_generic_block(f: &NetworkFilter) -> bool {
    !f.mask.intersects(
        NetworkFilterMask::IS_EXCEPTION
            | NetworkFilterMask::IS_REDIRECT
            | NetworkFilterMask::IS_CSP
            | NetworkFilterMask::IS_REMOVEPARAM
            | NetworkFilterMask::BAD_FILTER,
    ) && f.opt_domains.is_none()
}

/// The network rules of `net` that stay in force on a `$genericblock` page, serialized as an
/// engine (cosmetic rules are not needed there). Empty when no rule is left out.
fn specific_filters(net: &[NetworkFilter]) -> Vec<u8> {
    if !net.iter().any(is_generic_block) {
        return Vec::new();
    }
    let kept: Vec<NetworkFilter> = net
        .iter()
        .filter(|f| !is_generic_block(f))
        .cloned()
        .collect();
    let set = FilterSet::new_with_rules(kept, Vec::new(), true);
    Engine::from_filter_set(set, true).serialize()
}

struct ChunkOut {
    list: usize,
    net: Vec<NetworkFilter>,
    cos: Vec<CosmeticFilter>,
    stats: ListCompileStats,
    overrides: bool,
}

fn parse_chunk(
    list: usize,
    first_line: usize,
    lines: &[&str],
    permissions: PermissionMask,
    known: Option<&HashSet<String>>,
    policy: Option<&ScriptletPolicy>,
) -> ChunkOut {
    let mut out = ChunkOut {
        list,
        net: Vec::new(),
        cos: Vec::new(),
        stats: ListCompileStats::default(),
        overrides: false,
    };
    for (i, line) in lines.iter().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('!') {
            continue;
        }
        let opts = ParseOptions {
            permissions,
            ..Default::default()
        };
        match parse_filter(line, true, opts) {
            Ok(ParsedFilter::Network(f)) => {
                if let (Some(known), true) = (
                    known,
                    f.mask.contains(NetworkFilterMask::IS_REDIRECT)
                        && !f.mask.contains(NetworkFilterMask::IS_EXCEPTION),
                ) {
                    if let Some(name) = f.modifier_option.as_deref() {
                        // `name:priority` form (the engine reads the priority as an `i32`, so
                        // `noopjs:-1` is a priority too).
                        let name = match name.rsplit_once(':') {
                            Some((n, p)) if p.parse::<i32>().is_ok() => n,
                            _ => name,
                        };
                        if !known.contains(name) {
                            out.stats.redirect_missing += 1;
                            if out.stats.redirect_missing_names.len() < 8
                                && !out.stats.redirect_missing_names.iter().any(|n| n == name)
                            {
                                out.stats.redirect_missing_names.push(name.to_string());
                            }
                        }
                    }
                }
                out.overrides |= f.mask.intersects(
                    NetworkFilterMask::IS_EXCEPTION
                        | NetworkFilterMask::IS_IMPORTANT
                        | NetworkFilterMask::IS_REDIRECT,
                );
                out.net.push(f);
                out.stats.network += 1;
            }
            Ok(ParsedFilter::Cosmetic(f)) => {
                out.stats.cosmetic += 1;
                if let Some(policy) = policy {
                    if let Some((name, verdict)) = scriptlet_verdict(&f, policy, permissions) {
                        // The engine never sees a rule the policy refuses, so it cannot inject
                        // what the report calls unsupported or waiting on trust.
                        match verdict {
                            ScriptletVerdict::Unsupported => {
                                out.stats.scriptlet_missing += 1;
                                push_distinct(&mut out.stats.scriptlet_missing_names, name);
                            }
                            _ => {
                                out.stats.scriptlet_needs_trust += 1;
                                push_distinct(&mut out.stats.scriptlet_needs_trust_names, name);
                            }
                        }
                        continue;
                    }
                }
                out.cos.push(f);
            }
            Err(FilterParseError::Empty) => {}
            Err(e) => match classify_rejected(line) {
                Some(ext) => {
                    out.stats.ext += 1;
                    out.stats.ext_rules.push(ext);
                }
                None => {
                    out.stats.rejected += 1;
                    if out.stats.errors.len() < MAX_ERRORS {
                        out.stats.errors.push((first_line + i + 1, e.to_string()));
                        out.stats.error_rules.push(line.to_string());
                    }
                }
            },
        }
    }
    out
}

fn push_distinct(names: &mut Vec<String>, n: String) {
    if names.len() < 8 && !names.contains(&n) {
        names.push(n);
    }
}

/// The scriptlet an engine `##+js(name, ...)` rule names and what the policy says it can do in a
/// list with `permissions`, when that is not "runs". Exceptions never inject, so they are not
/// checked.
pub(crate) fn scriptlet_verdict(
    f: &CosmeticFilter,
    policy: &ScriptletPolicy,
    permissions: PermissionMask,
) -> Option<(String, ScriptletVerdict)> {
    use adblock::filters::cosmetic::CosmeticFilterMask;
    if !f.mask.contains(CosmeticFilterMask::SCRIPT_INJECT)
        || f.mask.contains(CosmeticFilterMask::UNHIDE)
    {
        return None;
    }
    let raw = f.raw_line.as_deref()?;
    let call = raw.split_once("+js(")?.1;
    let name = call.split([',', ')']).next()?.trim();
    if name.trim_end_matches(".js").is_empty() {
        return None;
    }
    match policy.verdict(name, permissions.to_bits() != 0) {
        ScriptletVerdict::Runs => None,
        v => Some((name.to_string(), v)),
    }
}

/// Parse and compile `lists` (each: converted rule text, one rule per line); no list is trusted.
pub fn compile_lists(lists: &[&str]) -> Compiled {
    compile_lists_with(lists, &[])
}

/// Like [`compile_lists`]; `trusted[i]` marks list `i` as trusted (missing entries are untrusted).
/// Rules of a trusted list may inject scriptlets that require trust (`trusted-*`); rules of any
/// other list cannot, whatever the resource library holds.
pub fn compile_lists_with(lists: &[&str], trusted: &[bool]) -> Compiled {
    compile_lists_checked(lists, trusted, None, None)
}

/// Like [`compile_lists_with`]; with `known_redirects` (see [`crate::known_redirect_names`]) every
/// `$redirect` naming an unknown resource is counted in [`ListCompileStats::redirect_missing`].
pub fn compile_lists_checked(
    lists: &[&str],
    trusted: &[bool],
    known_redirects: Option<&HashSet<String>>,
    policy: Option<&ScriptletPolicy>,
) -> Compiled {
    let line_vecs: Vec<Vec<&str>> = lists.iter().map(|t| t.lines().collect()).collect();
    let chunks: Vec<(usize, usize, &[&str])> = line_vecs
        .iter()
        .enumerate()
        .flat_map(|(li, ls)| {
            ls.chunks(CHUNK)
                .enumerate()
                .map(move |(ci, c)| (li, ci * CHUNK, c))
        })
        .collect();
    let outs: Vec<ChunkOut> = chunks
        .par_iter()
        .map(|(li, first, c)| {
            let perm = if trusted.get(*li).copied().unwrap_or(false) {
                crate::scriptlet_resources::TRUSTED_PERMISSION
            } else {
                PermissionMask::default()
            };
            parse_chunk(*li, *first, c, perm, known_redirects, policy)
        })
        .collect();

    let mut per_list = vec![ListCompileStats::default(); lists.len()];
    let (mut net, mut cos) = (Vec::new(), Vec::new());
    let mut engine_overrides = false;
    for o in outs {
        engine_overrides |= o.overrides;
        let s = &mut per_list[o.list];
        s.network += o.stats.network;
        s.cosmetic += o.stats.cosmetic;
        s.ext += o.stats.ext;
        s.rejected += o.stats.rejected;
        s.redirect_missing += o.stats.redirect_missing;
        s.scriptlet_missing += o.stats.scriptlet_missing;
        for n in o.stats.scriptlet_missing_names {
            push_distinct(&mut s.scriptlet_missing_names, n);
        }
        s.scriptlet_needs_trust += o.stats.scriptlet_needs_trust;
        for n in o.stats.scriptlet_needs_trust_names {
            push_distinct(&mut s.scriptlet_needs_trust_names, n);
        }
        for n in o.stats.redirect_missing_names {
            if s.redirect_missing_names.len() < 8 && !s.redirect_missing_names.contains(&n) {
                s.redirect_missing_names.push(n);
            }
        }
        s.ext_rules.extend(o.stats.ext_rules);
        for (e, r) in o.stats.errors.into_iter().zip(o.stats.error_rules) {
            if s.errors.len() < MAX_ERRORS {
                s.errors.push(e);
                s.error_rules.push(r);
            }
        }
        net.extend(o.net);
        cos.extend(o.cos);
    }
    let specific = specific_filters(&net);
    // debug=true keeps rule text so block pages / logs can show the matched rule.
    let set = FilterSet::new_with_rules(net, cos, true);
    let engine = Engine::from_filter_set(set, true);
    Compiled {
        blob: engine.serialize(),
        specific,
        engine_overrides,
        per_list,
    }
}

// ---- pure domain rules ---------------------------------------------------------------------------

/// Where a rule line goes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Route<'a> {
    Suffix(&'a str),
    Exact(Scheme, &'a str),
    BadSuffix(&'a str),
    BadExact(Scheme, &'a str),
    Engine,
}

/// `body` minus its trailing `^` (or `^$badfilter`, flagged).
fn split_tail(body: &str) -> Option<(&str, bool)> {
    match body.strip_suffix("^$badfilter") {
        Some(h) => Some((h, true)),
        None => body.strip_suffix('^').map(|h| (h, false)),
    }
}

/// Classify one trimmed rule line: `||host^` and `|scheme://host^` (optionally with only
/// `$badfilter`) go to the domain set; everything else, including anything with another option,
/// an exception, an uppercase or unusual host, stays with the engine.
pub(crate) fn route(line: &str) -> Route<'_> {
    let Some(rest) = line.strip_prefix('|') else {
        return Route::Engine;
    };
    if let Some(rest) = rest.strip_prefix('|') {
        return match split_tail(rest) {
            Some((h, bad)) if is_set_host(h) => {
                if bad {
                    Route::BadSuffix(h)
                } else {
                    Route::Suffix(h)
                }
            }
            _ => Route::Engine,
        };
    }
    let Some((scheme, tail)) = rest.split_once("://") else {
        return Route::Engine;
    };
    match (Scheme::parse(scheme), split_tail(tail)) {
        (Some(sch), Some((h, bad))) if is_set_host(h) => {
            if bad {
                Route::BadExact(sch, h)
            } else {
                Route::Exact(sch, h)
            }
        }
        _ => Route::Engine,
    }
}

/// Output of [`route_domain_rules`].
pub struct DomainRouted {
    pub builder: DomainSetBuilder,
    /// Per list: rules routed to the domain set (before deduplication; includes `$badfilter`).
    pub routed: Vec<usize>,
    /// Per list: the remaining rule text for the engine.
    pub engine_text: Vec<String>,
}

struct RouteChunk {
    list: usize,
    entries: Vec<Entry>,
    removals: Vec<(u64, u8)>,
    ancestors: Vec<(u64, u64)>,
    routed: usize,
    text: String,
}

/// Split `lists` (converted rule text) into pure domain rules, collected into a
/// [`DomainSetBuilder`], and the rest. Runs in parallel over byte chunks of every list.
/// `list_ids[i]` names list `i` in set hits.
pub fn route_domain_rules(lists: &[&str], list_ids: Vec<String>) -> DomainRouted {
    use crate::domainset::{exact_key, suffix_key, NO_LIST};
    let mut chunks: Vec<(usize, &str)> = Vec::new();
    for (li, text) in lists.iter().enumerate() {
        let target = (text.len() / (rayon::current_num_threads() * 4)).max(256 * 1024);
        let mut rest = *text;
        while !rest.is_empty() {
            let mut cut = target.min(rest.len());
            // Never split a multibyte character.
            while !rest.is_char_boundary(cut) {
                cut += 1;
            }
            if cut < rest.len() {
                cut = rest[cut..].find('\n').map_or(rest.len(), |i| cut + i + 1);
            }
            chunks.push((li, &rest[..cut]));
            rest = &rest[cut..];
        }
    }
    let outs: Vec<RouteChunk> = chunks
        .par_iter()
        .map(|(li, text)| {
            let list = (*li).min(NO_LIST as usize) as u16;
            let mut o = RouteChunk {
                list: *li,
                entries: Vec::new(),
                removals: Vec::new(),
                ancestors: Vec::new(),
                routed: 0,
                text: String::new(),
            };
            for raw in text.lines() {
                match route(raw.trim()) {
                    Route::Suffix(h) => {
                        o.entries.push(Entry {
                            key: suffix_key(h),
                            bit: 0,
                            list,
                        });
                        crate::domainset::push_ancestors(h, &mut o.ancestors);
                    }
                    Route::Exact(s, h) => o.entries.push(Entry {
                        key: exact_key(h),
                        bit: s.bit(),
                        list,
                    }),
                    Route::BadSuffix(h) => o.removals.push((suffix_key(h), 0)),
                    Route::BadExact(s, h) => o.removals.push((exact_key(h), s.bit())),
                    Route::Engine => {
                        o.text.push_str(raw);
                        o.text.push('\n');
                        continue;
                    }
                }
                o.routed += 1;
            }
            o
        })
        .collect();
    let mut builder = DomainSetBuilder::new(list_ids);
    let mut routed = vec![0; lists.len()];
    let mut engine_text = vec![String::new(); lists.len()];
    for o in outs {
        routed[o.list] += o.routed;
        engine_text[o.list].push_str(&o.text);
        builder.merge(o.entries, o.removals, o.ancestors);
    }
    DomainRouted {
        builder,
        routed,
        engine_text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_classifies_pure_domain_rules_only() {
        use Route::*;
        assert_eq!(route("||ads.test^"), Suffix("ads.test"));
        assert_eq!(route("||ads.test^$badfilter"), BadSuffix("ads.test"));
        assert_eq!(route("|https://h.test^"), Exact(Scheme::Https, "h.test"));
        assert_eq!(
            route("|wss://h.test^$badfilter"),
            BadExact(Scheme::Wss, "h.test")
        );
        for engine in [
            "@@||ads.test^",
            "||ads.test^$script",
            "||ads.test^$important",
            "||ads.test/x^",
            "||ads.test",
            "||Ads.test^",
            "||com^",
            "||1.2.3.4^",
            "|ftp://h.test^",
            "|https://h.test/x^",
            "|https://h.test^$image",
            "/ads/",
            "##.x",
            "||a.test^$badfilter,script",
        ] {
            assert_eq!(route(engine), Engine, "{engine}");
        }
    }

    #[test]
    fn counts_accepted_and_rejected_per_list() {
        let a = "||a.test^\n##.ad\nx.com##^script:has-text(a)\n||b.test^$nonsense-option\n";
        let b = "||c.test^\n";
        let c = compile_lists(&[a, b]);
        assert_eq!((c.per_list[0].network, c.per_list[0].cosmetic), (1, 1));
        assert_eq!(
            c.per_list[0].ext, 2,
            "html filter and unsupported option are handed off"
        );
        assert_eq!(c.per_list[1].network, 1);
        assert!(!c.blob.is_empty());
    }

    #[test]
    fn routing_chunks_never_split_a_multibyte_character() {
        // The first chunk boundary (256 KiB) falls inside a two-byte character.
        let text = "\u{e9}\n".repeat(100_000);
        assert!(!text.is_char_boundary(256 * 1024));
        let routed = route_domain_rules(&[&text], vec!["l".into()]);
        let _ = routed;
    }
}
