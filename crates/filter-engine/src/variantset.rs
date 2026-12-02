//! The browser-variant overlays of one build (see [`crate::variant`]) and the DNS rules of the
//! build, carried by a [`crate::Generation`].
//!
//! A list's `!#if env_firefox`-style branches make rules that only some browsers get. Those
//! rules are compiled apart, one engine per distinct variant mask, and a request is also judged
//! by every overlay whose mask holds its variant. The engines are built on first use: a build
//! with no such branch holds nothing and a request pays one length test.

use std::sync::{Arc, OnceLock};

use adblock::resources::Resource;
use adblock::Engine as AdblockEngine;
use serde::{Deserialize, Serialize};

use crate::dnsrules::DnsRules;
use crate::formats::ExtRule;
use crate::shared::try_build_engine;

/// What a build keeps of one overlay (also what is persisted).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantSource {
    pub mask: u8,
    /// The overlay engine, serialized.
    pub blob: Vec<u8>,
    /// The overlay's `hosts#@#+js(args)` exception lines (they cancel scriptlets of the other
    /// engines; see `SharedEngine::scriptlet_exceptions`).
    #[serde(default)]
    pub sx: Vec<String>,
}

struct Entry {
    src: VariantSource,
    engine: OnceLock<Option<Arc<AdblockEngine>>>,
    sx: OnceLock<Option<Arc<crate::SharedEngine>>>,
}

/// The overlays of one build.
#[derive(Default)]
pub struct VariantSet {
    entries: Vec<Entry>,
    /// The `#@#+js()` exception lines of the rules every variant gets (only kept when there are
    /// overlays: they cancel the overlays' scriptlets).
    base_sx: Vec<String>,
    base_probe: OnceLock<Option<Arc<crate::SharedEngine>>>,
}

fn probe_of(lines: &[String]) -> Option<Arc<crate::SharedEngine>> {
    // One marker hide rule per exception, as `SharedEngine::scriptlet_exceptions` reads them.
    let mut text = String::new();
    for (i, l) in lines.iter().enumerate() {
        let (hosts, _) = l.split_once("#@#+js(")?;
        text.push_str(&format!("{hosts}##[argus-sx-{i}]\n"));
    }
    crate::overlay_from_rules(&text).ok().flatten()
}

/// The scriptlet exception texts among `lines` that cover `url`.
fn covering(
    probe: &OnceLock<Option<Arc<crate::SharedEngine>>>,
    lines: &[String],
    url: &str,
) -> Vec<String> {
    if lines.is_empty() {
        return Vec::new();
    }
    let Some(p) = probe.get_or_init(|| probe_of(lines)) else {
        return Vec::new();
    };
    let hides = p.cosmetic_for(url).hide_selectors;
    lines
        .iter()
        .enumerate()
        .filter(|(i, _)| hides.contains(&format!("[argus-sx-{i}]")))
        .filter_map(|(_, l)| {
            let inner = l.split_once("#@#+js(")?.1.strip_suffix(')')?;
            Some(inner.trim().to_string())
        })
        .collect()
}

impl VariantSet {
    pub fn new(sources: Vec<VariantSource>, base_sx: Vec<String>) -> Self {
        Self {
            entries: sources
                .into_iter()
                .map(|src| Entry {
                    src,
                    engine: OnceLock::new(),
                    sx: OnceLock::new(),
                })
                .collect(),
            base_sx,
            base_probe: OnceLock::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The overlays as built (for persisting), with the base's exception lines.
    pub fn sources(&self) -> (Vec<VariantSource>, Vec<String>) {
        (
            self.entries.iter().map(|e| e.src.clone()).collect(),
            self.base_sx.clone(),
        )
    }

    /// The same overlays with their engines to be built again (the resource library changed).
    pub fn rebuilt(&self) -> Self {
        let (s, b) = self.sources();
        Self::new(s, b)
    }

    /// The engines of every overlay whose mask holds `variant`, built on first use.
    pub fn engines(&self, variant: u8, resources: &[Resource]) -> Vec<Arc<AdblockEngine>> {
        let v = crate::variant::effective(variant);
        self.entries
            .iter()
            .filter(|e| e.src.mask & v != 0)
            .filter_map(|e| {
                e.engine
                    .get_or_init(|| match try_build_engine(&e.src.blob, resources) {
                        Ok(en) => Some(en),
                        Err(err) => {
                            tracing::warn!("A browser-variant overlay does not load: {err}");
                            None
                        }
                    })
                    .clone()
            })
            .collect()
    }

    /// Every scriptlet exception text, of the base's rules and of the overlays `variant` sees,
    /// that covers the page at `url`.
    pub fn scriptlet_exceptions(&self, url: &str, variant: u8) -> Vec<String> {
        let v = crate::variant::effective(variant);
        let mut out = covering(&self.base_probe, &self.base_sx, url);
        for e in self.entries.iter().filter(|e| e.src.mask & v != 0) {
            out.extend(covering(&e.sx, &e.src.sx, url));
        }
        out
    }
}

/// What a [`crate::Generation`] carries besides its engine: the variant overlays and the DNS
/// rules of the build.
#[derive(Default)]
pub struct GenExtras {
    pub variants: VariantSet,
    pub dns: Arc<DnsRules>,
}

impl GenExtras {
    /// The extras of a build from its persisted parts: the overlays, the base's scriptlet
    /// exception lines and the extended rules (the DNS rules are among them).
    pub fn from_parts(sources: Vec<VariantSource>, base_sx: Vec<String>, ext: &[ExtRule]) -> Self {
        Self {
            variants: VariantSet::new(sources, base_sx),
            dns: Arc::new(DnsRules::from_ext(ext)),
        }
    }

    /// The same extras for a generation that has to rebuild its engines.
    pub fn rebuilt(&self) -> Self {
        Self {
            variants: self.variants.rebuilt(),
            dns: self.dns.clone(),
        }
    }
}

// ---- judging a request / a page with the overlays -----------------------------------------------

use crate::matcher::{MatchResult, RequestMatcher};
use crate::shared::{Cosmetics, Generation, Query, SharedEngine};

/// What the overlay verdict `o` makes of the verdict `cur` (see [`SharedEngine::merge_variants`]).
fn merge_pair(
    base_engine: &AdblockEngine,
    overlay: &AdblockEngine,
    req: &adblock::request::Request,
    cur: MatchResult,
    o: MatchResult,
) -> MatchResult {
    let exception_of = |e: &AdblockEngine| -> Option<String> {
        let r = e.check_network_request_subset(req, true, true);
        r.exception
    };
    match (cur.blocked, o.blocked) {
        (false, false) => {
            let mut r = cur;
            if r.rewritten_url.is_none() {
                r.rewritten_url = o.rewritten_url;
            }
            if r.exception_rule.is_none() {
                r.exception_rule = o.exception_rule;
            }
            r
        }
        // Both block: an `$important` block wins; the other stub is kept when the winner has none.
        (true, true) => {
            let (mut win, lose) = if o.important && !cur.important {
                (o, cur)
            } else {
                (cur, o)
            };
            if win.redirect.is_none() {
                win.redirect = lose.redirect;
            }
            win
        }
        // The overlay blocks: the base's exception cancels it unless the block is `$important`.
        (false, true) => {
            if o.important {
                return o;
            }
            match exception_of(base_engine) {
                Some(rule) => MatchResult::allowed_by_exception(rule),
                None => o,
            }
        }
        // The base blocks: the overlay's exception cancels it unless the block is `$important`.
        (true, false) => {
            if cur.important {
                return cur;
            }
            match exception_of(overlay) {
                Some(rule) => MatchResult::allowed_by_exception(rule),
                None => cur,
            }
        }
    }
}

impl SharedEngine {
    /// `base` (the verdict of `g`'s own rules) combined with the verdicts of the overlays a
    /// browser of `variant` is also judged by (see [`crate::variant`]): either engine may block
    /// (an `$important` block wins), an exception of either cancels the other's plain block, and
    /// redirects and rewritten URLs of either are kept. A build with no overlay returns `base`
    /// at the cost of one length test.
    pub fn merge_variants(
        &self,
        g: &Generation,
        variant: u8,
        q: &Query<'_>,
        base: MatchResult,
    ) -> MatchResult {
        if !g.has_variants() || !self.is_enabled() {
            return base;
        }
        let engines = self.variant_engines(g, variant);
        if engines.is_empty() {
            return base;
        }
        let Some(req) = q.request() else {
            return base;
        };
        let mut cur = base;
        for e in &engines {
            let o = RequestMatcher::to_match_result(e.check_network_request(req));
            cur = merge_pair(&g.engine, e, req, cur, o);
        }
        cur
    }

    /// [`SharedEngine::cosmetic_for`] with the overlays a browser of `variant` sees: hides,
    /// procedural filters and scriptlets of every engine, minus what an exception of either
    /// cancels (a `#@#selector` of one engine cancels the other's hide of it; a `#@#+js()` its
    /// scriptlet).
    pub fn cosmetic_for_variant(&self, url: &str, variant: u8) -> Cosmetics {
        let mut c = self.cosmetic_for(url);
        let g = self.generation();
        if !g.has_variants() || !self.is_enabled() {
            return c;
        }
        for e in self.variant_engines(&g, variant) {
            let res = e.url_cosmetic_resources(url);
            c.hide_selectors.extend(res.hide_selectors);
            c.procedural_actions.extend(res.procedural_actions);
            if !res.injected_script.is_empty() {
                if !c.injected_script.is_empty() {
                    c.injected_script.push('\n');
                }
                c.injected_script.push_str(&res.injected_script);
            }
            c.generichide |= res.generichide;
            c.exceptions.extend(res.exceptions);
        }
        if !c.exceptions.is_empty() {
            let ex = c.exceptions.clone();
            c.hide_selectors.retain(|s| !ex.contains(s));
        }
        // A scriptlet exception can only cancel a scriptlet of its own engine inside
        // adblock-rust: cancel the merged text.
        for text in g.variant_scriptlet_exceptions(url, variant) {
            if c.injected_script.is_empty() {
                break;
            }
            if text.is_empty() {
                c.injected_script.clear();
                break;
            }
            if let Some(js) = self.scriptlet_for_text(&text) {
                if let Some(i) = js.rfind("try {\n") {
                    c.injected_script = c.injected_script.replace(&js[i..], "");
                }
            }
        }
        c.hide_selectors.sort();
        c.hide_selectors.dedup();
        c
    }
}
