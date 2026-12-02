//! Building the browser-variant overlays of a set (see [`crate::variant`]): the rules of
//! `!#if env_firefox`-style branches are relocated for `$badfilter`, grouped by variant mask and
//! compiled into one engine per mask.

use std::collections::{BTreeMap, HashSet};

use crate::compile::{compile_lists_checked, ListCompileStats};
use crate::formats::{
    split_cosmetic, split_option_tokens, split_options, Converted, ExtRule, VariantPart,
};
use crate::pipeline::{is_adguard_origin, strip_host_only_exceptions, strip_redirects, ListInput};
use crate::variant::ALL;
use crate::variantset::VariantSource;

/// What building the overlays produced.
#[derive(Default)]
pub(crate) struct VariantBuild {
    pub sources: Vec<VariantSource>,
    /// The `#@#+js()` exception lines of the rules every variant gets.
    pub base_sx: Vec<String>,
    /// Per input list: what its overlay rules compiled to, to fold into the list's report.
    pub per_list: Vec<(usize, ListCompileStats)>,
    /// The compiled overlay rule text per input list (for the rule-origins table).
    pub texts: Vec<(usize, String)>,
    /// Extended rules of the overlays, per input list, carrying their variant mask.
    pub ext: Vec<(usize, ExtRule)>,
}

/// A network rule's identity without its `$badfilter` option, order of the other options aside.
/// `Some((key, is_badfilter))` for a network rule.
fn rule_key(line: &str) -> Option<(String, bool)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('!') || split_cosmetic(t).is_some() {
        return None;
    }
    let (pat, opts) = split_options(t);
    let Some(opts) = opts else {
        return Some((t.to_string(), false));
    };
    let mut toks: Vec<&str> = split_option_tokens(opts)
        .into_iter()
        .map(str::trim)
        .collect();
    let before = toks.len();
    toks.retain(|o| *o != "badfilter");
    let bad = toks.len() != before;
    toks.sort_unstable();
    let mut key = pat.to_string();
    if !toks.is_empty() {
        key.push('$');
        key.push_str(&toks.join(","));
    }
    Some((key, bad))
}

fn part_mut(parts: &mut Vec<VariantPart>, mask: u8) -> &mut VariantPart {
    match parts.iter().position(|p| p.mask == mask) {
        Some(i) => &mut parts[i],
        None => {
            parts.push(VariantPart {
                mask,
                ..Default::default()
            });
            parts.last_mut().expect("just pushed")
        }
    }
}

/// A `$badfilter` rule only cancels a rule of the engine it sits in, so one written for some
/// variants must move the rule it cancels (in the rules every variant gets, or in another
/// overlay) to the variants the `$badfilter` does not reach: the rule stays for `mask & !bad`.
fn relocate_badfilters(converted: &mut [Converted]) {
    // (key, variants the badfilter reaches, the mask of the rules it sits with)
    let mut targets: Vec<(String, u8, u8)> = Vec::new();
    for c in converted.iter() {
        for p in &c.variants {
            for l in p.rules.lines() {
                if let Some((k, true)) = rule_key(l) {
                    targets.push((k, p.mask, p.mask));
                }
            }
        }
        for l in c.rules.lines().filter(|l| l.contains("badfilter")) {
            if let Some((k, true)) = rule_key(l) {
                targets.push((k, ALL, ALL));
            }
        }
    }
    if targets.is_empty() {
        return;
    }
    let mut reach: BTreeMap<&str, Vec<(u8, u8)>> = BTreeMap::new();
    for (k, m, own) in &targets {
        reach.entry(k.as_str()).or_default().push((*m, *own));
    }
    // What of mask `at` survives the badfilters on `key` written for another mask.
    let left = |key: &str, at: u8| -> u8 {
        let mut keep = at;
        for &(bad, own) in reach.get(key).map(Vec::as_slice).unwrap_or(&[]) {
            if own != at {
                keep &= !bad;
            }
        }
        keep
    };
    for c in converted.iter_mut() {
        let mut moved: Vec<(u8, String)> = Vec::new();
        // The rules every variant gets.
        if c.rules
            .lines()
            .any(|l| matches!(rule_key(l), Some((k, false)) if reach.contains_key(k.as_str())))
        {
            let mut kept = String::with_capacity(c.rules.len());
            for l in c.rules.lines() {
                match rule_key(l) {
                    Some((k, false)) if reach.contains_key(k.as_str()) => {
                        let keep = left(&k, ALL);
                        if keep != ALL {
                            if keep != 0 {
                                moved.push((keep, l.to_string()));
                            }
                            continue;
                        }
                    }
                    _ => {}
                }
                kept.push_str(l);
                kept.push('\n');
            }
            c.rules = kept;
        }
        // The overlays.
        let mut parts = std::mem::take(&mut c.variants);
        let mut out: Vec<VariantPart> = Vec::new();
        for p in parts.drain(..) {
            let mut kept = String::with_capacity(p.rules.len());
            for l in p.rules.lines() {
                if let Some((k, false)) = rule_key(l) {
                    if reach.contains_key(k.as_str()) {
                        let keep = left(&k, p.mask);
                        if keep != p.mask {
                            if keep != 0 {
                                moved.push((keep, l.to_string()));
                            }
                            continue;
                        }
                    }
                }
                kept.push_str(l);
                kept.push('\n');
            }
            let at = part_mut(&mut out, p.mask);
            at.rules.push_str(&kept);
            at.ext.extend(p.ext);
        }
        for (mask, line) in moved {
            let at = part_mut(&mut out, mask);
            at.rules.push_str(&line);
            at.rules.push('\n');
        }
        out.retain(|p| !p.rules.is_empty() || !p.ext.is_empty());
        c.variants = out;
    }
}

fn sx_lines(text: &str, into: &mut Vec<String>) {
    into.extend(
        text.lines()
            .map(str::trim)
            .filter(|l| l.contains("#@#+js(") && l.ends_with(')'))
            .map(str::to_string),
    );
}

/// Build the overlays of `converted` (taking their parts out of it). Nothing is done, and
/// nothing allocated, for a set with no browser-variant rule.
pub(crate) fn build(
    converted: &mut [Converted],
    inputs: &[ListInput],
    known: Option<&HashSet<String>>,
    policy: Option<&crate::ScriptletPolicy>,
) -> VariantBuild {
    if converted.iter().all(|c| c.variants.is_empty()) {
        return VariantBuild::default();
    }
    relocate_badfilters(converted);
    // AdGuard-origin lists lose their redirect stubs here as they do in the base rules.
    for (c, i) in converted.iter_mut().zip(inputs) {
        if is_adguard_origin(i) {
            for p in &mut c.variants {
                p.rules = strip_host_only_exceptions(&strip_redirects(&p.rules));
            }
        }
    }
    let mut out = VariantBuild::default();
    let masks: Vec<u8> = {
        let mut m: Vec<u8> = converted
            .iter()
            .flat_map(|c| c.variants.iter().map(|p| p.mask))
            .collect();
        m.sort_unstable();
        m.dedup();
        m
    };
    let mut base_sx = Vec::new();
    for c in converted.iter() {
        sx_lines(&c.rules, &mut base_sx);
    }
    out.base_sx = base_sx;
    for mask in masks {
        // One "list" per (input list, mask) so each keeps its own trust.
        let mut owners: Vec<usize> = Vec::new();
        let mut texts: Vec<String> = Vec::new();
        let mut exts: Vec<Vec<ExtRule>> = Vec::new();
        for (li, c) in converted.iter_mut().enumerate() {
            if let Some(at) = c.variants.iter().position(|p| p.mask == mask) {
                let p = c.variants.swap_remove(at);
                owners.push(li);
                texts.push(p.rules);
                exts.push(p.ext);
            }
        }
        let trusted: Vec<bool> = owners.iter().map(|&li| inputs[li].trusted).collect();
        let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
        let compiled = compile_lists_checked(&refs, &trusted, known, policy);
        let mut sx = Vec::new();
        for t in &texts {
            sx_lines(t, &mut sx);
        }
        out.sources.push(VariantSource {
            mask,
            blob: compiled.blob,
            sx,
        });
        for (((li, text), mut ext), mut stats) in owners
            .into_iter()
            .zip(texts)
            .zip(exts)
            .zip(compiled.per_list)
        {
            stats.ext += ext.len();
            for e in ext.iter_mut().chain(stats.ext_rules.iter_mut()) {
                e.variants = mask;
            }
            out.ext.extend(ext.into_iter().map(|e| (li, e)));
            out.ext.extend(
                std::mem::take(&mut stats.ext_rules)
                    .into_iter()
                    .map(|e| (li, e)),
            );
            out.texts.push((li, text));
            out.per_list.push((li, stats));
        }
    }
    out
}
