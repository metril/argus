//! Why cosmetic, HTML-filter and page-scoped rules are not active on the real lists (ignored;
//! needs `ARGUS_LISTS_DIR`, a directory of cached list files). Run:
//! `ARGUS_LISTS_DIR=<dir> ARGUS_REPORT_OUT=<file> cargo test -p ext-rules --test cosmetic_report -- --ignored --nocapture`
//!
//! Prints, per (state, reason), how many handed-off rules fall in it, for rules that are cosmetic,
//! scriptlet, HTML filters, or carry a page-scope modifier (`$app`, `$extension`, `$network`).
//! (The network-rule report is another test, in its own file.)

use std::collections::BTreeMap;

use ext_rules::{ExtIndex, RuleState};
use filter_engine::pipeline::{build_set, ListInput};
use filter_engine::ListFormat;

fn category(raw: &str) -> Option<&'static str> {
    let r = raw.trim();
    let after_prefix = if r.starts_with("[$") {
        r.find(']').map_or(r, |i| &r[i + 1..])
    } else {
        r
    };
    if after_prefix.contains("##^") || after_prefix.contains("#@#^") {
        Some("html-filter ##^")
    } else if after_prefix.contains("$$") || after_prefix.contains("$@$") {
        Some("html-filter $$")
    } else if r.starts_with("[$") {
        Some("[$...] prefix")
    } else if [
        "##", "#@#", "#?#", "#@?#", "#$#", "#@$#", "#$?#", "#%#", "#@%#",
    ]
    .iter()
    .any(|m| after_prefix.contains(m))
    {
        Some("cosmetic / scriptlet")
    } else if r.contains("$app=") || r.contains(",app=") {
        Some("network $app")
    } else if r.contains("$extension") || r.contains(",extension") {
        Some("network $extension")
    } else {
        None
    }
}

#[test]
#[ignore = "needs ARGUS_LISTS_DIR"]
fn cosmetic_unsupported_report() {
    let dir = std::env::var("ARGUS_LISTS_DIR").expect("ARGUS_LISTS_DIR");
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .collect();
    paths.sort();
    let inputs: Vec<ListInput> = paths
        .iter()
        .filter_map(|p| {
            Some(ListInput {
                id: p.file_name()?.to_string_lossy()[..12].to_string(),
                content: std::fs::read_to_string(p).ok()?,
                format: ListFormat::Auto,
                trusted: true,
                ..Default::default()
            })
        })
        .collect();
    let built = build_set(&inputs);
    let idx = ExtIndex::build(&built.ext);
    // (category, state, reason) -> (count, samples)
    let mut groups: BTreeMap<(String, String, String), (usize, Vec<String>)> = BTreeMap::new();
    let mut per_cat: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (i, r) in built.ext.iter().enumerate() {
        let Some(cat) = category(&r.raw) else {
            continue;
        };
        let st = idx.state_of(i).cloned();
        let e = per_cat.entry(cat).or_default();
        e.0 += 1;
        let (state, reason) = match &st {
            Some(RuleState::Unsupported(w)) => ("unsupported", w.clone()),
            Some(RuleState::Invalid(w)) => ("invalid", w.clone()),
            Some(RuleState::NotEnforced(w)) => ("not_enforced", w.clone()),
            Some(RuleState::NotApplicable(w)) => ("not_applicable", w.clone()),
            _ => continue,
        };
        e.1 += 1;
        let short: String = reason.chars().take(110).collect();
        let g = groups
            .entry((cat.to_string(), state.to_string(), short))
            .or_default();
        g.0 += 1;
        if g.1.len() < 3 {
            g.1.push(r.raw.chars().take(140).collect());
        }
    }
    // How the active `##^` / `$$` rules are applied: streamed, on the parsed document, or (a selector
    // the streaming rewriter cannot parse, with nothing to take it) never.
    let (mut streamed, mut parsed, mut dropped) = (0usize, 0usize, 0usize);
    let mut dropped_samples: Vec<String> = Vec::new();
    let mut parsed_samples: Vec<String> = Vec::new();
    for (i, r) in built.ext.iter().enumerate() {
        if !matches!(idx.state_of(i), Some(RuleState::Active)) {
            continue;
        }
        let Ok(p) = ext_rules::parse_rule(r) else {
            continue;
        };
        let ext_rules::Action::HtmlRemove(h) = &p.action else {
            continue;
        };
        if p.exception {
            continue;
        }
        let lol_ok = h.css.parse::<lol_html::Selector>().is_ok();
        // What the proxy does with the rule: a rule that needs the document, or whose selector the
        // streaming rewriter cannot parse, goes to the parsed-document path.
        let doc_path = h.needs_document || !lol_ok; // BASELINE: replaced by `false`
        if doc_path {
            parsed += 1;
            parsed_samples.push(r.raw.chars().take(150).collect());
        } else if lol_ok {
            streamed += 1;
        } else {
            dropped += 1;
            if dropped_samples.len() < 40 {
                dropped_samples.push(r.raw.chars().take(150).collect());
            }
        }
    }
    let mut out = String::new();
    out.push_str(&format!(
        "active HTML filters: {streamed} streamed, {parsed} on the parsed document, {dropped} never applied (selector the streaming rewriter cannot parse, nothing else takes it)\n"
    ));
    for s in &dropped_samples {
        out.push_str(&format!("          never applied: {s}\n"));
    }
    for s in &parsed_samples {
        out.push_str(&format!("          parsed document: {s}\n"));
    }
    out.push_str(
        "category: rules / not active (unsupported, invalid, not_enforced, not_applicable)\n",
    );
    for (c, (n, bad)) in &per_cat {
        out.push_str(&format!("  {c}: {n} / {bad}\n"));
    }
    out.push_str("\nreasons:\n");
    for ((cat, state, reason), (n, samples)) in &groups {
        out.push_str(&format!("{n:6}  [{cat}] {state}: {reason}\n"));
        for s in samples {
            out.push_str(&format!("          e.g. {s}\n"));
        }
    }
    eprintln!("{out}");
    if let Ok(p) = std::env::var("ARGUS_REPORT_OUT") {
        std::fs::write(p, out).unwrap();
    }
}

/// The page-scope index (`dom_ids`) against a scan of every rule (`applies_to_page`), on the real
/// lists: for each page-scoped rule a few URLs derived from its own domain list (plus URLs shaped
/// like the `[$url=]` regexes of the lists), 0 differences expected.
#[test]
#[ignore = "needs ARGUS_LISTS_DIR"]
fn page_scope_index_equals_scan_on_real_lists() {
    let dir = std::env::var("ARGUS_LISTS_DIR").expect("ARGUS_LISTS_DIR");
    let mut inputs = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if let Ok(content) = std::fs::read_to_string(&p) {
            inputs.push(ListInput {
                id: p.file_name().unwrap().to_string_lossy()[..12].to_string(),
                content,
                format: ListFormat::Auto,
                trusted: true,
                ..Default::default()
            });
        }
    }
    inputs.sort_by(|a, b| a.id.cmp(&b.id));
    let built = build_set(&inputs);
    let idx = ExtIndex::build(&built.ext);
    let mut urls: std::collections::BTreeSet<String> = [
        "https://abcde.cc/e/AbCdEfGhIj",
        "https://abcde12.cc/x/AbCdEfGhIjKl?ref=1",
        "https://abcde12.cc/x/AbCdEfGhIjKl?referer=1",
        "http://10.1.2.3/p?__cpo=aHR0cA",
        "https://example.org/",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for r in &built.ext {
        let raw = r.raw.trim();
        let body = raw
            .find(']')
            .filter(|_| raw.starts_with("[$"))
            .map_or(raw, |i| &raw[i + 1..]);
        let Some(end) = [
            "##", "#@#", "#?#", "#$#", "#%#", "#@%#", "#@$#", "#@?#", "$$", "$@$",
        ]
        .iter()
        .filter_map(|m| body.find(m))
        .min() else {
            continue;
        };
        for d in body[..end].split(',') {
            let d = d.trim_start_matches('~');
            if d.is_empty() || d.starts_with('/') || d.contains('*') {
                continue;
            }
            for path in ["/", "/p?x=1", "/rinku/land/", "/adsmanager"] {
                urls.insert(format!("https://{d}{path}"));
                urls.insert(format!("https://www.{d}{path}"));
            }
        }
    }
    let mut compared = 0usize;
    let mut hits = 0usize;
    for u in &urls {
        let (a, b) = (
            idx.debug_dom_matches_url(u, true),
            idx.debug_dom_matches_url(u, false),
        );
        assert_eq!(a, b, "{u}");
        compared += 1;
        hits += a.len();
    }
    eprintln!("{compared} URLs, {hits} page-scoped rule hits, 0 differences");
    assert!(hits > 0);
}
