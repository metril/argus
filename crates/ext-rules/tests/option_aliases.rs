//! Network option synonyms: every spelling in uBO's option table (`static-filtering-parser.js`,
//! `netOptionTokenDescriptors`) and in AdGuard's KB "Modifiers" pages must end up the same as the
//! canonical spelling, through the whole path: conversion, the network engine, the extended parser.

use ext_rules::parse_rule;
use filter_engine::{compile_lists, convert, ConvertOptions, ListFormat};

/// What the pipeline makes of one rule: engine rules, parsed extended rules (their action name),
/// and rejects.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    network: usize,
    ext: Vec<String>,
    rejected: usize,
}

fn outcome(rule: &str) -> Outcome {
    let c = convert(
        &format!("{rule}\n"),
        &ConvertOptions {
            format: ListFormat::Adguard,
            ..Default::default()
        },
    );
    let mut out = Outcome {
        network: 0,
        ext: Vec::new(),
        rejected: c.stats.error_count,
    };
    let compiled = compile_lists(&[&c.rules]);
    let s = &compiled.per_list[0];
    out.network = s.network;
    out.rejected += s.rejected;
    let mut ext = c.ext.clone();
    ext.extend(s.ext_rules.iter().cloned());
    for e in &ext {
        match parse_rule(e) {
            Ok(p) => out.ext.push(format!(
                "{:?}:{}:{}",
                p.action,
                p.exception,
                p.target_mask()
            )),
            Err(e) => out.ext.push(format!("error {e}")),
        }
    }
    out
}

fn applied(o: &Outcome) -> bool {
    o.rejected == 0
        && (o.network > 0 || !o.ext.is_empty())
        && !o.ext.iter().any(|e| e.starts_with("error"))
}

/// (alias spelling, canonical spelling); both are tried alone and next to `$denyallow` (which
/// sends the rule to the extended parser).
const PAIRS: &[(&str, &str)] = &[
    ("first-party", "1p"),
    ("third-party", "3p"),
    ("~third-party", "~3p"),
    ("strict-first-party", "strict1p"),
    ("strict-third-party", "strict3p"),
    ("xmlhttprequest", "xhr"),
    ("stylesheet", "css"),
    ("subdocument", "frame"),
    ("document", "doc"),
    ("object-subrequest", "object"),
    ("beacon", "ping"),
    ("~beacon", "~ping"),
    ("from=a.test", "domain=a.test"),
    ("queryprune=utm", "removeparam=utm"),
    ("queryprune=/^utm/", "removeparam=/^utm/"),
    ("rewrite=noopjs", "redirect=noopjs"),
    ("rewrite=abp-resource:blank-js", "redirect=blank-js"),
    ("mp4", "media,redirect=noopmp4-1s"),
    ("empty", "redirect=nooptext"),
    ("responseheader=via", "header=via"),
    ("uritransform=/a/b/", "urltransform=/a/b/"),
];

#[test]
fn every_blocking_alias_is_its_canonical_form() {
    for (alias, canon) in PAIRS {
        for extra in ["", ",denyallow=b.test"] {
            let (a, c) = (
                outcome(&format!("||a.test^${alias}{extra}")),
                outcome(&format!("||a.test^${canon}{extra}")),
            );
            assert!(
                applied(&c),
                "canonical `{canon}{extra}` is not applied: {c:?}"
            );
            assert!(applied(&a), "alias `{alias}{extra}` is not applied: {a:?}");
            // `empty`/`mp4` may differ in how a redirect is split between engine and extended
            // rules only when the engine does not take it; the totals must still agree.
            assert_eq!(
                (a.network + a.ext.len(), a.rejected),
                (c.network + c.ext.len(), c.rejected),
                "`{alias}{extra}` vs `{canon}{extra}`"
            );
            if !matches!(*alias, "mp4" | "empty") {
                assert_eq!(a, c, "`{alias}{extra}` vs `{canon}{extra}`");
            }
        }
    }
}

#[test]
fn every_exception_alias_is_its_canonical_form() {
    for (alias, canon) in [
        ("ghide", "generichide"),
        ("ehide", "elemhide"),
        ("shide", "specifichide"),
        ("doc", "document"),
        ("strict-first-party", "strict1p"),
        ("strict-third-party", "strict3p"),
    ] {
        let (a, c) = (
            outcome(&format!("@@||a.test^${alias}")),
            outcome(&format!("@@||a.test^${canon}")),
        );
        assert!(applied(&c), "canonical `{canon}`: {c:?}");
        assert_eq!(a, c, "`{alias}` vs `{canon}`");
    }
}

#[test]
fn unmapped_snippet_unsupported() {
    use ext_rules::{ExtKind, ExtRule, RuleError};
    let r = parse_rule(&ExtRule::new(
        ExtKind::Snippet,
        "a.test#$#hide-if-contains x",
    ));
    let Err(RuleError::Unsupported(why)) = r else {
        panic!("{r:?}")
    };
    assert!(
        why.contains("hide-if-contains") && why.contains("AdGuard"),
        "{why}"
    );
    // Runtime-native snippets still parse, several calls per rule.
    let r = parse_rule(&ExtRule::new(
        ExtKind::Snippet,
        "a.test#$#log 'a b' c; log-addEventListener",
    ))
    .unwrap();
    assert!(r.raw.contains("log"));
}
