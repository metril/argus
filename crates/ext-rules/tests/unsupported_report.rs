//! Ignored report: how many extended rules of the owner's cached lists are unsupported,
//! malformed or not enforced, by reason.
//!
//! `ARGUS_LISTS_DIR=<dir of list files> cargo test --release -p ext-rules --test unsupported_report
//! -- --ignored --nocapture`
use std::collections::BTreeMap;

use ext_rules::{ExtIndex, RuleState};

#[test]
#[ignore]
fn unsupported_rules_by_reason() {
    let Ok(dir) = std::env::var("ARGUS_LISTS_DIR") else {
        eprintln!("ARGUS_LISTS_DIR not set; skipped");
        return;
    };
    let mut inputs = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if let Ok(content) = std::fs::read_to_string(&p) {
            inputs.push(filter_engine::pipeline::ListInput {
                id: p.file_name().unwrap().to_string_lossy().into(),
                content,
                trusted: true,
                ..Default::default()
            });
        }
    }
    inputs.sort_by(|a, b| a.id.cmp(&b.id));
    let built = filter_engine::pipeline::build_set(&inputs);
    let idx = ExtIndex::build(&built.ext);
    // (state, reason-bucket) -> (count, first sample)
    let mut by: BTreeMap<(&str, String), (usize, String)> = BTreeMap::new();
    let mut active = 0usize;
    for (i, r) in built.ext.iter().enumerate() {
        let st = idx.state_of(i).expect("state per rule");
        let (name, why) = match st {
            RuleState::Unsupported(w) => ("unsupported", w.as_str()),
            RuleState::NotEnforced(w) => ("not enforced", w.as_str()),
            RuleState::Invalid(w) => ("invalid", w.as_str()),
            RuleState::Active => {
                active += 1;
                continue;
            }
            _ => continue,
        };
        // The bare kind is part of the key: the same reason reads differently per kind.
        let e = by
            .entry((name, format!("[{}] {}", r.kind.as_str(), why)))
            .or_insert((0, r.raw.clone()));
        e.0 += 1;
    }
    println!("extended rules: {} total, {active} active", built.ext.len());
    let mut totals: BTreeMap<&str, usize> = BTreeMap::new();
    for ((name, _), (n, _)) in &by {
        *totals.entry(name).or_default() += n;
    }
    for (name, n) in &totals {
        println!("{name}: {n}");
    }
    let mut rows: Vec<_> = by.into_iter().collect();
    rows.sort_by(|a, b| {
        (a.0 .0, std::cmp::Reverse(a.1 .0)).cmp(&(b.0 .0, std::cmp::Reverse(b.1 .0)))
    });
    for ((name, reason), (n, sample)) in rows {
        println!(
            "{n:6}  {name:12} {reason}\n          e.g. {}",
            &sample[..sample.len().min(150)]
        );
    }
}
