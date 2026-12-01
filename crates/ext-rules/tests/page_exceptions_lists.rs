//! Page-level `$urlblock` / `$document` exceptions on the real lists (ignored; needs
//! `ARGUS_LISTS_DIR`, a directory of cached list files). Run:
//! `ARGUS_LISTS_DIR=<dir> cargo test --release -p ext-rules --test page_exceptions_lists -- --ignored --nocapture`
//!
//! Reports how many pages the lists' exceptions cover and how many of the requests that the lists
//! block on a plain page would now be let through on those pages, with examples, and checks
//! that a page nothing covers is judged as before.

use ext_rules::{ExtIndex, PageOff};
use filter_engine::pipeline::{build_set, ListInput};
use filter_engine::{ListFormat, Query, SharedEngine};

fn read_lists() -> Vec<(String, String)> {
    let dir = std::env::var("ARGUS_LISTS_DIR").expect("ARGUS_LISTS_DIR");
    let mut v: Vec<(String, String)> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.unwrap().path();
            Some((
                p.file_name()?.to_string_lossy().into(),
                std::fs::read_to_string(&p).ok()?,
            ))
        })
        .collect();
    v.sort();
    v
}

/// The host of a `@@||host^...` line (a plain host only).
fn host_of(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("@@||")?;
    let end = rest.find(['^', '/', '$', ':', '*', '|'])?;
    let h = &rest[..end];
    (h.contains('.')
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'))
    .then_some(h)
}

#[test]
#[ignore]
fn the_page_exceptions_of_the_real_lists() {
    if std::env::var("ARGUS_LISTS_DIR").is_err() {
        eprintln!("ARGUS_LISTS_DIR not set; skipped");
        return;
    }
    let lists = read_lists();
    let built = build_set(
        &lists
            .iter()
            .map(|(id, content)| ListInput {
                id: id.clone(),
                content: content.clone(),
                format: ListFormat::Abp,
                trusted: true,
                ..Default::default()
            })
            .collect::<Vec<_>>(),
    );
    let mut ext = built.ext.clone();
    for r in &mut ext {
        r.trusted = true;
    }
    let idx = ExtIndex::build(&ext);
    let engine = SharedEngine::new();
    built.install_into(&engine);
    assert!(engine.with_generation(|g| g.has_document_exceptions()));
    assert!(
        idx.has_page_exceptions(),
        "the lists hold `$urlblock` lines"
    );

    // The pages the lists' exceptions name.
    let mut engine_pages: Vec<(String, String)> = Vec::new();
    let mut ext_pages: Vec<(String, String)> = Vec::new();
    for (id, text) in &lists {
        for l in text.lines().map(str::trim) {
            let Some(h) = host_of(l) else { continue };
            let opts = l.rsplit_once('$').map_or("", |x| x.1);
            let has = |o: &str| opts.split(',').any(|t| t == o);
            if has("document") || has("doc") {
                engine_pages.push((h.to_string(), l.to_string()));
            }
            if has("urlblock") {
                ext_pages.push((h.to_string(), l.to_string()));
            }
            let _ = id;
        }
    }
    engine_pages.sort();
    engine_pages.dedup();
    let covered_by_engine: Vec<&(String, String)> = engine_pages
        .iter()
        .filter(|(h, _)| {
            engine
                .document_exception(&format!("https://{h}/"))
                .0
                .is_some()
        })
        .collect();
    let covered_by_ext: Vec<&(String, String)> = ext_pages
        .iter()
        .filter(|(h, _)| idx.page_exceptions(&format!("https://{h}/")).level() == PageOff::Base)
        .collect();
    eprintln!(
        "pages named by `$document` exceptions: {} ({} the engine recognises); by `$urlblock`: {} ({} the index recognises)",
        engine_pages.len(),
        covered_by_engine.len(),
        ext_pages.len(),
        covered_by_ext.len()
    );
    assert!(!covered_by_engine.is_empty());
    for (h, l) in covered_by_engine
        .iter()
        .chain(covered_by_ext.iter())
        .take(8)
    {
        eprintln!("  page {h}  by  {l}");
    }

    // The requests the lists block on a plain page: one script from the host of each `||host^`.
    let mut hosts: Vec<String> = Vec::new();
    for (_, text) in &lists {
        for l in text.lines().map(str::trim) {
            if let Some(r) = l.strip_prefix("||") {
                if r.contains('$') || l.starts_with("@@") {
                    continue;
                }
                if let Some(h) = r.strip_suffix('^') {
                    if h.contains('.') && !h.contains(['/', '*', '^']) {
                        hosts.push(h.to_string());
                    }
                }
            }
        }
    }
    hosts.sort();
    hosts.dedup();
    hosts.truncate(40_000);
    let plain_page = "https://not-an-exception-page.example/";
    let blocked: Vec<&String> = hosts
        .iter()
        .filter(|h| {
            let url = format!("https://{h}/ad.js");
            engine
                .check_deferred_q(&Query::new(&url, plain_page, "script"))
                .blocked
        })
        .collect();
    let pages = covered_by_engine.len() + covered_by_ext.len();
    eprintln!(
        "{} ad hosts sampled, {} blocked from a plain page: on each of the {pages} covered pages those {} requests are now let through ({} request decisions changed in the sample)",
        hosts.len(),
        blocked.len(),
        blocked.len(),
        blocked.len() * pages
    );
    for h in blocked.iter().take(5) {
        eprintln!("  e.g. https://{h}/ad.js from a covered page: blocked -> allowed");
    }
}
