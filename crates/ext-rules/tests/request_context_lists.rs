//! The request-context rules on the real lists (ignored; needs `ARGUS_LISTS_DIR`, a directory of
//! cached list files):
//! `ARGUS_LISTS_DIR=<dir> cargo test --release -p ext-rules --test request_context_lists -- --ignored --nocapture`
//!
//! Every `$header` rule of the lists is judged by the old reading (the value is the whole header
//! value, compared case-insensitively; a `/regex/` is a regex) and the new one (uBO: substring and
//! globs; AdGuard lists keep the old one), over header values made from the rule's own value. A
//! rule that matched before must still match; every new match must be one the dialect explains
//! (the old reading took `*` and `?` literally and wanted the whole value).

use ext_rules::*;

fn build(dir: &str) -> (Vec<ExtRule>, ExtIndex) {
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
    let mut ext = built.ext;
    ext.iter_mut().for_each(|r| r.trusted = true);
    let idx = ExtIndex::build(&ext);
    (ext, idx)
}

/// What `HeaderMatch` did before the dialect fix, for a plain (non-regex) value.
fn old_equals(value: &str, header: &str) -> bool {
    header.trim().eq_ignore_ascii_case(value)
}

#[test]
#[ignore = "needs ARGUS_LISTS_DIR"]
fn header_rules_of_the_real_lists_decide_the_same_or_better() {
    let Ok(dir) = std::env::var("ARGUS_LISTS_DIR") else {
        eprintln!("ARGUS_LISTS_DIR not set; skipped");
        return;
    };
    let (ext, idx) = build(&dir);
    let (mut total, mut regex, mut plain, mut globs, mut now_alive, mut contains_only) =
        (0, 0, 0, 0, 0, 0);
    let mut unexplained: Vec<String> = Vec::new();
    for id in 0..idx.len() as u32 {
        let Some(r) = idx.rule(id) else { continue };
        let Action::Header(h) = &r.action else {
            continue;
        };
        total += 1;
        let (name, val) = h.value.split_once(':').unwrap_or((&h.value, ""));
        let val = val.strip_prefix('~').unwrap_or(val);
        let is_re = val.len() > 2 && val.starts_with('/') && val.rfind('/').is_some_and(|i| i > 0);
        let adguard = ext.iter().any(|e| e.raw == r.raw && e.adguard);
        // header values built from the rule's own value
        let base = if is_re { "" } else { val };
        let samples: Vec<String> = [
            base.to_string(),
            base.to_uppercase(),
            format!(" {base} "),
            format!("x{base}"),
            format!("{base}x"),
            format!("a {base} b"),
            base.replace("*", "abc").replace('?', "z"),
            base.replace(['*', '?'], ""),
            String::new(),
        ]
        .into();
        if is_re {
            regex += 1;
        } else if val.contains(['*', '?']) {
            globs += 1;
        } else if !val.is_empty() {
            plain += 1;
        }
        let new = HeaderMatch::parse_dialect(&h.value, adguard).unwrap();
        let old_name = name.trim().to_ascii_lowercase();
        let mut alive = false;
        for s in &samples {
            let hdr = [(old_name.as_str(), s.as_str())];
            let n = new.matches(&hdr);
            if is_re || val.is_empty() || adguard {
                // regex, presence and AdGuard rules read the same as before
                let o = HeaderMatch::parse_dialect(&h.value, true)
                    .unwrap()
                    .matches(&hdr);
                if n != o {
                    unexplained.push(format!("{} on {s:?}: old {o} new {n}", r.raw));
                }
            } else {
                let o = old_equals(val, s);
                let negated = h
                    .value
                    .split_once(':')
                    .is_some_and(|(_, v)| v.starts_with('~'));
                if negated {
                    // `name:~value`: old held when the whole value differed, new when no
                    // substring/glob match: new may only turn true into false
                    if n && !o {
                        unexplained.push(format!("{} on {s:?}: old {o} new {n}", r.raw));
                    }
                } else if o && !n {
                    unexplained.push(format!("{} on {s:?}: matched before, not now", r.raw));
                } else if n && !o {
                    alive = true;
                }
            }
        }
        if alive {
            if val.contains(['*', '?']) {
                now_alive += 1;
            } else {
                contains_only += 1;
            }
        }
    }
    eprintln!(
        "header rules: {total} (regex {regex}, plain {plain}, glob {globs}); rules whose glob now \
         matches (the old reading took `*`/`?` literally): {now_alive}; plain values that now match \
         as substrings too: {contains_only}"
    );
    assert!(
        total > 0,
        "no $header rule in the lists: the check is vacuous"
    );
    assert!(unexplained.is_empty(), "{unexplained:#?}");
}

#[test]
#[ignore = "needs ARGUS_LISTS_DIR"]
fn the_request_context_rules_of_the_real_lists_are_enforced() {
    let Ok(dir) = std::env::var("ARGUS_LISTS_DIR") else {
        eprintln!("ARGUS_LISTS_DIR not set; skipped");
        return;
    };
    let (ext, idx) = build(&dir);
    let (mut top, mut reqh, mut net) = (0, 0, 0);
    for (i, e) in ext.iter().enumerate() {
        let raw = e.raw.as_str();
        let has = |o: &str| {
            raw.split_once('$')
                .is_some_and(|(_, opts)| opts.split(',').any(|t| t.starts_with(o)))
        };
        let want = if has("top=") {
            top += 1;
            true
        } else if has("requestheader=") {
            reqh += 1;
            true
        } else if raw.ends_with("$network") || raw.contains("$network,") {
            net += 1;
            true
        } else {
            false
        };
        if want {
            assert_eq!(idx.state_of(i), Some(&RuleState::Active), "{raw}");
        }
    }
    eprintln!("top= {top}, requestheader= {reqh}, $network {net}: all active");
    assert!(top + reqh > 0);
}
