//! `$genericblock` on the real lists (ignored; needs `ARGUS_LISTS_DIR`, a directory of cached
//! list files). Run:
//! `ARGUS_LISTS_DIR=<dir> cargo test --release -p ext-rules --test genericblock_lists -- --ignored --nocapture`
//!
//! For every network rule of every list a request is derived (its host and path, its type), and
//! judged on pages a `$genericblock` exception covers by the build under test; the reference is a
//! freshly built engine from the same lists with the generic blocking lines removed from the
//! source text, judged the plain way. A text classifier of the source line (written here, apart
//! from the code under test) decides which lines are generic. Off such pages the verdicts must be
//! exactly what the plain check gives.

use ext_rules::ExtIndex;
use filter_engine::pipeline::{build_set, ListInput};
use filter_engine::{ListFormat, MatchResult, Query, SharedEngine};

/// Modifiers a generic blocking line may carry: the request types, parties and the
/// extended blocks that `$genericblock` leaves out as well.
const PLAIN: &[&str] = &[
    "script",
    "image",
    "stylesheet",
    "css",
    "font",
    "media",
    "object",
    "xhr",
    "xmlhttprequest",
    "subdocument",
    "frame",
    "ping",
    "websocket",
    "other",
    "document",
    "doc",
    "all",
    "third-party",
    "3p",
    "first-party",
    "1p",
    "strict1p",
    "strict3p",
    "match-case",
    "object-subrequest",
    "inline-script",
    "inline-font",
    "beacon",
    "popup-never",
];

/// `(pattern, options)` of a rule line: the text after the last `$` is the options when it opens
/// with an option name (not the `/` closing a regex).
fn split_options(l: &str) -> (&str, &str) {
    match l.rfind('$') {
        Some(i) => {
            let first = l[i + 1..].split(',').next().unwrap_or("");
            let name = first.split('=').next().unwrap_or("");
            let ok = !name.is_empty()
                && name
                    .trim_start_matches('~')
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if ok {
                (&l[..i], &l[i + 1..])
            } else {
                (l, "")
            }
        }
        None => (l, ""),
    }
}

/// Source-level answer: is this line a blocking rule with no permitted `$domain=` and nothing
/// that makes AdGuard file it elsewhere? `None`: a token this classifier does not know.
fn generic_block(line: &str) -> Option<bool> {
    let l = line.trim();
    if l.is_empty() || l.starts_with(['!', '[']) || l.starts_with("@@") {
        return Some(false);
    }
    for m in [
        "##", "#@#", "#?#", "#$#", "#%#", "#@$#", "#@%#", "#@?#", "$$", "#$?#",
    ] {
        if l.contains(m) {
            return Some(false);
        }
    }
    let (pat, opts) = split_options(l);
    if pat.is_empty() && opts.is_empty() {
        return Some(false);
    }
    let mut generic = true;
    let has = |n: &str| opts.split(',').any(|t| t.trim() == n);
    // `$popup` goes to AdGuard's popup slot, unless it is combined with `$document` / `$all`.
    let popup_alone = has("popup") && !(has("document") || has("doc") || has("all"));
    for t in opts.split(',').filter(|t| !t.is_empty()) {
        let t = t.trim();
        let tn = t.trim_start_matches('~');
        if let Some(v) = t
            .strip_prefix("domain=")
            .or_else(|| t.strip_prefix("from="))
        {
            if v.split('|').any(|d| !d.starts_with('~')) {
                generic = false;
            }
        } else if PLAIN.contains(&tn)
            || t.starts_with("reason=")
            || t.starts_with("denyallow=")
            || t.starts_with("to=")
            || t.starts_with("method=")
            || (t == "popup" && !popup_alone)
        {
        } else if matches!(
            tn,
            "important"
                | "badfilter"
                | "popup"
                | "popunder"
                | "cname"
                | "csp"
                | "removeparam"
                | "cookie"
                | "empty"
                | "mp4"
                | "all-redirect"
        ) || [
            "redirect=",
            "redirect-rule=",
            "csp=",
            "removeparam=",
            "cookie=",
            "replace=",
            "header=",
            "removeheader=",
            "ipaddress=",
            "permissions=",
            "jsonprune=",
            "xmlprune=",
            "hls=",
            "urltransform=",
            "urlskip=",
            "stealth",
            "rewrite=",
            "uritransform=",
            "network",
            "app=",
            "extension",
        ]
        .iter()
        .any(|p| t.starts_with(p))
        {
            generic = false;
        } else {
            return None;
        }
    }
    Some(generic)
}

fn request_for(line: &str, n: usize) -> Option<(String, &'static str)> {
    let l = line.trim();
    if l.starts_with(['!', '[']) || l.contains("##") || l.contains("#@#") || l.contains("#?#") {
        return None;
    }
    let l = l.strip_prefix("@@").unwrap_or(l);
    let (pat, opts) = split_options(l);
    if pat.len() > 200 || (pat.starts_with('/') && pat.ends_with('/') && pat.len() > 1) {
        return None;
    }
    let rtype = [
        "script",
        "image",
        "stylesheet",
        "xhr",
        "subdocument",
        "font",
        "media",
        "ping",
        "other",
    ]
    .iter()
    .find(|t| {
        opts.split(',')
            .any(|o| o == **t || (**t == "xhr" && o == "xmlhttprequest"))
    })
    .copied()
    .unwrap_or(["script", "image", "xhr", "other"][n % 4]);
    let body = pat
        .trim_start_matches('|')
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_start_matches("*.")
        .trim_end_matches('|')
        .replace('^', "/")
        .replace('*', "a");
    let body = body.trim_start_matches('/');
    if body.is_empty() {
        return None;
    }
    let url = if pat.starts_with("||") || pat.starts_with('|') {
        format!("https://{body}")
    } else {
        format!("https://sample.test/{body}")
    };
    let url = if url[8..].contains('/') {
        url
    } else {
        format!("{url}/")
    };
    Some((url, rtype))
}

fn read_lists() -> Vec<(String, String)> {
    let dir = std::env::var("ARGUS_LISTS_DIR").expect("ARGUS_LISTS_DIR");
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    paths.sort();
    paths
        .into_iter()
        .filter_map(|p| {
            let id = p.file_name()?.to_string_lossy().to_string();
            Some((
                id[..id.len().min(12)].to_string(),
                std::fs::read_to_string(&p).ok()?,
            ))
        })
        .collect()
}

fn inputs(lists: &[(String, String)], mut content: impl FnMut(&str) -> String) -> Vec<ListInput> {
    lists
        .iter()
        .map(|(id, text)| ListInput {
            id: id.clone(),
            content: content(text),
            format: ListFormat::Auto,
            ..Default::default()
        })
        .collect()
}

/// What the request does. Whether an exception is *named* in an allowed verdict is not compared:
/// the engine names one next to a block it cancelled, and the build under test saw that block
/// (a domain-set rule) where the reference, which never had it, did not.
fn same(a: &MatchResult, b: &MatchResult) -> bool {
    (a.blocked, a.redirect.is_some(), &a.rewritten_url)
        == (b.blocked, b.redirect.is_some(), &b.rewritten_url)
        && (!a.blocked || a.matched_rule == b.matched_rule)
}

#[test]
#[ignore = "needs ARGUS_LISTS_DIR"]
fn genericblock_pages_judge_like_a_build_without_the_generic_rules() {
    let lists = read_lists();
    let full = build_set(&inputs(&lists, |t| t.to_string()));
    let ext = full.ext.clone();
    let idx = ExtIndex::build(&ext);
    let engine = SharedEngine::new();
    full.install_into(&engine);

    let (mut removed, mut unknown) = (0usize, std::collections::BTreeMap::<String, usize>::new());
    let reference = build_set(&inputs(&lists, |t| {
        t.lines()
            .filter(|l| match generic_block(l) {
                Some(true) => {
                    removed += 1;
                    false
                }
                Some(false) => true,
                None => {
                    let k = l.rsplit('$').next().unwrap_or("").to_string();
                    *unknown.entry(k).or_default() += 1;
                    true
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }));
    let reference_engine = SharedEngine::new();
    reference.install_into(&reference_engine);
    eprintln!(
        "{} generic blocking lines removed from the reference; {} lines with a token the classifier does not know",
        removed,
        unknown.values().sum::<usize>()
    );
    for (k, n) in unknown.iter().take(15) {
        eprintln!("  unknown option text {k:?} x{n}");
    }

    // The pages the lists' own `$genericblock` exceptions cover, and ones they do not.
    let covered = [
        "https://adguardpartner.com/",
        "https://liveinternet.ru/code/x",
    ];
    let plain_pages = [
        "https://example.org/",
        "https://news.example.com/a",
        "https://adguardpartner.com.evil.test/",
    ];
    for p in covered {
        assert!(
            idx.genericblock(p).is_some(),
            "{p} is covered by a list exception"
        );
    }
    for p in plain_pages {
        assert!(idx.genericblock(p).is_none(), "{p}");
    }
    assert!(
        ext.iter()
            .filter(|r| r.raw.contains("genericblock"))
            .count()
            >= 2,
        "the lists carry the two exceptions"
    );

    let (mut requests, mut differ, mut blocked_plain, mut blocked_gb) =
        (0u64, Vec::new(), 0u64, 0u64);
    let asked = std::cell::Cell::new(0u64);
    let mut n = 0usize;
    for (_, text) in &lists {
        for line in text.lines() {
            n += 1;
            if !n.is_multiple_of(3) {
                continue;
            }
            let Some((url, rtype)) = request_for(line, n) else {
                continue;
            };
            for page in covered {
                requests += 1;
                let q = Query::new(&url, page, rtype);
                let (got, _) = engine
                    .check_gen_deferred_gb_q(&q, &|_| Some(filter_engine::GenericOff::Normal));
                let want = reference_engine.check_deferred_q(&q);
                blocked_gb += got.blocked as u64;
                if !same(&got, &want) && differ.len() < 25 {
                    differ.push(format!(
                        "{rtype} {url} on {page}: got {got:?} want {want:?} (line {line:?})"
                    ));
                } else if !same(&got, &want) {
                    differ.push(String::new());
                }
            }
            for page in plain_pages {
                let q = Query::new(&url, page, rtype);
                let (plain, _) = engine.check_gen_deferred_q(&q);
                let (got, _) = engine.check_gen_deferred_gb_q(&q, &|g| {
                    asked.set(asked.get() + 1);
                    let _ = g;
                    idx.genericblock(page)
                });
                blocked_plain += plain.blocked as u64;
                assert_eq!(format!("{plain:?}"), format!("{got:?}"), "{url} on {page}");
            }
        }
    }
    eprintln!(
        "{requests} requests on covered pages ({blocked_gb} blocked), {blocked_plain} blocked on other pages; the check was asked {} times",
        asked.get()
    );
    assert!(requests > 1000, "{requests}");
    assert!(
        blocked_plain > 100,
        "the sample must block something to mean anything"
    );
    let bad: Vec<_> = differ.iter().filter(|s| !s.is_empty()).collect();
    assert!(
        differ.is_empty(),
        "{} differences, first:\n{}",
        differ.len(),
        bad.iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}
