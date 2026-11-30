//! Big regexes (over 256 KiB compiled) are validated at parse, dropped, and compiled again on
//! the first request that gets past the rule's cheap checks, into a process-wide byte-capped
//! cache. (Global cache: run with nextest, one process per test.)

use ext_rules::*;

fn rule(raw: &str) -> ExtRule {
    let mut r = ExtRule::new(ExtKind::Other, raw);
    r.trusted = true;
    r.list = "L".into();
    r
}

fn build(raws: &[String]) -> ExtIndex {
    let i = ExtIndex::build(&raws.iter().map(|r| rule(r)).collect::<Vec<_>>());
    for n in 0..raws.len() {
        assert!(matches!(i.state_of(n), Some(RuleState::Active)), "{n}");
    }
    i
}

/// A URL rule whose pattern compiles to about 2.8 MB (`.{500,2000}`): lazy.
fn big(n: usize) -> String {
    format!(r"/^https:\/\/h{n}\.example\/[a-z]{{3}}.{{500,2000}}end$/$script,match-case")
}

fn url(n: usize, pad: usize) -> String {
    format!("https://h{n}.example/abc{}end", "z".repeat(pad))
}

fn blocked(i: &ExtIndex, u: &str) -> bool {
    i.request_decision(&RequestInfo::new(u, "GET", ResourceType::Script))
        .block
        .is_some()
}

#[test]
fn a_lazy_rule_holds_nothing_until_a_request_reaches_it() {
    lax_time_bound();
    let i = build(&[big(0), big(1)]);
    assert_eq!(cache_stats(), (0, 0), "nothing resident after the build");
    // Too short for the pattern's minimum length (500+): no compile.
    assert!(!blocked(&i, &url(0, 10)));
    // A different host: the token `h1` is not in the URL's tokens for rule 0; nothing compiles.
    assert!(!blocked(&i, "https://other.test/abc"));
    assert_eq!(cache_stats().0, 0);
    // Long enough and on its host: compiled once, resident, and it matches.
    assert!(blocked(&i, &url(0, 600)));
    let (n, bytes) = cache_stats();
    assert_eq!(n, 1);
    assert!(bytes >= 1 << 20, "accounted at its compile size: {bytes}");
    assert!(blocked(&i, &url(0, 700)));
    assert!(
        !blocked(&i, &url(0, 5000)),
        "over 2000 characters: no match"
    );
    assert_eq!(cache_stats().0, 1, "still one: it was cached, not rebuilt");
    // Dropping the index frees the cache entries.
    drop(i);
    assert_eq!(cache_stats(), (0, 0));
}

#[test]
fn the_cache_is_capped_and_evicts_the_least_recently_used() {
    lax_time_bound();
    set_cache_cap(10 << 20);
    let raws: Vec<String> = (0..4).map(big).collect();
    let i = build(&raws);
    for n in 0..4 {
        assert!(blocked(&i, &url(n, 600)), "rule {n}");
        assert!(cache_stats().1 <= cache_cap(), "{:?}", cache_stats());
    }
    let (n, bytes) = cache_stats();
    assert!(
        (1..4).contains(&n) && bytes <= 10 << 20,
        "{n} entries, {bytes} B"
    );
    // The evicted ones are compiled again on demand and still decide correctly.
    for n in 0..4 {
        assert!(blocked(&i, &url(n, 600)), "rule {n} after eviction");
        assert!(!blocked(&i, &url(n, 5000)));
    }
    assert!(cache_stats().1 <= 10 << 20);
}

#[test]
fn concurrent_first_requests_agree_and_stay_under_the_cap() {
    lax_time_bound();
    set_cache_cap(10 << 20);
    let raws: Vec<String> = (0..4).map(big).collect();
    let i = std::sync::Arc::new(build(&raws));
    let hs: Vec<_> = (0..8)
        .map(|t| {
            let i = i.clone();
            std::thread::spawn(move || {
                for k in 0..8 {
                    let n = (t + k) % 4;
                    assert!(blocked(&i, &url(n, 600)));
                    assert!(!blocked(&i, &url(n, 100)));
                }
            })
        })
        .collect();
    hs.into_iter().for_each(|h| h.join().unwrap());
    assert!(cache_stats().1 <= 10 << 20);
}

/// A first compile of a big pattern in an unoptimised build outlasts the 50 ms a request gets.
fn lax_time_bound() {
    ext_rules::set_time_bound(std::time::Duration::from_secs(60));
}

#[test]
fn a_rule_over_half_the_cache_is_reported_when_the_index_is_built() {
    // `big` compiles to the 4 MiB rung (2.8 MB): fine under the default 24 MiB cap.
    assert!(build(&[big(0)]).heavy_regexes().is_empty());
    set_cache_cap(6 << 20);
    let small = r"/^https:\/\/s\.example\/[a-z]{3}.{20,300}end$/$script,match-case".to_string();
    let i = build(&[big(0), small]);
    let h = i.heavy_regexes();
    assert_eq!(h.len(), 1, "{h:?}");
    assert!(h[0].rule.contains("h0") && h[0].bytes > 3 << 20, "{h:?}");
}
