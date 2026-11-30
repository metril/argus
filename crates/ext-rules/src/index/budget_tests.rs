//! One allowance of regex work per request (shared by every evaluation handed the same
//! [`SharedBudget`]) and the order in which a request's rules spend it.
use std::sync::Mutex;

use super::*;
use crate::re::{Budget, SharedBudget};

fn rules(raws: &[String]) -> ExtIndex {
    let r: Vec<ExtRule> = raws
        .iter()
        .map(|raw| {
            let mut r = ExtRule::new(filter_engine::formats::ExtKind::Other, raw);
            r.trusted = true;
            r.list = "L".into();
            r
        })
        .collect();
    let i = ExtIndex::build(&r);
    for n in 0..raws.len() {
        assert!(matches!(i.state_of(n), Some(RuleState::Active)), "{n}");
    }
    i
}

/// Exponential back-reference rules: each runs to the 100,000-step limit on [`hot_url`].
fn exponential(n: usize) -> Vec<String> {
    (0..n)
        .map(|k| format!(r"/^https:\/\/x\.example\/(a|a)+\1b(?!{k})/$script"))
        .collect()
}

fn hot_url() -> String {
    format!("https://x.example/{}cb", "a".repeat(600))
}

fn decide(i: &ExtIndex, url: &str, budget: Option<&SharedBudget>) -> RequestDecision {
    i.request_decision(&RequestInfo {
        budget,
        ..RequestInfo::new(url, "GET", ResourceType::Script)
    })
}

#[test]
fn evaluations_handed_one_budget_share_its_attempts() {
    let i = rules(&exponential(6));
    let url = hot_url();
    // Alone, each evaluation gets its own 3 attempts: 3 rules run and 3 are refused, twice.
    let b = Mutex::new(Budget::limited(3));
    decide(&i, &url, Some(&b));
    assert!(b.lock().unwrap().exhausted(), "the first call used it up");
    let before = i.drain_regex_trips().iter().map(|t| t.2).sum::<u32>();
    assert_eq!(before, 6, "3 ran to the step limit, 3 were refused");
    // The second call on the same request starts with nothing: every rule is refused unrun.
    decide(&i, &url, Some(&b));
    let t = std::time::Instant::now();
    decide(&i, &url, Some(&b));
    let refused = t.elapsed();
    // Without sharing, the same call gets a fresh allowance and runs rules again.
    let own = Mutex::new(Budget::limited(3));
    let t = std::time::Instant::now();
    decide(&i, &url, Some(&own));
    let fresh = t.elapsed();
    assert!(
        refused * 3 < fresh,
        "a shared, spent budget refuses without running ({refused:?} vs {fresh:?})"
    );
}

#[test]
fn a_request_without_a_shared_budget_gets_a_fresh_one_per_call() {
    let i = rules(&exponential(6));
    let url = hot_url();
    decide(&i, &url, None);
    let first = i.drain_regex_trips().iter().map(|t| t.2).sum::<u32>();
    decide(&i, &url, None);
    let second = i.drain_regex_trips().iter().map(|t| t.2).sum::<u32>();
    assert_eq!(first, 6);
    assert_eq!(second, 6, "the second call ran its rules again");
}

/// A rule whose regex is lazy (compiles on first use) and on the plain engine: it needs the
/// allowance only to compile.
fn lazy_rule() -> String {
    r"/^https:\/\/x\.example\/.{500,2000}$/$script,match-case".to_string()
}

#[test]
fn rules_that_cannot_run_a_backtracker_are_judged_before_the_ones_that_can() {
    crate::re::set_time_bound(std::time::Duration::from_secs(60));
    // The lazy rule comes after 6 exponential ones. If they went first they would use up the
    // 2 attempts and the lazy rule would be refused its compile ("absent"); judged first, it
    // blocks.
    let mut raws = exponential(6);
    raws.push(lazy_rule());
    let i = rules(&raws);
    let url = hot_url();
    let b = Mutex::new(Budget::limited(2));
    let d = decide(&i, &url, Some(&b));
    assert_eq!(d.block, Some(6), "the lazy tier-2 rule blocked: {d:?}");
    assert!(
        b.lock().unwrap().exhausted(),
        "and the backtrackers still spent it"
    );
}
