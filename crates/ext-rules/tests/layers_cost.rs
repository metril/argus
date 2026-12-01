//! What the two-layer view costs. Without own extended rules the view is the single index: a
//! request no rule matches allocates nothing and consults one index. An own index of a handful of
//! rules is small. Counted per thread, so parallel tests do not disturb each other.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use ext_rules::*;

thread_local! {
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static LIVE: Cell<i64> = const { Cell::new(0) };
}

struct Counting;
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let _ = ALLOCS.try_with(|a| a.set(a.get() + 1));
        let _ = LIVE.try_with(|a| a.set(a.get() + l.size() as i64));
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let _ = LIVE.try_with(|a| a.set(a.get() - l.size() as i64));
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let _ = ALLOCS.try_with(|a| a.set(a.get() + 1));
        let _ = LIVE.try_with(|a| a.set(a.get() + n as i64 - l.size() as i64));
        System.realloc(p, l, n)
    }
}
#[global_allocator]
static G: Counting = Counting;

fn allocs() -> u64 {
    ALLOCS.with(Cell::get)
}

fn live() -> i64 {
    LIVE.with(Cell::get)
}

fn build(rules: &[String]) -> ExtIndex {
    ExtIndex::build(
        &rules
            .iter()
            .map(|r| {
                let mut x = ExtRule::new(ExtKind::Other, r);
                x.trusted = true;
                x
            })
            .collect::<Vec<_>>(),
    )
}

fn request_rules(n: usize) -> Vec<String> {
    (0..n)
        .map(|i| match i % 5 {
            0 => format!("||own{i}.test^$removeparam=p{i}"),
            1 => format!("||own{i}.test^$denyallow=cdn{i}.test"),
            2 => format!("||own{i}.test^$requestheader=x-a{i}"),
            3 => format!("||own{i}.test^$method=get"),
            _ => format!("||own{i}.test^$urltransform=/a{i}/b{i}/"),
        })
        .collect()
}

#[test]
fn a_view_without_an_own_layer_allocates_like_the_single_index() {
    let base = build(&request_rules(40));
    let headers = [("cookie", "a=1")];
    let urls = [
        "https://nothing.test/a.js",
        "https://www.example.org/x?y=1",
        "https://own3.test/a.js",
    ];
    for u in urls {
        let mut r = RequestInfo::new(u, "GET", ResourceType::Script);
        r.source_url = Some("https://page.test/");
        r.headers = &headers;
        let one = |r: &RequestInfo<'_>| base.request_decision(r);
        let view = |r: &RequestInfo<'_>| {
            ExtLayers::new(Some(&base), None).request_decision(r, Excepted::No)
        };
        one(&r);
        view(&r);
        let a0 = allocs();
        let d1 = one(&r);
        let a1 = allocs();
        let d2 = view(&r);
        let a2 = allocs();
        assert_eq!(a1 - a0, a2 - a1, "{u}: the view allocates like the index");
        assert_eq!(format!("{d1:?}"), format!("{d2:?}"), "{u}");
        if d1.is_noop() && d1.matched.is_empty() {
            assert_eq!(
                a2 - a1,
                0,
                "{u}: a request no rule matches allocates nothing"
            );
        }
    }
}

#[test]
fn own_rules_that_cannot_act_on_requests_do_not_join_the_view() {
    let base = build(&request_rules(5));
    let own = build(&[
        "||x.test^$replace=/a/b/".to_string(),
        "##^script:has-text(x)".to_string(),
    ]);
    assert!(!ExtLayers::new(Some(&base), Some(&own)).has_own());
    let own = build(&request_rules(3));
    assert!(ExtLayers::new(Some(&base), Some(&own)).has_own());
}

#[test]
fn an_own_index_of_ten_rules_is_small() {
    let rules = request_rules(10);
    let before = live();
    let idx = build(&rules);
    let held = live() - before;
    assert!(idx.len() == 10);
    // About 2.5 KiB a rule today (the parsed rule and its index entries; regexes compile lazily).
    assert!(held < 40 * 1024, "{held} bytes for 10 own rules");
    // An own text with no extended rule builds no index at all (see `proxy_core::ext::index_overlay`):
    // the empty index holds no rules.
    let before = live();
    let empty = build(&[]);
    assert!(live() - before < 1024 && empty.is_empty());
}
