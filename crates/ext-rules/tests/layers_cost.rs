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

fn response_rules(n: usize) -> Vec<String> {
    (0..n)
        .map(|i| match i % 6 {
            0 => format!("||own{i}.test^$replace=/a{i}/b{i}/"),
            1 => format!("||own{i}.test^$removeheader=x-a{i}"),
            2 => format!("||own{i}.test^$csp=img-src 'none'"),
            3 => format!("||own{i}.test^$cookie=c{i}"),
            4 => format!("own{i}.test##^script:has-text(x{i})"),
            _ => format!("||own{i}.test^$header=x-a{i}:yes"),
        })
        .collect()
}

const HTML_HEADERS: [(&str, &str); 1] = [("content-type", "text/html")];

fn plan_in(l: ExtLayers<'_>, url: &str, ty: ResourceType) -> String {
    let r = RequestInfo::new(url, "GET", ty);
    format!(
        "{:?}",
        l.response_plan(
            &r,
            &ResponseInfo {
                status: 200,
                headers: &HTML_HEADERS,
            },
        )
    )
}

/// What a response's view costs, per snapshot decisions only: with no own layer, or an own layer
/// with nothing a response can act on, the view is the single index and the plan allocates exactly
/// what the index's own does (nothing, for a response no rule matches).
#[test]
fn a_response_view_without_own_response_rules_costs_what_the_single_index_does() {
    let base = build(&response_rules(60));
    let own_requests_only = build(&request_rules(10));
    let urls = [
        "https://nothing.test/a.js",
        "https://www.example.org/x?y=1",
        "https://own3.test/",
        "https://own0.test/a.js",
    ];
    for u in urls {
        let r = RequestInfo::new(u, "GET", ResourceType::Document);
        let resp = ResponseInfo {
            status: 200,
            headers: &HTML_HEADERS,
        };
        let one = |r: &RequestInfo<'_>| base.response_plan(r, &resp);
        let none = |r: &RequestInfo<'_>| {
            ExtLayers::for_responses(Some(&base), None).response_plan(r, &resp)
        };
        let req_only = |r: &RequestInfo<'_>| {
            ExtLayers::for_responses(Some(&base), Some(&own_requests_only)).response_plan(r, &resp)
        };
        one(&r);
        none(&r);
        req_only(&r);
        let a0 = allocs();
        let p1 = one(&r);
        let a1 = allocs();
        let p2 = none(&r);
        let a2 = allocs();
        let p3 = req_only(&r);
        let a3 = allocs();
        assert_eq!(a1 - a0, a2 - a1, "{u}: no own layer");
        assert_eq!(a1 - a0, a3 - a2, "{u}: an own layer with no response rules");
        assert_eq!(format!("{p1:?}"), format!("{p2:?}"), "{u}");
        assert_eq!(format!("{p1:?}"), format!("{p3:?}"), "{u}");
        if p1.is_noop() && p1.matched.is_empty() {
            assert_eq!(
                a1 - a0,
                0,
                "{u}: a response no rule matches allocates nothing"
            );
        }
    }
    assert!(!ExtLayers::for_responses(Some(&base), Some(&own_requests_only)).has_own());
}

/// With own response rules in the view, a response none of them matches still allocates nothing
/// and the plan equals the single index's.
#[test]
fn own_response_rules_cost_nothing_on_a_response_they_do_not_match() {
    let base = build(&response_rules(60));
    let own = build(&response_rules(5));
    let view = ExtLayers::for_responses(Some(&base), Some(&own));
    assert!(view.has_own());
    let resp = ResponseInfo {
        status: 200,
        headers: &HTML_HEADERS,
    };
    for u in ["https://nothing.test/a.js", "https://www.example.org/x?y=1"] {
        let r = RequestInfo::new(u, "GET", ResourceType::Document);
        view.response_plan(&r, &resp);
        let a0 = allocs();
        let p = view.response_plan(&r, &resp);
        let a1 = allocs();
        assert!(p.is_noop() && p.matched.is_empty());
        assert_eq!(a1 - a0, 0, "{u}");
        assert_eq!(
            plan_in(view, u, ResourceType::Document),
            plan_in(ExtLayers::one(&base), u, ResourceType::Document)
        );
    }
}

#[test]
fn an_own_response_index_of_ten_rules_is_small() {
    let rules = response_rules(10);
    let before = live();
    let idx = build(&rules);
    let held = live() - before;
    assert!(idx.len() == 10 && idx.acts_on_responses());
    assert!(held < 40 * 1024, "{held} bytes for 10 own response rules");
}
