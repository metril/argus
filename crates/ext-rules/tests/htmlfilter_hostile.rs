//! The parsed-document HTML filters against hostile pages: 3 MiB of deep nesting, wide fan-out,
//! huge attribute lists and malformed markup, with every operator. The filters run on a thread
//! with the stack of a tokio blocking-pool thread (2 MiB), and each case must end (filtered or
//! cleanly skipped) within its deadline. Release builds abort on a panic or a stack overflow, so
//! neither may happen at all: a panic here fails the test, an overflow kills the test process.

use std::time::{Duration, Instant};

use ext_rules::htmlfilter::{apply, Limits, Skip};
use ext_rules::{parse_rule, Action, Budget, ExtKind, ExtRule, HtmlRemoval};

/// The default stack of a thread in tokio's blocking pool.
const POOL_STACK: usize = 2 * 1024 * 1024;
const MB3: usize = 3 * 1024 * 1024;
const DEADLINE: Duration = Duration::from_millis(1500);

fn rules(raws: &[&str]) -> Vec<HtmlRemoval> {
    raws.iter()
        .map(|r| {
            match parse_rule(&ExtRule::new(ExtKind::Other, &format!("x.test##^{r}")))
                .unwrap_or_else(|e| panic!("{r}: {e:?}"))
                .action
            {
                Action::HtmlRemove(h) => h,
                a => panic!("{a:?}"),
            }
        })
        .collect()
}

/// Every operator, as a rule list.
const ALL_OPS: &[&str] = &[
    "div:has-text(needle)",
    "div:has-text(/ne+dle/i)",
    "div:min-text-length(100000)",
    "div:has(span)",
    "div:not(:has(b))",
    "div:if(> i)",
    "div:if-not(b)",
    "i:upward(2)",
    "i:upward(div)",
    "b:xpath(..)",
    "div:xpath(//div[contains(., 'needle')])",
    "div:xpath(//*[following-sibling::b])",
    "i:has(+ b)",
    "b ~ i",
    "div div b",
    "div div div i",
    "div b + i",
    "template:content(b)",
];

type Outcome = (Result<Option<usize>, Skip>, Duration);

/// Run `rs` over `doc` on a pool-sized stack.
fn run(doc: String, raws: &[&str]) -> Outcome {
    run_within(doc, raws, DEADLINE)
}

fn run_within(doc: String, raws: &[&str], deadline: Duration) -> Outcome {
    let rs = rules(raws);
    std::thread::Builder::new()
        .stack_size(POOL_STACK)
        .spawn(move || {
            let refs: Vec<&HtmlRemoval> = rs.iter().collect();
            let t = Instant::now();
            let r = apply(&doc, &refs, &mut Budget::new(), &Limits::within(deadline));
            (r.map(|a| a.html.map(|h| h.len())), t.elapsed())
        })
        .unwrap()
        .join()
        .expect("the filters panicked")
}

/// The case ended in time, filtered or skipped.
fn bounded(o: &Outcome) {
    assert!(
        o.1 < DEADLINE + Duration::from_millis(1500),
        "took {:?}: {:?}",
        o.1,
        o.0
    );
}

/// Run one document per unit at the same time.
fn run_each(docs: Vec<String>, raws: &[&str]) -> Vec<Outcome> {
    std::thread::scope(|s| {
        let hs: Vec<_> = docs
            .into_iter()
            .map(|d| s.spawn(move || run(d, raws)))
            .collect();
        hs.into_iter()
            .map(|h| h.join().expect("a case panicked"))
            .collect()
    })
}

fn rep(unit: &str) -> String {
    unit.repeat(MB3 / unit.len())
}

#[test]
fn nesting_of_100k_levels_is_skipped_as_too_deep() {
    for raws in [ALL_OPS, &["div:xpath(//div)"][..], &["div:has-text(x)"][..]] {
        let o = run(format!("<body>{}", "<div>".repeat(100_000)), raws);
        bounded(&o);
        assert_eq!(o.0, Err(Skip::TooDeep));
    }
    // Three MiB of it, and the shapes that keep the parser's own stack deep.
    let units = [
        "<div>",
        "<a><div>",
        "<b><i>x",
        "<span><p>",
        "<table><tr><td>",
    ];
    let docs = units.iter().map(|u| format!("<body>{}", rep(u))).collect();
    for (unit, o) in units.iter().zip(run_each(docs, ALL_OPS)) {
        bounded(&o);
        assert!(
            matches!(o.0, Err(Skip::TooDeep | Skip::TooLarge | Skip::TimedOut)),
            "{unit}: {:?}",
            o.0
        );
    }
}

#[test]
fn nesting_at_the_limit_is_filtered_on_a_small_stack() {
    let depth = Limits::MAX_DEPTH - 8;
    let inner = "<i>needle</i><b></b>";
    let doc = format!(
        "<html><body>{}{inner}{}</body></html>",
        "<div>".repeat(depth),
        "</div>".repeat(depth)
    );
    let o = run(
        doc,
        &[
            "div:has-text(needle)",
            "i:upward(2)",
            "b:xpath(..)",
            "div:has(span)",
            "div:if(> i)",
        ],
    );
    bounded(&o);
    // Every div holds the needle, so the first rule removes them all: a result, not a skip.
    assert!(matches!(o.0, Ok(Some(_))), "{:?}", o.0);
}

#[test]
fn a_million_nodes_are_skipped_as_too_large() {
    // A generous deadline: the verdict is the node count, not the clock (debug builds are slow).
    let o = run_within(
        format!("<body>{}", rep("<br>")),
        ALL_OPS,
        Duration::from_secs(30),
    );
    assert_eq!(o.0, Err(Skip::TooLarge));
}

#[test]
fn a_huge_attribute_list_ends_in_time() {
    let attrs: String = (0..300_000).map(|i| format!("a{i}=1 ")).collect();
    let o = run(format!("<body><div {attrs}>needle</div>"), ALL_OPS);
    bounded(&o);
}

#[test]
fn many_siblings_with_every_operator_end_in_time() {
    let units = ["<b></b>", "<i>x</i>", "<div><b>needle</b></div>", "<span>"];
    let docs = units.iter().map(|u| format!("<body>{}", rep(u))).collect();
    for o in run_each(docs, ALL_OPS) {
        bounded(&o);
    }
}

#[test]
fn deep_but_allowed_nesting_repeated_ends_in_time() {
    let unit = format!(
        "{}<b>needle</b>{}",
        "<div>".repeat(480),
        "</div>".repeat(480)
    );
    let o = run(format!("<body>{}", rep(&unit)), ALL_OPS);
    bounded(&o);
    // A descendant `:has()` over every element of a 480-deep forest is what the work allowance
    // is for: skipped or done, in time.
    let o = run(
        format!("<body>{}", rep(&unit)),
        &[
            "div:has(span)",
            "div:xpath(//span)",
            "div:xpath(.//b/ancestor::div)",
        ],
    );
    bounded(&o);
}

#[test]
fn malformed_markup_ends_in_time() {
    let units = [
        "<<<>>><!-- <![CDATA[ </ <a<b ",
        "<a href=\"x ' <b <!--",
        "</div></div></p></table><td></tr>",
        "<svg><foreignObject><div><svg><title><p>",
        "<table><b>x<tr><i>y<td><template>",
        "&amp;&#x0;&#xFFFFFF;&notit;<![if x]>",
        "\u{0}\u{1}\u{FFFD}<\u{0}a \u{0}=>",
        "<select><option><select><textarea><plaintext>",
    ];
    let docs = units.iter().map(|u| format!("<body>{}", rep(u))).collect();
    for o in run_each(docs, ALL_OPS) {
        bounded(&o);
    }
}

#[test]
fn xpath_that_nests_or_runs_away_is_bounded() {
    // A hostile rule text cannot nest the compiler or the evaluator past their caps.
    for x in [
        format!("{}1{}", "(".repeat(5000), ")".repeat(5000)),
        format!("//a{}", "[b".repeat(5000) + &"]".repeat(5000)),
        (0..5000).map(|_| "1").collect::<Vec<_>>().join(" or "),
    ] {
        let e = parse_rule(&ExtRule::new(
            ExtKind::Other,
            &format!("x.test##^div:xpath({x})"),
        ));
        assert!(e.is_err(), "accepted a {}-byte expression", x.len());
    }
    // An expression within the caps that is quadratic or worse over the document: stopped.
    let o = run(
        format!("<body>{}", rep("<div><b>x</b></div>")),
        &[
            "div:xpath(//*[count(//*[count(//*) > 3]) > 3])",
            "div:xpath(//div//div//div//b)",
        ],
    );
    bounded(&o);
}

#[test]
fn the_work_allowance_and_the_deadline_stop_the_filters() {
    let rs = rules(&["div:has-text(needle)", "div:xpath(//b)"]);
    let refs: Vec<&HtmlRemoval> = rs.iter().collect();
    let doc = format!("<body>{}", "<div><b>x</b></div>".repeat(20_000));
    // A few thousand steps of work are gone before the document is parsed.
    let mut l = Limits::within(Duration::from_secs(60));
    l.max_work = 5_000;
    assert_eq!(
        apply(&doc, &refs, &mut Budget::new(), &l).map(|a| a.html),
        Err(Skip::TimedOut)
    );
    // A deadline that has passed stops it at the first look at the clock.
    let l = Limits::within(Duration::ZERO);
    assert_eq!(
        apply(&doc, &refs, &mut Budget::new(), &l).map(|a| a.html),
        Err(Skip::TimedOut)
    );
    // With room, a document is filtered.
    let rs = rules(&["div:has-text(x):upward(1)"]);
    let refs: Vec<&HtmlRemoval> = rs.iter().collect();
    let l = Limits::within(Duration::from_secs(60));
    assert!(apply(&doc, &refs, &mut Budget::new(), &l).is_ok_and(|a| a.html.is_some()));
}

/// A 3 MiB page of nested elements, each with the whole text as its string value, against a
/// comparison of two sets of such elements: cut by the meter, in time (the memory side is in
/// `htmlfilter_memory`).
#[test]
fn comparing_sets_of_huge_strings_is_cut_by_the_meter() {
    let doc = format!(
        "<body>{}{}",
        "<div>".repeat(500),
        "abcdefgh ".repeat(MB3 / 9 - 500)
    );
    let o = run(doc, &["div:xpath(//*[.=//*])", "div:xpath(//*[. < //*])"]);
    bounded(&o);
    assert_eq!(o.0, Err(Skip::TimedOut));
}

/// A descendant combinator on a forest of 480-deep trees walks about 1e8 ancestors in one match
/// that cannot be interrupted, so it is charged first: with an allowance that covers the forest
/// and a child combinator, the descendant rule is cut before it runs.
#[test]
fn descendant_combinators_on_a_deep_forest_are_charged_before_they_run() {
    let unit = format!("{}<b>x</b>{}", "<div>".repeat(480), "</div>".repeat(480));
    // A sixth of the cap keeps the unoptimised test build quick; the ratio is what matters.
    let doc = format!("<body>{}", unit.repeat(MB3 / 6 / unit.len()));
    let with = |r: &str, work: u64| {
        let rs = rules(&[r]);
        let doc = doc.clone();
        std::thread::Builder::new()
            .stack_size(POOL_STACK)
            .spawn(move || {
                let refs: Vec<&HtmlRemoval> = rs.iter().collect();
                let l = Limits {
                    max_work: work,
                    ..Limits::within(Duration::from_secs(30))
                };
                apply(&doc, &refs, &mut Budget::new(), &l).map(|a| a.html.is_some())
            })
            .unwrap()
            .join()
            .unwrap()
    };
    assert_eq!(with("div > b", 8_000_000), Ok(true));
    assert_eq!(with("div div b", 8_000_000), Err(Skip::TimedOut));
}

/// Flat lists of a few thousand siblings are what real pages have: `+` costs one neighbour per
/// element and `:has()` the depths, so neither may make such a page be skipped. (`~` and `:nth-*`
/// count siblings and are charged by the fan-out squared.)
#[test]
fn a_flat_list_with_a_plus_or_has_rule_is_filtered() {
    let list = "<p>row</p>".repeat(6000);
    let doc = format!("<body><div>{list}<b class=ad>x</b></div><p>z</p><i class=ad>y</i>");
    for r in [
        "p + i.ad",
        "div:has(> b.ad)",
        "div:has(+ p)",
        "b.ad:upward(div)",
    ] {
        let o = run(doc.clone(), &[r]);
        bounded(&o);
        assert!(matches!(o.0, Ok(Some(_))), "{r}: {:?}", o.0);
    }
}

#[test]
fn text_of_nested_candidates_is_collected_once() {
    // 300 nested divs around 300 KB of text, every div a candidate of `:has-text`: collecting the
    // text per candidate would copy 90 MB; the per-document index makes it a slice each.
    let text = "lorem ipsum ".repeat(25_000);
    let doc = format!(
        "<body>{}{text}{}",
        "<div>".repeat(300),
        "</div>".repeat(300)
    );
    let o = run(
        doc,
        &[
            "div:has-text(/no such thing/)",
            "div:min-text-length(99999999)",
        ],
    );
    bounded(&o);
    assert_eq!(o.0, Ok(None), "nothing matches, nothing is removed");
}

/// `cargo test --release -p ext-rules --test htmlfilter_hostile worst_case_table -- --ignored
/// --nocapture`: how long each 3 MiB hostile document takes with the real limits (2 s).
#[test]
#[ignore]
fn worst_case_table() {
    let deep500 = format!(
        "{}<b>needle</b>{}",
        "<div>".repeat(480),
        "</div>".repeat(480)
    );
    let attrs: String = (0..300_000).map(|i| format!("a{i}=1 ")).collect();
    let docs: Vec<(&str, String)> = vec![
        (
            "100k-deep divs",
            format!("<body>{}", "<div>".repeat(100_000)),
        ),
        ("3 MiB of <div>", format!("<body>{}", rep("<div>"))),
        (
            "3 MiB of <a><div> (adoption agency)",
            format!("<body>{}", rep("<a><div>")),
        ),
        (
            "3 MiB of <b><i>x (formatting)",
            format!("<body>{}", rep("<b><i>x")),
        ),
        ("3 MiB of <br> (nodes)", format!("<body>{}", rep("<br>"))),
        ("3 MiB of <b></b> flat", format!("<body>{}", rep("<b></b>"))),
        (
            "3 MiB of 480-deep forests",
            format!("<body>{}", rep(&deep500)),
        ),
        (
            "one tag, 300k attributes",
            format!("<body><div {attrs}>needle</div>"),
        ),
        (
            "3 MiB of malformed markup",
            format!("<body>{}", rep("<<<>>><!-- <![CDATA[ </ <a<b ")),
        ),
        (
            "3 MiB table foster-parenting",
            format!("<body><table>{}", rep("<b>x<tr>")),
        ),
    ];
    for (name, doc) in docs {
        let o = run_within(doc, ALL_OPS, Duration::from_secs(2));
        println!("{name:40} {:>8.0?}  {:?}", o.1, o.0);
    }
}

#[test]
#[ignore]
fn worst_case_by_rule() {
    let deep500 = format!(
        "{}<b>needle</b>{}",
        "<div>".repeat(480),
        "</div>".repeat(480)
    );
    for r in ALL_OPS {
        let o = run_within(
            format!("<body>{}", rep(&deep500)),
            &[r],
            Duration::from_secs(2),
        );
        println!("{r:50} {:>8.0?}  {:?}", o.1, o.0);
    }
}
