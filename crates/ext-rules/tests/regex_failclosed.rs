//! A regex that gives up (step limit) means "as if the rule were absent" at every site, negated or
//! not, for blocking rules and for `@@` exceptions alike: a block rule does not block, an
//! exception does not except (the block stands), a removal leaves its input alone. One row per
//! site, with a control that shows the rule works when the regex does not give up.

use ext_rules::*;

/// Exponential back-reference pattern: given up at the 100,000-step limit of the URL sites.
const P: &str = r"^(a|a)+\1b";

fn hot() -> String {
    format!("{}cb", "a".repeat(30))
}

fn rule(raw: &str) -> ExtRule {
    let mut r = ExtRule::new(ExtKind::Other, raw);
    r.trusted = true;
    r.list = "L".into();
    r
}

fn build(raws: &[&str]) -> ExtIndex {
    let i = ExtIndex::build(&raws.iter().map(|r| rule(r)).collect::<Vec<_>>());
    for (n, r) in raws.iter().enumerate() {
        assert!(
            matches!(i.state_of(n), Some(RuleState::Active)),
            "{r}: {:?}",
            i.state_of(n)
        );
    }
    i
}

fn blocked(i: &ExtIndex, url: &str, src: &str) -> bool {
    i.request_decision(&RequestInfo {
        source_url: Some(src),
        ..RequestInfo::new(url, "GET", ResourceType::Script)
    })
    .block
    .is_some()
}

fn response_blocked(i: &ExtIndex, header: &str) -> bool {
    let req = RequestInfo::new("https://x.example/a.js", "GET", ResourceType::Script);
    let h = [("x-b", "1"), ("x-h", header)];
    i.response_plan(
        &req,
        &ResponseInfo {
            status: 200,
            headers: &h,
        },
    )
    .block
    .is_some()
}

#[test]
fn removeparam_positive_and_negated() {
    let pos = build(&[&format!("||x.example^$removeparam=/{P}/")]);
    let neg = build(&[&format!("||x.example^$removeparam=~/{P}/")]);
    let run = |i: &ExtIndex, q: &str| {
        i.request_decision(&RequestInfo::new(
            &format!("https://x.example/p?{q}"),
            "GET",
            ResourceType::Xhr,
        ))
        .cleaned_url
        .map(|(u, _)| u)
    };
    let hotq = format!("{}&keep=1", hot());
    // Controls: the regex answers, the rule acts.
    assert_eq!(
        run(&pos, "aaab&keep=1").as_deref(),
        Some("https://x.example/p?keep=1")
    );
    assert_eq!(
        run(&neg, "aaab&keep=1").as_deref(),
        Some("https://x.example/p?aaab")
    );
    // Given up: nothing is removed, whichever way the condition reads.
    assert_eq!(run(&pos, &hotq), None);
    assert_eq!(run(&neg, &hotq), None, "~/re/ must not remove everything");
}

#[test]
fn header_block_and_exception_positive_and_negated() {
    let hot = hot();
    // Block rules.
    let pos = build(&[&format!("||x.example^$header=x-h:/{P}/")]);
    let neg = build(&[&format!("||x.example^$header=x-h:~/{P}/")]);
    assert!(response_blocked(&pos, "aaab") && !response_blocked(&pos, "zzz"));
    assert!(!response_blocked(&neg, "aaab") && response_blocked(&neg, "zzz"));
    assert!(!response_blocked(&pos, &hot), "positive: no block");
    assert!(!response_blocked(&neg, &hot), "negated: no block");
    // An `@@` header exception pairs with the rule of the identical value, so both give up
    // together and neither acts; there is nothing more to observe.
}

#[test]
fn domain_from_to_positive_and_negated() {
    let hot = format!("{}.example", hot());
    for opt in ["domain", "from"] {
        let page = |h: &str| format!("https://{h}/");
        let pos = build(&[&format!("||x.example^$script,{opt}=/{P}/")]);
        let neg = build(&[&format!("||x.example^$script,{opt}=~/{P}/")]);
        let url = "https://x.example/a.js";
        assert!(blocked(&pos, url, &page("aaab.example")), "{opt} control");
        assert!(!blocked(&pos, url, &page("zzz.example")));
        assert!(!blocked(&neg, url, &page("aaab.example")));
        assert!(blocked(&neg, url, &page("zzz.example")), "{opt} control");
        assert!(!blocked(&pos, url, &page(&hot)), "{opt}=/re/ gave up");
        assert!(!blocked(&neg, url, &page(&hot)), "{opt}=~/re/ gave up");
        // Exceptions.
        let epos = build(&[
            "||x.example^$script",
            &format!("@@||x.example^$script,{opt}=/{P}/"),
        ]);
        let eneg = build(&[
            "||x.example^$script",
            &format!("@@||x.example^$script,{opt}=~/{P}/"),
        ]);
        assert!(!blocked(&epos, url, &page("aaab.example")), "{opt} control");
        assert!(!blocked(&eneg, url, &page("zzz.example")), "{opt} control");
        assert!(
            blocked(&epos, url, &page(&hot)),
            "{opt}: @@ must not except"
        );
        assert!(
            blocked(&eneg, url, &page(&hot)),
            "{opt}: ~@@ must not except"
        );
    }
}

#[test]
fn to_positive_and_negated() {
    let hot = format!("{}.example", hot());
    let src = "https://page.test/";
    let url = |h: &str| format!("https://{h}/a.js");
    let pos = build(&[&format!("||example^$script,to=/{P}/")]);
    let neg = build(&[&format!("||example^$script,to=~/{P}/")]);
    assert!(blocked(&pos, &url("aaab.example"), src), "control");
    assert!(!blocked(&pos, &url("zzz.example"), src));
    assert!(!blocked(&neg, &url("aaab.example"), src));
    assert!(blocked(&neg, &url("zzz.example"), src), "control");
    assert!(!blocked(&pos, &url(&hot), src), "to=/re/ gave up");
    assert!(!blocked(&neg, &url(&hot), src), "to=~/re/ gave up");
    let epos = build(&[
        "||example^$script",
        &format!("@@||example^$script,to=/{P}/"),
    ]);
    let eneg = build(&[
        "||example^$script",
        &format!("@@||example^$script,to=~/{P}/"),
    ]);
    assert!(!blocked(&epos, &url("aaab.example"), src), "control");
    assert!(!blocked(&eneg, &url("zzz.example"), src), "control");
    assert!(blocked(&epos, &url(&hot), src), "@@ must not except");
    assert!(blocked(&eneg, &url(&hot), src), "~@@ must not except");
}

#[test]
fn url_pattern_block_and_exception() {
    let hot = format!("https://x.example/{}", hot());
    let block = build(&[r"/^https:\/\/x\.example\/(a|a)+\1b/$script"]);
    assert!(blocked(&block, "https://x.example/aaab", "https://p.test/"));
    assert!(!blocked(&block, &hot, "https://p.test/"));
    let exc = build(&[
        "||x.example^$script",
        "@@/^https:\\/\\/x\\.example\\/(a|a)+\\1b/$script",
    ]);
    assert!(!blocked(&exc, "https://x.example/aaab", "https://p.test/"));
    assert!(blocked(&exc, &hot, "https://p.test/"), "@@ must not except");
}

#[test]
fn cookie_names_positive() {
    let i = build(&[&format!("||x.example^$cookie=/{P}/")]);
    let run = |cookie: &str| {
        let h = [("cookie", cookie)];
        i.request_decision(&RequestInfo {
            headers: &h,
            ..RequestInfo::new("https://x.example/a", "GET", ResourceType::Xhr)
        })
        .header_edits
        .len()
    };
    assert_eq!(run("aaab=1; k=2"), 1, "control: the cookie is dropped");
    assert_eq!(run(&format!("{}=1; k=2", hot())), 0, "given up: untouched");
}

#[test]
fn hls_and_html_text_positive() {
    let hot = hot();
    let h = HlsPrune::parse(&format!("/{P}/")).unwrap();
    let pl = |u: &str| format!("#EXTM3U\n{u}\nkeep.ts\n");
    let run = |u: &str| String::from_utf8(apply_hls(pl(u).as_bytes(), &[&h]).into_owned()).unwrap();
    assert_eq!(run("aaab"), "#EXTM3U\nkeep.ts\n", "control");
    assert_eq!(run(&hot), pl(&hot), "given up: the segment is kept");
    let r = ExtIndex::build(&[rule(&format!("x.example##^script:has-text(/{P}/)"))]);
    assert!(matches!(r.state_of(0), Some(RuleState::Active)));
    let plan = r.response_plan(
        &RequestInfo::new("https://x.example/", "GET", ResourceType::Document),
        &ResponseInfo {
            status: 200,
            headers: &[("content-type", "text/html")],
        },
    );
    let h = plan.html_removals[0];
    assert!(h.text_matches("aaab"), "control");
    assert!(!h.text_matches(&hot), "given up: the element is kept");
}

#[test]
fn cosmetic_domain_negated() {
    let pos = build(&[&format!("/{P}/##^script:has-text(x)")]);
    let neg = build(&[&format!("~/{P}/##^script:has-text(x)")]);
    assert_eq!(pos.debug_dom_matches("aaab", true).len(), 1, "control");
    assert!(neg.debug_dom_matches("aaab", true).is_empty(), "control");
    assert_eq!(neg.debug_dom_matches("zzz", true).len(), 1, "control");
    let hot = hot();
    assert!(pos.debug_dom_matches(&hot, true).is_empty());
    assert!(
        neg.debug_dom_matches(&hot, true).is_empty(),
        "~/re/ gave up: the rule must not run on the page"
    );
}

#[test]
fn a_request_has_one_allowance_for_all_its_rules() {
    // 300 rules that each run an exponential regex on the same URL, each worth a full step limit
    // (about 5 ms in a debug build, 1.5 s together). The request's shared allowance (50 ms)
    // ends the work: the rest are refused before they start.
    let raws: Vec<String> = (0..300)
        .map(|n| format!(r"/^https:\/\/x\.example\/(a|a)+\1b(?!{n})/$script"))
        .collect();
    let i = build(&raws.iter().map(String::as_str).collect::<Vec<_>>());
    let url = format!("https://x.example/{}", hot());
    let t = std::time::Instant::now();
    let d = i.request_decision(&RequestInfo::new(&url, "GET", ResourceType::Script));
    let took = t.elapsed();
    assert!(d.block.is_none());
    let trips: u32 = i.drain_regex_trips().iter().map(|t| t.2).sum();
    assert_eq!(
        trips, 300,
        "every rule counted as given up (limit or allowance)"
    );
    assert!(took < std::time::Duration::from_millis(600), "{took:?}");
}
