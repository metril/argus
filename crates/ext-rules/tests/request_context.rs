//! Request context: uBO `top=` and `requestheader=` (with the `$header` value dialects) and
//! AdGuard `$network`.

use ext_rules::*;

fn rule(raw: &str, adguard: bool) -> ExtRule {
    let mut r = ExtRule::new(ExtKind::Other, raw);
    r.trusted = true;
    r.adguard = adguard;
    r.list = "L".into();
    r
}

fn idx(rules: &[&str]) -> ExtIndex {
    ExtIndex::build(&rules.iter().map(|r| rule(r, false)).collect::<Vec<_>>())
}

fn ag_idx(rules: &[&str]) -> ExtIndex {
    ExtIndex::build(&rules.iter().map(|r| rule(r, true)).collect::<Vec<_>>())
}

fn blocked(i: &ExtIndex, r: &RequestInfo<'_>) -> bool {
    i.request_decision(r).block.is_some()
}

// ---- header dialects ---------------------------------------------------------------------------

fn hm(v: &str, adguard: bool, headers: &[(&str, &str)]) -> bool {
    HeaderMatch::parse_dialect(v, adguard)
        .unwrap()
        .matches(headers)
}

#[test]
fn ubo_header_values_are_case_insensitive_substrings_with_globs() {
    let h = [("Content-Type", "Text/HTML; charset=UTF-8")];
    // uBO `parseHeaderValue`: unanchored, case-insensitive substring.
    assert!(hm("content-type:html", false, &h));
    assert!(hm("CONTENT-TYPE:text/html", false, &h));
    assert!(!hm("content-type:json", false, &h));
    // `*` is any run, `?` zero or one character.
    assert!(hm("content-type:text/*utf*", false, &h));
    assert!(hm("content-type:text/?tml", false, &h));
    assert!(hm("content-type:text/htm?l", false, &h));
    assert!(!hm("content-type:text/hx?ml", false, &h));
    // Regular expressions: case-sensitive unless `/i`.
    assert!(hm("content-type:/^Text/", false, &h));
    assert!(!hm("content-type:/^text/", false, &h));
    assert!(hm("content-type:/^text/i", false, &h));
    // `~` negates; an absent header satisfies a negated condition only.
    assert!(hm("content-type:~json", false, &h));
    assert!(!hm("content-type:~html", false, &h));
    assert!(hm("x-none:~json", false, &h));
    assert!(!hm("x-none:json", false, &h));
    assert!(!hm("x-none", false, &h));
    // An empty value asks for presence; `name:~` holds either way (uBO returns `not` when the
    // header is missing and `true` when it is there).
    assert!(hm("content-type:", false, &h));
    assert!(!hm("x-none:", false, &h));
    assert!(hm("x-none:~", false, &h) && hm("content-type:~", false, &h));
    // A regex metacharacter in a plain value is literal.
    assert!(hm("x-a:a.b", false, &[("x-a", "xa.by")]));
    assert!(!hm("x-a:a.b", false, &[("x-a", "xaxby")]));
}

#[test]
fn adguard_header_values_stay_whole_value_comparisons() {
    let h = [("Set-Cookie", "foo")];
    // AdGuard KB "$header": a string value is compared whole, the name case-insensitively.
    assert!(hm("set-cookie:foo", true, &h));
    assert!(hm("SET-COOKIE:FOO", true, &h));
    assert!(!hm("set-cookie:fo", true, &h));
    assert!(!hm("set-cookie:*", true, &h));
    assert!(hm("set-cookie", true, &h));
    assert!(hm("set-cookie:/^f/", true, &h));
    // The same value on a uBO list is a substring.
    assert!(hm("set-cookie:fo", false, &h));
}

#[test]
fn the_dialect_follows_the_list_of_the_rule() {
    let ub = idx(&["||a.example^$header=x-ad:*1"]);
    let ag = ag_idx(&["||a.example^$header=x-ad:*1"]);
    let r = RequestInfo::new("https://a.example/", "GET", ResourceType::Script);
    let resp = |i: &ExtIndex, v: &'static str| {
        let h = [("x-ad", v)];
        i.response_plan(
            &r,
            &ResponseInfo {
                status: 200,
                headers: &h,
            },
        )
        .block
        .is_some()
    };
    assert!(resp(&ub, "abc1"));
    assert!(!resp(&ag, "abc1"), "AdGuard compares the whole value");
    assert!(resp(&ag, "*1"));
}

// ---- top= --------------------------------------------------------------------------------------

#[test]
fn top_matches_the_top_page_host_and_an_unknown_top_is_empty() {
    // uBO: `$topHostname` is the tab's hostname, empty when unknown: positive entries miss and
    // `~` entries pass.
    let i = idx(&[
        "||t.example^$script,top=a.example|vidara.*",
        "||n.example^$script,top=~a.example",
    ]);
    let at = |url: &'static str, top: Option<&'static str>| {
        let r = RequestInfo {
            top_url: top,
            source_url: Some("https://frame.example/"),
            ..RequestInfo::new(url, "GET", ResourceType::Script)
        };
        blocked(&i, &r)
    };
    assert!(at(
        "https://t.example/x.js",
        Some("https://www.a.example/p")
    ));
    assert!(at("https://t.example/x.js", Some("https://vidara.to/")));
    assert!(!at("https://t.example/x.js", Some("https://b.example/")));
    assert!(!at("https://t.example/x.js", None), "unknown top misses");
    assert!(at("https://n.example/x.js", None), "unknown top passes `~`");
    assert!(at("https://n.example/x.js", Some("https://b.example/")));
    assert!(!at("https://n.example/x.js", Some("https://a.example/")));
    // `top` is the page, `domain=` the frame that made the request.
    let j = idx(&["||t.example^$script,top=a.example,domain=frame.example"]);
    let r = RequestInfo {
        top_url: Some("https://a.example/"),
        source_url: Some("https://other.example/"),
        ..RequestInfo::new("https://t.example/x.js", "GET", ResourceType::Script)
    };
    assert!(!blocked(&j, &r));
    let r = RequestInfo {
        source_url: Some("https://frame.example/"),
        ..r
    };
    assert!(blocked(&j, &r));
}

#[test]
fn a_top_regex_that_needs_the_backtracking_engine_is_judged_too() {
    // A look-ahead makes the rule take the budgeted path (`matches_special`).
    let i = idx(&[
        r"||t.example^$script,top=/^(?!x)[a-z]\.example$/",
        r"/^https:\/\/t2\.example\/(?=ads)[a-z]+\.js$/$script,top=~/^(?!x)a\.example$/",
    ]);
    let at = |url: &'static str, top: Option<&'static str>| {
        blocked(
            &i,
            &RequestInfo {
                top_url: top,
                ..RequestInfo::new(url, "GET", ResourceType::Script)
            },
        )
    };
    assert!(at("https://t.example/x.js", Some("https://a.example/")));
    assert!(!at("https://t.example/x.js", Some("https://xx.example/")));
    assert!(!at("https://t.example/x.js", None));
    assert!(at("https://t2.example/ads.js", Some("https://b.example/")));
    assert!(
        at("https://t2.example/ads.js", None),
        "unknown top passes `~`"
    );
    assert!(!at("https://t2.example/ads.js", Some("https://a.example/")));
}

#[test]
fn top_rules_are_counted_and_the_real_rule_parses() {
    let i = idx(&[
        "||workers.dev/x.js$script,3p,match-case,method=get,to=com,top=pro|to|top|tv|win|~gov.to",
    ]);
    assert_eq!(i.state_of(0), Some(&RuleState::Active));
    assert!(i.has_top_rules());
    assert!(!idx(&["||a.example^$script"]).has_top_rules());
    // `top` takes a value and no `~`.
    for bad in ["||a.example^$top", "||a.example^$~top=a.example"] {
        assert!(matches!(
            idx(&[bad]).state_of(0),
            Some(RuleState::Invalid(_))
        ));
    }
}

// ---- requestheader= ----------------------------------------------------------------------------

fn with_headers<'a>(url: &'a str, h: &'a [(&'a str, &'a str)]) -> RequestInfo<'a> {
    RequestInfo {
        headers: h,
        source_url: Some("https://page.example/"),
        ..RequestInfo::new(url, "GET", ResourceType::Script)
    }
}

#[test]
fn requestheader_judges_the_request_before_it_is_sent() {
    // The one rule of the real lists.
    let i = idx(&["||workers.dev/index.js$script,3p,requestheader=Cookie:*doubleclick.net*"]);
    assert!(i.needs_request_headers());
    assert!(i.has_request_rules());
    let url = "https://x.workers.dev/index.js";
    assert!(blocked(
        &i,
        &with_headers(url, &[("Cookie", "a=1; ID=DoubleClick.net")])
    ));
    assert!(!blocked(&i, &with_headers(url, &[("Cookie", "a=1")])));
    assert!(!blocked(&i, &with_headers(url, &[])));
    let d = i.request_decision(&with_headers(url, &[("cookie", "x=doubleclick.net")]));
    assert_eq!(d.block, Some(0));
    assert_eq!(d.matched, [0]);
    // It is a request-stage rule: nothing in the response stage.
    assert!(!i.has_response_rules());
}

#[test]
fn no_request_headers_are_needed_without_such_a_rule() {
    assert!(!idx(&["||a.example^$header=x-ad", "||a.example^$script"]).needs_request_headers());
    assert!(!idx(&["||a.example^$header=x-ad"]).has_request_rules());
    assert!(idx(&["||a.example^$requestheader=x-a"]).needs_request_headers());
}

#[test]
fn requestheader_exceptions_follow_ubos_order() {
    // uBO `matchHeaders`: a header block, then `HEADERS|ALLOW` or a plain `ALLOW`, then
    // `HEADERS|BLOCKIMPORTANT` again.
    let h = [("x-a", "1")];
    let url = "https://a.example/s.js";
    let block = "||a.example^$requestheader=x-a";
    let r = with_headers(url, &h);
    assert!(blocked(&idx(&[block]), &r));
    // the same header exception, a plain exception, a `$header` exception of the same value
    for exc in [
        "@@||a.example^$requestheader=x-a",
        "@@||a.example^$script",
        "@@||a.example^$header=x-a",
    ] {
        let i = idx(&[block, exc]);
        assert!(!blocked(&i, &r), "{exc}");
    }
    // an exception for another value leaves it blocked
    assert!(blocked(
        &idx(&[block, "@@||a.example^$requestheader=x-b"]),
        &r
    ));
    // `$important` beats the exceptions
    for exc in ["@@||a.example^$requestheader=x-a", "@@||a.example^$script"] {
        let i = idx(&["||a.example^$requestheader=x-a,important", exc]);
        assert!(blocked(&i, &r), "{exc}");
    }
    // an `$important` exception beats an `$important` block
    let i = idx(&[
        "||a.example^$requestheader=x-a,important",
        "@@||a.example^$requestheader=x-a,important",
    ]);
    assert!(!blocked(&i, &r));
}

#[test]
fn requestheader_needs_a_value_and_cannot_be_negated() {
    for bad in [
        "||a.example^$requestheader",
        "||a.example^$~requestheader=x",
    ] {
        assert!(
            matches!(idx(&[bad]).state_of(0), Some(RuleState::Invalid(_))),
            "{bad}"
        );
    }
}

// ---- $network ----------------------------------------------------------------------------------

fn ip(s: &str) -> std::net::IpAddr {
    s.parse().unwrap()
}

#[test]
fn network_rules_name_an_endpoint() {
    let i = ag_idx(&[
        "174.129.166.49:3478^$network",
        "[2001:4860:4860::8888]:443^$network",
        "10.0.0.7$network",
        "/.+:3[0-9]{4}/$network",
        "/^8\\.8\\.8\\.(?:8|4):/$network",
    ]);
    assert!(i.has_network_rules());
    for n in 0..5 {
        assert_eq!(i.state_of(n), Some(&RuleState::Active), "{n}");
    }
    let v = |a: &str, p: u16| i.network_decision(ip(a), p);
    assert!(matches!(
        v("174.129.166.49", 3478),
        NetworkVerdict::Block(0)
    ));
    // 34788 is not 3478 (the regex rule happens to cover it)
    assert!(matches!(
        v("174.129.166.49", 34788),
        NetworkVerdict::Block(3)
    ));
    assert_eq!(v("174.129.166.49", 80), NetworkVerdict::None);
    assert!(matches!(
        v("2001:4860:4860:0:0:0:0:8888", 443),
        NetworkVerdict::Block(1)
    ));
    assert_eq!(v("2001:4860:4860::8888", 80), NetworkVerdict::None);
    assert!(matches!(v("10.0.0.7", 1), NetworkVerdict::Block(2)));
    assert!(matches!(v("10.0.0.7", 65535), NetworkVerdict::Block(2)));
    assert!(matches!(v("1.1.1.1", 30000), NetworkVerdict::Block(3)));
    assert!(matches!(v("1.1.1.1", 39999), NetworkVerdict::Block(3)));
    assert_eq!(v("1.1.1.1", 40000), NetworkVerdict::None);
    assert!(matches!(v("8.8.8.4", 53), NetworkVerdict::Block(4)));
    assert_eq!(v("8.8.8.5", 53), NetworkVerdict::None);
    // `::ffff:a.b.c.d` is the IPv4 address it carries
    assert!(matches!(v("::ffff:10.0.0.7", 9), NetworkVerdict::Block(2)));
}

#[test]
fn a_network_exception_bypasses_unless_a_block_is_important() {
    let a = "174.129.166.49";
    let i = ag_idx(&["174.129.166.49$network", "@@174.129.166.49:443$network"]);
    assert_eq!(i.network_decision(ip(a), 80), NetworkVerdict::Block(0));
    assert_eq!(i.network_decision(ip(a), 443), NetworkVerdict::Bypass(1));
    let i = ag_idx(&[
        "174.129.166.49$network,important",
        "@@174.129.166.49$network",
    ]);
    assert_eq!(i.network_decision(ip(a), 80), NetworkVerdict::Block(0));
    let i = ag_idx(&[
        "174.129.166.49$network,important",
        "@@174.129.166.49$network,important",
    ]);
    assert_eq!(i.network_decision(ip(a), 80), NetworkVerdict::Bypass(1));
    // `$badfilter` switches a rule off
    let i = ag_idx(&["174.129.166.49$network", "174.129.166.49$network,badfilter"]);
    assert_eq!(i.network_decision(ip(a), 80), NetworkVerdict::None);
    assert_eq!(i.state_of(0), Some(&RuleState::Badfiltered));
}

#[test]
fn network_rules_take_no_other_modifier_and_no_domain() {
    for bad in [
        "1.2.3.4$network,script",
        "1.2.3.4$network,domain=a.example",
        "1.2.3.4$network,third-party",
        "1.2.3.4$~network",
        "1.2.3.4$network=x",
        "example.com$network",
        "1.2.3.4:99999$network",
        "[::1$network",
    ] {
        assert!(
            matches!(
                ag_idx(&[bad]).state_of(0),
                Some(RuleState::Invalid(_) | RuleState::Unsupported(_))
            ),
            "{bad}"
        );
    }
}

#[test]
fn network_rules_are_not_enforced_behind_an_upstream_proxy() {
    let i = ag_idx(&["1.2.3.4$network", "@@5.6.7.8$network", "||a.example^"]);
    assert_eq!(i.state_of(0), Some(&RuleState::Active));
    set_origin_ip_unknown(true);
    let s = (
        i.state_of(0).cloned(),
        i.state_of(1).cloned(),
        i.state_of(2).cloned(),
    );
    set_origin_ip_unknown(false);
    assert_eq!(s.0, Some(RuleState::NotEnforced(NETWORK_BLIND_WHY.into())));
    assert_eq!(s.1, Some(RuleState::NotEnforced(NETWORK_BLIND_WHY.into())));
    assert_ne!(s.2, Some(RuleState::NotEnforced(NETWORK_BLIND_WHY.into())));
}

#[test]
fn a_network_exception_needs_a_trusted_list_but_a_block_does_not() {
    let mk = |raw: &str, trusted: bool| {
        let mut r = rule(raw, true);
        r.trusted = trusted;
        r
    };
    let untrusted = ExtIndex::build(&[
        mk("@@/.*/$network", false),
        mk("1.2.3.4$network", false),
        mk("@@5.6.7.8$network,important", false),
    ]);
    assert_eq!(untrusted.state_of(0), Some(&RuleState::DroppedUntrusted));
    assert_eq!(untrusted.state_of(1), Some(&RuleState::Active));
    assert_eq!(untrusted.state_of(2), Some(&RuleState::DroppedUntrusted));
    assert!(matches!(
        untrusted.network_decision(ip("1.2.3.4"), 443),
        NetworkVerdict::Block(_)
    ));
    assert!(matches!(
        untrusted.network_decision(ip("9.9.9.9"), 443),
        NetworkVerdict::None
    ));
    let trusted = ExtIndex::build(&[mk("@@/.*/$network", true)]);
    assert_eq!(trusted.state_of(0), Some(&RuleState::Active));
    assert!(matches!(
        trusted.network_decision(ip("9.9.9.9"), 443),
        NetworkVerdict::Bypass(_)
    ));
}

// ---- header exceptions: uBO judges the exception's own condition -------------------------------

fn resp_blocked(i: &ExtIndex, headers: &[(&str, &str)]) -> bool {
    let req = with_headers("https://a.example/s.js", &[]);
    i.response_plan(
        &req,
        &ResponseInfo {
            status: 200,
            headers,
        },
    )
    .block
    .is_some()
}

#[test]
fn a_ubo_header_exception_is_judged_on_its_own_condition() {
    // uBO `matchHeaders`: the exception is a `FilterOnHeaders` of its own, run on the same header
    // list; whatever the block's value says. Here the block asks for `x-a` and the exception for
    // `x-b`: it holds when the response carries `x-b`, and not otherwise.
    let rules = ["||a.example^$header=x-a", "@@||a.example^$header=x-b"];
    let i = idx(&rules);
    assert!(resp_blocked(&i, &[("x-a", "1")]), "no x-b: not cancelled");
    assert!(!resp_blocked(&i, &[("x-a", "1"), ("x-b", "2")]));
    // the exception's value dialect applies (substring, glob, negation)
    let i = idx(&[
        "||a.example^$header=x-a",
        "@@||a.example^$header=server:NGINX*",
    ]);
    assert!(!resp_blocked(&i, &[("x-a", "1"), ("server", "nginx/1.2")]));
    assert!(resp_blocked(&i, &[("x-a", "1"), ("server", "apache")]));
    let i = idx(&["||a.example^$header=x-a", "@@||a.example^$header=x-b:~1"]);
    assert!(!resp_blocked(&i, &[("x-a", "1")]), "absent header: ~ holds");
    assert!(resp_blocked(&i, &[("x-a", "1"), ("x-b", "1")]));
    // AdGuard lists keep their pairing: an exception cancels the rule it names
    let i = ag_idx(&rules);
    assert!(resp_blocked(&i, &[("x-a", "1"), ("x-b", "2")]));
    let i = ag_idx(&["||a.example^$header=x-a", "@@||a.example^$header=x-a"]);
    assert!(!resp_blocked(&i, &[("x-a", "1")]));
}

#[test]
fn a_ubo_requestheader_exception_is_judged_on_the_request_headers() {
    let block = "||a.example^$requestheader=x-a";
    let i = idx(&[block, "@@||a.example^$requestheader=x-b"]);
    assert!(blocked(
        &i,
        &with_headers("https://a.example/s.js", &[("x-a", "1")])
    ));
    assert!(!blocked(
        &i,
        &with_headers("https://a.example/s.js", &[("x-a", "1"), ("x-b", "2")])
    ));
}

#[test]
fn ubo_globs_treat_a_backslash_before_a_wildcard_like_parse_header_value() {
    // Expected values come from running uBO's `parseHeaderValue` (static-filtering-parser.js:
    // the split is `/(?<!\\)[*?]/g` on the raw text, every part goes through `escapeForRegex`,
    // `\` included) on each header value: a wildcard right after a backslash is literal, the
    // backslash is literal too, and so is a wildcard after two (the lookbehind sees one).
    let cases: &[(&str, &[(&str, bool)])] = &[
        (
            r"a\*b",
            &[
                (r"a\*b", true),
                ("a*b", false),
                (r"a\xxb", false),
                (r"xa\*by", true),
            ],
        ),
        (
            r"a\?b",
            &[
                (r"a\?b", true),
                ("a?b", false),
                (r"a\b", false),
                (r"a\xb", false),
            ],
        ),
        (
            r"a\\*b",
            &[
                (r"a\\b", false),
                (r"a\\xxb", false),
                (r"a\*b", false),
                (r"a\b", false),
            ],
        ),
        ("*a", &[("a", true), ("xxa", true), ("b", false)]),
        (r"\*", &[(r"\*", true), ("*", false), (r"\", false)]),
        (
            r"a*\*",
            &[
                (r"a\*", true),
                (r"axx\*", true),
                ("a*", false),
                ("axx*", false),
            ],
        ),
        (r"\a*b", &[(r"\ab", true), (r"\axxb", true), ("ab", false)]),
        ("É*", &[("é1", true), ("É1", true)]),
        ("É", &[("é1", true), ("É1", true)]),
    ];
    for (val, headers) in cases {
        for (h, want) in *headers {
            assert_eq!(
                hm(&format!("x:{val}"), false, &[("x", h)]),
                *want,
                "x:{val} on {h:?}"
            );
        }
    }
}
