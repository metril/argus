//! A profile's own rules judged together with the lists' on a response: the precedence matrix
//! (an own exception beats a list rule, a list exception never cancels an own rule, an own
//! `$badfilter` switches off the list rule with the same text) and the merge of each output.

use ext_rules::*;

fn rule(raw: &str) -> ExtRule {
    let mut r = ExtRule::new(ExtKind::Other, raw);
    r.trusted = true;
    r.list = "L".into();
    r
}

fn build(rules: &[&str]) -> ExtIndex {
    ExtIndex::build(&rules.iter().map(|r| rule(r)).collect::<Vec<_>>())
}

const HTML: [(&str, &str); 1] = [("content-type", "text/html")];

/// The plan of a response to `url` (`ty`) with `headers`, the lists' index and the own one judged
/// as one set.
fn plan_of<'a>(
    base: &'a ExtIndex,
    own: &'a ExtIndex,
    url: &str,
    ty: ResourceType,
    headers: &[(&str, &str)],
) -> ResponsePlan<'a> {
    let mut r = RequestInfo::new(url, "GET", ty);
    r.source_url = Some("https://page.example/");
    ExtLayers::for_responses(Some(base), Some(own)).response_plan(
        &r,
        &ResponseInfo {
            status: 200,
            headers,
        },
    )
}

fn doc<'a>(base: &'a ExtIndex, own: &'a ExtIndex, url: &str) -> ResponsePlan<'a> {
    plan_of(base, own, url, ResourceType::Document, &HTML)
}

/// `Some(is_own)`: whose `$header` rule blocks the response.
fn header_block(base: &[&str], own: &[&str]) -> Option<bool> {
    let (b, o) = (build(base), build(own));
    let h = [("x-ad", "yes")];
    plan_of(&b, &o, "https://a.test/x", ResourceType::Xhr, &h)
        .block
        .map(ExtLayers::is_own)
}

const HDR: &str = "||a.test^$header=x-ad:yes";
const HDR_EXC: &str = "@@||a.test^$header=x-ad:yes";

#[test]
fn a_header_block_by_layer() {
    assert_eq!(header_block(&[HDR], &[]), Some(false));
    // An own exception lifts the list's block; the list's never lifts an own one.
    assert_eq!(header_block(&[HDR], &[HDR_EXC]), None);
    assert_eq!(header_block(&[HDR_EXC], &[HDR]), Some(true));
    assert_eq!(header_block(&[HDR, HDR_EXC], &[]), None);
    // `$important` on the list's rule does not outlive an own exception.
    assert_eq!(
        header_block(&["||a.test^$header=x-ad:yes,important"], &[HDR_EXC]),
        None
    );
    // The rule named is the first own one, else the first list one.
    assert_eq!(header_block(&[HDR], &[HDR]), Some(true));
    // An own `$badfilter` switches the list's block off, and a list's never touches an own rule.
    assert_eq!(
        header_block(&[HDR], &["||a.test^$header=x-ad:yes,badfilter"]),
        None
    );
    assert_eq!(
        header_block(&["||a.test^$header=x-ad:yes,badfilter"], &[HDR]),
        Some(true)
    );
    // A header that does not match blocks nothing.
    let (b, o) = (build(&[HDR]), build(&[]));
    let h = [("x-ad", "no")];
    assert!(plan_of(&b, &o, "https://a.test/x", ResourceType::Xhr, &h)
        .block
        .is_none());
}

fn removed(plan: &ResponsePlan<'_>) -> Vec<String> {
    plan.header_edits
        .iter()
        .filter_map(|e| match e {
            HeaderEdit::Remove(n) => Some(n.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn removeheader_is_the_union_and_exceptions_pair_by_layer() {
    let (b, o) = (
        build(&[
            "||a.test^$removeheader=x-one",
            "||a.test^$removeheader=x-two",
        ]),
        build(&["||a.test^$removeheader=x-three"]),
    );
    let p = plan_of(&b, &o, "https://a.test/", ResourceType::Xhr, &[]);
    assert_eq!(removed(&p), ["x-one", "x-two", "x-three"]);
    // An own exception of one name cancels the list's rule of that name only.
    let o = build(&["@@||a.test^$removeheader=x-one"]);
    let p = plan_of(&b, &o, "https://a.test/", ResourceType::Xhr, &[]);
    assert_eq!(removed(&p), ["x-two"]);
    // A list's exception never cancels an own rule.
    let (b, o) = (
        build(&["@@||a.test^$removeheader"]),
        build(&["||a.test^$removeheader=x-own"]),
    );
    let p = plan_of(&b, &o, "https://a.test/", ResourceType::Xhr, &[]);
    assert_eq!(removed(&p), ["x-own"]);
}

fn csp(base: &[&str], own: &[&str]) -> (Vec<String>, usize) {
    let (b, o) = (build(base), build(own));
    let p = doc(&b, &o, "https://a.test/");
    (p.csp.clone(), p.csp_own)
}

#[test]
fn csp_is_the_union_and_exceptions_pair_by_layer() {
    let (list, own) = (
        "||a.test^$csp=img-src 'none'",
        "||a.test^$csp=font-src 'none'",
    );
    let (v, n) = csp(&[list], &[own]);
    assert_eq!(v, ["img-src 'none'", "font-src 'none'"]);
    assert_eq!(n, 1);
    // An own exception beats the list's policy, `$important` or not.
    assert_eq!(csp(&[list], &["@@||a.test^$csp"]).0.len(), 0);
    assert!(csp(
        &["||a.test^$csp=img-src 'none',important"],
        &["@@||a.test^$csp"]
    )
    .0
    .is_empty());
    // A list's exception never cancels an own policy.
    assert_eq!(csp(&["@@||a.test^$csp"], &[own]).0, ["font-src 'none'"]);
    // Inside the own layer `$important` still beats a plain exception.
    assert_eq!(
        csp(
            &[],
            &["||a.test^$csp=font-src 'none',important", "@@||a.test^$csp"]
        )
        .0,
        ["font-src 'none'"]
    );
    // An own `$badfilter` switches the list's policy off.
    assert!(csp(&[list], &["||a.test^$csp=img-src 'none',badfilter"])
        .0
        .is_empty());
    // `@@$document` of the own layer cancels both; a list's reaches the list's rules only.
    assert!(csp(
        &[list],
        &["||a.test^$csp=x-src 'none'", "@@||a.test^$document"]
    )
    .0
    .is_empty());
    assert_eq!(
        csp(&["@@||a.test^$document"], &[own]).0,
        ["font-src 'none'"]
    );
}

#[test]
fn referrerpolicy_an_own_rule_wins_else_the_lists() {
    let one = |base: &[&str], own: &[&str]| {
        let (b, o) = (build(base), build(own));
        let p = doc(&b, &o, "https://a.test/");
        (p.referrer_policy.clone(), p.referrer_own)
    };
    let (l, o) = (
        "||a.test^$referrerpolicy=no-referrer",
        "||a.test^$referrerpolicy=origin",
    );
    assert_eq!(one(&[l], &[o]), (Some("origin".into()), true));
    assert_eq!(one(&[l], &[]), (Some("no-referrer".into()), false));
    assert_eq!(one(&[], &[o]), (Some("origin".into()), true));
    // An own exception cancels the list's; a list's never cancels the own.
    assert_eq!(one(&[l], &["@@||a.test^$referrerpolicy"]).0, None);
    assert_eq!(
        one(&["@@||a.test^$referrerpolicy"], &[o]),
        (Some("origin".into()), true)
    );
}

fn permissions(base: &[&str], own: &[&str]) -> Vec<String> {
    let (b, o) = (build(base), build(own));
    let p = doc(&b, &o, "https://a.test/");
    p.header_edits
        .iter()
        .filter_map(|e| match e {
            HeaderEdit::SetAll(n, v) if n == "permissions-policy" => Some(v.join(",")),
            _ => None,
        })
        .collect()
}

#[test]
fn permissions_merge_into_one_header_without_repeats() {
    let a = "||a.test^$permissions=geolocation=()";
    let c = "||a.test^$permissions=camera=()";
    let both = permissions(&[a], &[c]);
    assert_eq!(both.len(), 1, "{both:?}");
    assert!(both[0].contains("geolocation=()") && both[0].contains("camera=()"));
    // The same value from both layers is written once.
    let twice = permissions(&[a], &[a]);
    assert_eq!(twice, permissions(&[a], &[]));
    // An own exception cancels the list's; the list's never cancels the own.
    assert!(permissions(&[a], &["@@||a.test^$permissions"]).is_empty());
    assert_eq!(permissions(&["@@||a.test^$permissions"], &[c]).len(), 1);
}

fn set_cookie(base: &[&str], own: &[&str], line: &str) -> Vec<String> {
    let (b, o) = (build(base), build(own));
    let h = [("set-cookie", line)];
    let p = plan_of(&b, &o, "https://a.test/", ResourceType::Xhr, &h);
    p.header_edits
        .iter()
        .find_map(|e| match e {
            HeaderEdit::SetAll(n, v) if n == "set-cookie" => Some(v.clone()),
            _ => None,
        })
        .unwrap_or_else(|| vec![line.to_string()])
}

#[test]
fn cookies_are_the_union_and_the_own_attribute_is_written_last() {
    // Different cookies: both layers act.
    let both = set_cookie(
        &["||a.test^$cookie=one"],
        &["||a.test^$cookie=two"],
        "one=1; Path=/",
    );
    assert!(both.is_empty(), "{both:?}");
    let both = set_cookie(
        &["||a.test^$cookie=one"],
        &["||a.test^$cookie=two"],
        "two=1; Path=/",
    );
    assert!(both.is_empty(), "{both:?}");
    // The same cookie: the own `maxAge` overwrites the list's.
    let v = set_cookie(
        &["||a.test^$cookie=sid;maxAge=100"],
        &["||a.test^$cookie=sid;maxAge=200"],
        "sid=1; Path=/",
    );
    assert_eq!(v.len(), 1);
    assert!(v[0].to_ascii_lowercase().contains("max-age=200"), "{v:?}");
    // An own exception cancels the list's cookie rule, a list's never the own one.
    let v = set_cookie(
        &["||a.test^$cookie=sid"],
        &["@@||a.test^$cookie=sid"],
        "sid=1; Path=/",
    );
    assert_eq!(v, ["sid=1; Path=/"]);
    let v = set_cookie(
        &["@@||a.test^$cookie=sid"],
        &["||a.test^$cookie=sid"],
        "sid=1; Path=/",
    );
    assert!(v.is_empty(), "{v:?}");
}

/// What the body rules of the plan do to `body`, in the plan's order.
fn rewrite(base: &[&str], own: &[&str], ct: &str, body: &str) -> String {
    let (b, o) = (build(base), build(own));
    let h = [("content-type", ct)];
    let p = plan_of(&b, &o, "https://a.test/x", ResourceType::Xhr, &h);
    let mut cur = body.as_bytes().to_vec();
    for t in &p.body {
        let mut budget = Budget::new();
        if let std::borrow::Cow::Owned(n) = t.apply_with(&cur, &mut budget) {
            cur = n;
        }
    }
    String::from_utf8(cur).unwrap()
}

const JS: &str = "application/javascript";

#[test]
fn body_rewrites_run_the_lists_first_then_the_own_over_one_body() {
    let (l, o) = ("||a.test^$replace=/a/b/", "||a.test^$replace=/b/c/");
    assert_eq!(rewrite(&[l], &[o], JS, "a"), "c");
    assert_eq!(rewrite(&[o], &[l], JS, "a"), "b");
    // `$jsonprune` of both layers prunes both.
    let out = rewrite(
        &["||a.test^$jsonprune=\\$.x"],
        &["||a.test^$jsonprune=\\$.y"],
        "application/json",
        r#"{"x":1,"y":2,"z":3}"#,
    );
    assert_eq!(out, r#"{"z":3}"#);
}

#[test]
fn body_rewrites_by_layer_exceptions_and_badfilter() {
    let l = "||a.test^$replace=/a/b/";
    let o = "||a.test^$replace=/a/c/";
    // An own `@@$replace` or `@@$content` cancels the list's rewrite.
    assert_eq!(rewrite(&[l], &["@@||a.test^$replace"], JS, "a"), "a");
    assert_eq!(rewrite(&[l], &["@@||a.test^$content"], JS, "a"), "a");
    assert_eq!(rewrite(&[l], &["@@||a.test^$replace=/a/b/"], JS, "a"), "a");
    // ... a list's never cancels an own rewrite.
    assert_eq!(rewrite(&["@@||a.test^$replace"], &[o], JS, "a"), "c");
    assert_eq!(rewrite(&["@@||a.test^$content"], &[o], JS, "a"), "c");
    // An own `$badfilter` switches off the list's rewrite of the same text; the reverse is void.
    assert_eq!(
        rewrite(&[l], &["||a.test^$replace=/a/b/,badfilter"], JS, "a"),
        "a"
    );
    assert_eq!(
        rewrite(&["||a.test^$replace=/a/c/,badfilter"], &[o], JS, "a"),
        "c"
    );
    // An `$important` list rewrite is lifted by an own exception too.
    assert_eq!(
        rewrite(
            &["||a.test^$replace=/a/b/,important"],
            &["@@||a.test^$replace"],
            JS,
            "a"
        ),
        "a"
    );
}

#[test]
fn the_body_ids_resolve_through_the_view() {
    let (b, o) = (
        build(&["||a.test^$replace=/a/b/"]),
        build(&["||a.test^$replace=/b/c/"]),
    );
    let h = [("content-type", JS)];
    let r = RequestInfo::new("https://a.test/x", "GET", ResourceType::Script);
    let view = ExtLayers::for_responses(Some(&b), Some(&o));
    let p = view.response_plan(
        &r,
        &ResponseInfo {
            status: 200,
            headers: &h,
        },
    );
    assert_eq!(p.matched.len(), 2);
    assert!(!ExtLayers::is_own(p.matched[0]) && ExtLayers::is_own(p.matched[1]));
    assert!(p.matched.iter().all(|&i| view.is_body_rule(i)));
    assert_eq!(view.body_transforms_for(&p.matched).len(), 2);
}

fn html_filters(base: &[&str], own: &[&str]) -> usize {
    let (b, o) = (build(base), build(own));
    doc(&b, &o, "https://a.test/").html_removals.len()
}

#[test]
fn html_filters_are_the_union_and_an_identical_one_counts_once() {
    let (l, o) = (
        "a.test##^script:has-text(one)",
        "a.test##^script:has-text(two)",
    );
    assert_eq!(html_filters(&[l], &[o]), 2);
    assert_eq!(html_filters(&[l], &[l]), 1);
    // An own exception (`@@$content`, `@@$generichide` is not one) cancels the list's filter;
    // a list's never cancels the own one.
    assert_eq!(html_filters(&[l], &["@@||a.test^$content"]), 0);
    assert_eq!(html_filters(&["@@||a.test^$content"], &[o]), 1);
    assert_eq!(html_filters(&["@@||a.test^$content", l], &[o]), 1);
    // The parsed-document kind is judged the same way.
    let p = "a.test##^div:has(span.ad)";
    assert_eq!(html_filters(&[p], &["@@||a.test^$content"]), 0);
    assert_eq!(html_filters(&["@@||a.test^$content"], &[p]), 1);
}

#[test]
fn injections_are_the_lists_then_the_own_without_repeats() {
    let inj = |base: &[&str], own: &[&str]| {
        let (b, o) = (build(base), build(own));
        doc(&b, &o, "https://a.test/").injections.len()
    };
    let (l, o) = ("a.test#%#console.log(1)", "a.test#%#console.log(2)");
    assert_eq!(inj(&[l], &[o]), 2);
    // (the proxy drops the repeat once it has applied a list-engine exception to the lists' copy)
    assert_eq!(inj(&[l], &[l]), 2);
    // `@@$jsinject` of the own layer cancels the list's script; a list's never the own one.
    assert_eq!(inj(&[l], &["@@||a.test^$jsinject"]), 0);
    assert_eq!(inj(&["@@||a.test^$jsinject"], &[o]), 1);
}

#[test]
fn userscript_exceptions_of_either_layer_union() {
    let off = |base: &[&str], own: &[&str]| {
        let (b, o) = (build(base), build(own));
        let p = doc(&b, &o, "https://a.test/");
        p.userscripts_off.is_all()
    };
    assert!(off(&["@@||a.test^$extension"], &[]));
    assert!(off(&[], &["@@||a.test^$extension"]));
    assert!(!off(&[], &["@@||b.test^$extension"]));
}

#[test]
fn the_own_layer_joins_a_response_view_only_when_it_can_act_on_a_response() {
    let base = build(&["||a.test^$replace=/a/b/"]);
    for (rules, joins) in [
        (&["||x.test^$replace=/a/b/"][..], true),
        (&["##^script:has-text(x)"], true),
        (&["||x.test^$removeheader=etag"], true),
        (&["||x.test^$csp=img-src 'none'"], true),
        (&["@@||x.test^$content"], true),
        (&["||x.test^$method=get,badfilter"], true),
        (&["||x.test^$removeparam=x"], false),
        (&["||x.test^$requestheader=x-a"], false),
        (&["1.2.3.4$network"], false),
        (&["||x.test^$cname"], false),
    ] {
        let own = build(rules);
        assert_eq!(
            ExtLayers::for_responses(Some(&base), Some(&own)).has_own(),
            joins,
            "{rules:?}"
        );
    }
}

#[test]
fn an_own_layer_without_a_list_index_still_judges_a_response() {
    let own = build(&["||a.test^$removeheader=x-one"]);
    let r = RequestInfo::new("https://a.test/", "GET", ResourceType::Xhr);
    let p = ExtLayers::for_responses(None, Some(&own)).response_plan(
        &r,
        &ResponseInfo {
            status: 200,
            headers: &[],
        },
    );
    assert_eq!(removed(&p), ["x-one"]);
}

#[test]
fn an_empty_own_layer_changes_nothing() {
    let base = build(&[
        "||a.test^$replace=/a/b/",
        "||a.test^$csp=img-src 'none'",
        "||a.test^$removeheader=x-one",
        "a.test##^script:has-text(x)",
        "a.test#%#console.log(1)",
    ]);
    let empty = build(&[]);
    let one = |l: ExtLayers<'_>| {
        let r = RequestInfo::new("https://a.test/", "GET", ResourceType::Document);
        let p = l.response_plan(
            &r,
            &ResponseInfo {
                status: 200,
                headers: &HTML,
            },
        );
        format!("{p:?}")
    };
    let a = one(ExtLayers::for_responses(Some(&base), Some(&empty)));
    assert!(!ExtLayers::for_responses(Some(&base), Some(&empty)).has_own());
    assert_eq!(a, one(ExtLayers::one(&base)));
    // The same plan comes from the index itself.
    let r = RequestInfo::new("https://a.test/", "GET", ResourceType::Document);
    let p = base.response_plan(
        &r,
        &ResponseInfo {
            status: 200,
            headers: &HTML,
        },
    );
    assert_eq!(a, format!("{p:?}"));
}

const PROC_BASE: &str = "[$path=/]a.test#?#.list-p:has-text(Ad)";
const PROC_OWN: &str = "[$path=/]a.test#?#.own-p:has-text(Ad)";

fn injected(plan: &ResponsePlan<'_>) -> Vec<String> {
    plan.injections.iter().map(|i| format!("{i:?}")).collect()
}

#[test]
fn page_level_exceptions_reach_by_layer_in_both_directions() {
    for exc in ["$elemhide", "$jsinject", "$document", "$content"] {
        let rule = format!("@@||a.test^{exc}");
        // The list's exception: its own rules go, the own ones stay, and the plan says which
        // bits only the lists gave.
        let (b, o) = (
            build(&[PROC_BASE, "a.test#%#window.l=1;", &rule]),
            build(&[PROC_OWN, "a.test#%#window.o=1;"]),
        );
        let p = doc(&b, &o, "https://a.test/");
        let s = injected(&p).join(" ");
        let procedural = !matches!(exc, "$jsinject" | "$content");
        let scripts = !matches!(exc, "$elemhide" | "$content");
        assert_eq!(p.disabled_own, 0, "{exc}");
        assert!(p.disabled != 0, "{exc}");
        assert!(s.contains("own-p"), "{exc}: {s}");
        assert!(s.contains("o=1"), "{exc}: {s}");
        assert_eq!(s.contains("list-p"), !procedural, "{exc}: {s}");
        assert_eq!(s.contains("l=1"), !scripts, "{exc}: {s}");
        // The own exception: both layers' rules of that kind go.
        let (b, o) = (
            build(&[PROC_BASE, "a.test#%#window.l=1;"]),
            build(&[PROC_OWN, "a.test#%#window.o=1;", &rule]),
        );
        let p = doc(&b, &o, "https://a.test/");
        let s = injected(&p).join(" ");
        assert_eq!(p.disabled_own, p.disabled, "{exc}");
        assert_eq!(s.contains("own-p"), !procedural, "{exc}: {s}");
        assert_eq!(s.contains("list-p"), !procedural, "{exc}: {s}");
        assert_eq!(s.contains("o=1"), !scripts, "{exc}: {s}");
        assert_eq!(s.contains("l=1"), !scripts, "{exc}: {s}");
    }
}

#[test]
fn a_list_specifichide_leaves_the_own_procedural_rules() {
    let (b, o) = (
        build(&[PROC_BASE, "@@||a.test^$specifichide"]),
        build(&[PROC_OWN]),
    );
    let s = injected(&doc(&b, &o, "https://a.test/")).join(" ");
    assert!(s.contains("own-p") && !s.contains("list-p"), "{s}");
    let (b, o) = (
        build(&[PROC_BASE]),
        build(&[PROC_OWN, "@@||a.test^$specifichide"]),
    );
    let s = injected(&doc(&b, &o, "https://a.test/")).join(" ");
    assert!(!s.contains("own-p") && !s.contains("list-p"), "{s}");
}

#[test]
fn injections_know_which_are_the_own_layers() {
    let (l, o) = ("a.test#%#console.log(1)", "a.test#%#console.log(2)");
    let (b, ow) = (build(&[l]), build(&[o]));
    let p = doc(&b, &ow, "https://a.test/");
    assert_eq!((p.injections.len(), p.injections_own), (2, 1));
    // The same text in both layers is kept once per layer (the proxy drops the repeat).
    let (b, ow) = (build(&[l]), build(&[l]));
    let p = doc(&b, &ow, "https://a.test/");
    assert_eq!((p.injections.len(), p.injections_own), (2, 1));
    let (b, ow) = (build(&[l]), build(&[]));
    let p = ExtLayers::for_responses(Some(&b), Some(&ow)).response_plan(
        &RequestInfo::new("https://a.test/", "GET", ResourceType::Document),
        &ResponseInfo {
            status: 200,
            headers: &HTML,
        },
    );
    assert_eq!((p.injections.len(), p.injections_own), (1, 0));
}
