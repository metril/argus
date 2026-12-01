//! `$csp`, `$inline-script` / `$inline-font` and `$referrerpolicy`: which headers a document or
//! frame response gets. Semantics follow uBO (`traffic.js` `injectCSP`, `matchAndFetchModifiers`)
//! and AdGuard (KB "$csp", "$referrerpolicy"; tsurlfilter `getCspRules`).
use ext_rules::*;

fn build(raws: &[&str]) -> ExtIndex {
    build_as(raws, false)
}

/// The rules as if they came from a trusted list.
fn build_trusted(raws: &[&str]) -> ExtIndex {
    build_as(raws, true)
}

fn build_as(raws: &[&str], trusted: bool) -> ExtIndex {
    let rules: Vec<ExtRule> = raws
        .iter()
        .map(|r| {
            let mut r = ExtRule::new(filter_engine::formats::ExtKind::Csp, r);
            r.trusted = trusted;
            r
        })
        .collect();
    ExtIndex::build(&rules)
}

const HTML: [(&str, &str); 1] = [("content-type", "text/html")];

fn plan<'a>(
    i: &'a ExtIndex,
    url: &'a str,
    ty: ResourceType,
    src: Option<&'a str>,
) -> ResponsePlan<'a> {
    let mut r = RequestInfo::new(url, "GET", ty);
    r.source_url = src;
    i.response_plan(
        &r,
        &ResponseInfo {
            status: 200,
            headers: &HTML,
        },
    )
}

fn csp(i: &ExtIndex, url: &str, ty: ResourceType, src: Option<&str>) -> Vec<String> {
    plan(i, url, ty, src).csp
}

use ResourceType::{Document as Doc, Image, Subdocument as Sub};

#[test]
fn default_rules_cover_documents_and_frames_but_nothing_else() {
    let i = build(&["||a.test^$csp=script-src 'none'"]);
    let want = vec!["script-src 'none'".to_string()];
    assert_eq!(csp(&i, "https://a.test/", Doc, None), want);
    assert_eq!(
        csp(&i, "https://a.test/f", Sub, Some("https://p.test/")),
        want
    );
    assert!(csp(&i, "https://a.test/i.png", Image, None).is_empty());
    assert!(csp(&i, "https://b.test/", Doc, None).is_empty());
}

#[test]
fn typed_rules_narrow_to_documents_or_frames() {
    let i = build(&[
        "||d.test^$doc,csp=worker-src 'none'",
        "||f.test^$frame,csp=object-src 'none'",
        "||b.test^$csp=base-uri 'none',subdocument",
    ]);
    assert_eq!(csp(&i, "https://d.test/", Doc, None).len(), 1);
    assert!(csp(&i, "https://d.test/", Sub, Some("https://p.test/")).is_empty());
    assert!(csp(&i, "https://f.test/", Doc, None).is_empty());
    assert_eq!(
        csp(&i, "https://f.test/", Sub, Some("https://p.test/")).len(),
        1
    );
    assert!(csp(&i, "https://b.test/", Doc, None).is_empty());
    assert_eq!(
        csp(&i, "https://b.test/", Sub, Some("https://p.test/")).len(),
        1
    );
}

#[test]
fn exceptions_cancel_all_or_one_value() {
    let i = build(&[
        "||a.test^$csp=script-src 'none'",
        "||a.test^$csp=frame-src 'none'",
        "@@||a.test/ok/$csp=frame-src 'none'",
        "@@||b.test^$csp",
        "||b.test^$csp=x-1",
        "||b.test^$csp=x-2",
    ]);
    assert_eq!(
        csp(&i, "https://a.test/", Doc, None),
        ["script-src 'none'", "frame-src 'none'"]
    );
    assert_eq!(
        csp(&i, "https://a.test/ok/", Doc, None),
        ["script-src 'none'"]
    );
    assert!(csp(&i, "https://b.test/", Doc, None).is_empty());
}

#[test]
fn typed_exceptions_only_cancel_their_own_type() {
    // The shape of the recaptcha exceptions in EasyList.
    let i = build(&[
        "||g.test^$csp=script-src 'none'",
        "@@||g.test/recaptcha/$csp,subdocument",
    ]);
    assert_eq!(csp(&i, "https://g.test/recaptcha/", Doc, None).len(), 1);
    assert!(csp(
        &i,
        "https://g.test/recaptcha/",
        Sub,
        Some("https://p.test/")
    )
    .is_empty());
    assert_eq!(
        csp(&i, "https://g.test/other", Sub, Some("https://p.test/")).len(),
        1
    );
}

#[test]
fn important_beats_a_plain_exception_but_not_an_important_one() {
    let i = build(&[
        "||a.test^$csp=p-1,important",
        "||a.test^$csp=p-2",
        "@@||a.test^$csp",
        "||b.test^$csp=p-3,important",
        "@@||b.test^$csp,important",
        "||c.test^$csp=p-4,important",
        "@@||c.test^$csp=p-4",
    ]);
    // uBO: "Except-all does not apply to important block filters."
    assert_eq!(csp(&i, "https://a.test/", Doc, None), ["p-1"]);
    assert!(csp(&i, "https://b.test/", Doc, None).is_empty());
    assert_eq!(csp(&i, "https://c.test/", Doc, None), ["p-4"]);
}

#[test]
fn document_and_urlblock_exceptions_cancel_the_policies() {
    let i = build(&[
        "||a.test^$csp=p-1",
        "@@||a.test/doc/$document",
        "||b.test^$csp=p-2",
        "@@||b.test^$urlblock",
        "||c.test^$csp=p-3",
        "@@||c.test^$elemhide",
    ]);
    assert_eq!(csp(&i, "https://a.test/", Doc, None), ["p-1"]);
    assert!(csp(&i, "https://a.test/doc/", Doc, None).is_empty());
    assert!(csp(&i, "https://b.test/", Doc, None).is_empty());
    assert_eq!(csp(&i, "https://c.test/", Doc, None), ["p-3"]);
}

#[test]
fn badfilter_removes_a_csp_rule() {
    let i = build(&["||a.test^$csp=p-1", "||a.test^$csp=p-1,badfilter"]);
    assert!(csp(&i, "https://a.test/", Doc, None).is_empty());
}

#[test]
fn csp_combines_with_party_domain_to_denyallow_and_method() {
    let i = build(&[
        "||x.test^$csp=p-3p,3p",
        "||y.test^$csp=p-dom,domain=top.test",
        "*$doc,csp=p-deny,denyallow=skip.test,domain=top.test",
        "||z.test^$csp=p-post,method=post",
    ]);
    assert_eq!(
        csp(&i, "https://x.test/", Sub, Some("https://other.test/")),
        ["p-3p"]
    );
    assert!(csp(&i, "https://x.test/", Sub, Some("https://x.test/p")).is_empty());
    assert_eq!(
        csp(&i, "https://y.test/", Sub, Some("https://top.test/")),
        ["p-dom"]
    );
    assert!(csp(&i, "https://y.test/", Sub, Some("https://no.test/")).is_empty());
    // A document request has no page: `domain=` matches the document itself.
    assert!(csp(&i, "https://skip.test/", Doc, None).is_empty());
    assert!(csp(&i, "https://top.test/", Doc, None).contains(&"p-deny".to_string()));
    assert!(csp(&i, "https://z.test/", Doc, None).is_empty());
}

#[test]
fn inline_script_and_font_inject_ubos_policies() {
    let i = build(&[
        "||au.test^$inline-script",
        "||f.test^$inline-font",
        "||e.test^$inline-script",
        "@@||e.test^$inline-script",
        "||k.test^$inline-script",
        "@@||k.test^$csp",
    ]);
    assert_eq!(
        csp(&i, "https://au.test/", Doc, None),
        ["script-src 'unsafe-eval' * blob: data:"]
    );
    assert_eq!(csp(&i, "https://f.test/", Doc, None), ["font-src *"]);
    assert!(csp(&i, "https://e.test/", Doc, None).is_empty());
    // `@@$csp` is another thing than the `inline-script` type.
    assert_eq!(csp(&i, "https://k.test/", Doc, None).len(), 1);
    assert!(csp(&i, "https://au.test/i.png", Image, None).is_empty());
}

#[test]
fn inline_script_is_judged_on_the_frame_itself() {
    // uBO builds the context from the frame's own URL: a sub-frame is never third-party to
    // itself and `domain=` names the frame, not the page that embeds it.
    let i = build(&[
        "||a.test^$inline-script,3p",
        "||b.test^$inline-script,domain=b.test",
        "||c.test^$inline-font,domain=top.test",
    ]);
    let p = Some("https://top.test/");
    assert!(csp(&i, "https://a.test/", Sub, p).is_empty());
    assert_eq!(csp(&i, "https://b.test/", Sub, p).len(), 1);
    // `inline-font` keeps the embedding page as its context.
    assert_eq!(csp(&i, "https://c.test/", Sub, p).len(), 1);
    assert!(csp(&i, "https://c.test/", Sub, Some("https://x.test/")).is_empty());
}

#[test]
fn referrerpolicy_replaces_one_header_and_exceptions_cancel_it() {
    let i = build_trusted(&[
        "||a.test^$referrerpolicy=origin",
        "||a.test^$referrerpolicy=no-referrer,important",
        "||a.test^$referrerpolicy=same-origin",
        "||b.test^$referrerpolicy=unsafe-url",
        "||b.test^$referrerpolicy=origin",
        "@@||b.test^$referrerpolicy=unsafe-url",
        "||c.test^$referrerpolicy=origin",
        "@@||c.test^$referrerpolicy",
    ]);
    let p = plan(&i, "https://a.test/", Doc, None);
    assert_eq!(p.referrer_policy.as_deref(), Some("no-referrer"));
    assert_eq!(
        p.header_edits,
        [HeaderEdit::SetAll(
            "referrer-policy".into(),
            vec!["no-referrer".into()]
        )]
    );
    // No `$important`: the first rule in list order.
    assert_eq!(
        plan(&i, "https://b.test/", Doc, None)
            .referrer_policy
            .as_deref(),
        Some("origin")
    );
    assert!(plan(&i, "https://c.test/", Doc, None)
        .header_edits
        .is_empty());
    assert!(plan(&i, "https://a.test/i.png", Image, None)
        .referrer_policy
        .is_none());
}

/// The response plan for `url` with the site's own response headers.
fn plan_with<'a>(
    i: &'a ExtIndex,
    url: &'a str,
    site: &'a [(&'a str, &'a str)],
) -> ResponsePlan<'a> {
    let r = RequestInfo::new(url, "GET", Doc);
    i.response_plan(
        &r,
        &ResponseInfo {
            status: 200,
            headers: site,
        },
    )
}

fn header_of(p: &ResponsePlan<'_>) -> Option<String> {
    p.header_edits.iter().find_map(|e| match e {
        HeaderEdit::SetAll(n, v) if n == "referrer-policy" => v.first().cloned(),
        _ => None,
    })
}

/// A list nobody vouches for may only tighten: `unsafe-url` on a bank that sends `no-referrer`
/// would send full URLs (tokens included) to every third party. Values looser than the browser
/// default need a trusted list; the others never replace a stricter site policy.
#[test]
fn an_untrusted_referrerpolicy_only_tightens() {
    let loose = [
        "unsafe-url",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
    ];
    for v in loose {
        let raw = format!("||bank.test^$referrerpolicy={v}");
        let i = build(&[raw.as_str()]);
        assert_eq!(i.state_of(0), Some(&RuleState::DroppedUntrusted), "{v}");
        let site = [
            ("content-type", "text/html"),
            ("referrer-policy", "no-referrer"),
        ];
        let p = plan_with(&i, "https://bank.test/", &site);
        assert!(
            p.referrer_policy.is_none() && p.header_edits.is_empty(),
            "{v}"
        );
        // The same rule from a trusted list does replace the site's policy.
        let t = build_trusted(&[raw.as_str()]);
        assert_eq!(t.state_of(0), Some(&RuleState::Active), "{v}");
        let p = plan_with(&t, "https://bank.test/", &site);
        assert_eq!(header_of(&p).as_deref(), Some(v), "{v}");
        assert!(!p.referrer_tighten);
    }
    for v in [
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    ] {
        let raw = format!("||bank.test^$referrerpolicy={v}");
        let i = build(&[raw.as_str()]);
        assert_eq!(i.state_of(0), Some(&RuleState::Active), "{v}");
        // No site policy: the rule's value.
        let p = plan_with(&i, "https://bank.test/", &HTML);
        assert_eq!(header_of(&p).as_deref(), Some(v), "{v}");
        assert!(p.referrer_tighten);
        // A looser site policy is tightened to the rule's.
        let site = [
            ("content-type", "text/html"),
            ("referrer-policy", "unsafe-url"),
        ];
        let p = plan_with(&i, "https://bank.test/", &site);
        assert_eq!(header_of(&p).as_deref(), Some(v), "{v} over unsafe-url");
    }
    // The bank scenario: the site's `no-referrer` (also as the last token of several lines) is
    // never loosened by a list that asks for `strict-origin`; a stricter-than-site rule wins.
    let i = build(&["||bank.test^$referrerpolicy=strict-origin"]);
    for site in [
        vec![("referrer-policy", "no-referrer")],
        vec![
            ("referrer-policy", "unsafe-url"),
            ("referrer-policy", "no-referrer"),
        ],
        vec![("referrer-policy", "bogus, same-origin")],
    ] {
        let want = if site[0].1 == "bogus, same-origin" {
            "same-origin"
        } else {
            "no-referrer"
        };
        let p = plan_with(&i, "https://bank.test/", &site);
        assert_eq!(header_of(&p).as_deref(), Some(want), "{site:?}");
        // The rule's own value still goes to `<meta name=referrer>`, merged there.
        assert_eq!(p.referrer_policy.as_deref(), Some("strict-origin"));
        assert!(p.referrer_tighten);
    }
    // A trusted rule replaces the site's policy outright, even a stricter one.
    let t = build_trusted(&["||bank.test^$referrerpolicy=strict-origin"]);
    let site = [("referrer-policy", "no-referrer")];
    assert_eq!(
        header_of(&plan_with(&t, "https://bank.test/", &site)).as_deref(),
        Some("strict-origin")
    );
}

/// AdGuard's KB: `@@...$document` and `$urlblock` "disable all the `$csp` rules"; uBO's document
/// exception switches filtering off for the page. Neither carves out `$important`, whichever
/// index holds the exception. (A plain `@@$csp` never beats `$important`: uBO's "except-all".)
#[test]
fn a_document_exception_cancels_important_policies_too() {
    let i = build_trusted(&[
        "||a.test^$csp=p-1,important",
        "@@||a.test^$document",
        "||b.test^$csp=p-2,important",
        "@@||b.test^$urlblock",
        "||c.test^$csp=p-3,important",
        "@@||c.test^$csp",
        "||d.test^$inline-script,important",
        "@@||d.test^$document",
        "||e.test^$referrerpolicy=origin,important",
        "@@||e.test^$document",
        "||f.test^$referrerpolicy=origin,important",
        "@@||f.test^$referrerpolicy",
        "||g.test^$csp=p-4,important",
        "@@||g.test^$document,important",
    ]);
    assert!(csp(&i, "https://a.test/", Doc, None).is_empty());
    assert!(csp(&i, "https://b.test/", Doc, None).is_empty());
    assert_eq!(csp(&i, "https://c.test/", Doc, None), ["p-3"]);
    assert!(csp(&i, "https://d.test/", Doc, None).is_empty());
    assert!(plan(&i, "https://e.test/", Doc, None)
        .referrer_policy
        .is_none());
    assert_eq!(
        plan(&i, "https://f.test/", Doc, None)
            .referrer_policy
            .as_deref(),
        Some("origin")
    );
    assert!(csp(&i, "https://g.test/", Doc, None).is_empty());
}

/// tsurlfilter: `$urlblock` gives a rule the request types document and subdocument, and a
/// document-level allowlist rule (`isDocumentLevelAllowlistRule`) in the `basicRule` slot makes
/// `getDocumentBlockingResult` return null. So a typeless `@@||x^$urlblock` does lift a block of
/// x's own document, and nothing else: `$urlblock` gives it no other request type (`OPTIONS.URLBLOCK`
/// in `network-rule.ts` sets `Document` and `SubDocument` only), so it leaves a script request to x
/// alone; a type of its own adds to those two.
#[test]
fn a_typeless_urlblock_exception_lifts_a_document_block_as_in_tsurlfilter() {
    let rules = build(&[
        "||x.test^$document,method=get",
        "@@||x.test^$urlblock",
        "||y.test^$document,method=get",
        "@@||y.test^$elemhide",
        "||z.test^$document,method=get",
        "@@||z.test^$csp",
    ]);
    let doc = |u: &'static str| RequestInfo::new(u, "GET", Doc);
    let (x, y, z) = ("https://x.test/", "https://y.test/", "https://z.test/");
    assert!(rules.request_decision(&doc(x)).block.is_none());
    assert_eq!(rules.block_exception(&doc(x)), Some(false));
    // Other exceptions do not reach a block: `$elemhide` is cosmetic, `@@$csp` only a policy.
    assert!(rules.request_decision(&doc(y)).block.is_some());
    assert!(rules.request_decision(&doc(z)).block.is_some());
    assert_eq!(rules.block_exception(&doc(z)), None);
}

#[test]
fn a_urlblock_exception_covers_documents_and_frames_only_unless_typed() {
    let rules = build(&[
        "||x.test^$method=get",
        "@@||x.test^$urlblock",
        "||t.test^$method=get",
        "@@||t.test^$urlblock,script",
        "||n.test^$method=get",
        "@@||n.test^$urlblock,~script",
    ]);
    let ask = |u: &'static str, t| rules.request_decision(&RequestInfo::new(u, "GET", t)).block;
    use ResourceType::{Image, Script};
    // Typeless: documents and frames of x are let through, its scripts and images are not.
    assert!(ask("https://x.test/", Doc).is_none());
    assert!(ask("https://x.test/f", Sub).is_none());
    assert!(ask("https://x.test/a.js", Script).is_some());
    assert!(ask("https://x.test/a.png", Image).is_some());
    // A type of its own comes on top of the two.
    assert!(ask("https://t.test/", Doc).is_none());
    assert!(ask("https://t.test/a.js", Script).is_none());
    assert!(ask("https://t.test/a.png", Image).is_some());
    // `~script` leaves it at documents and frames.
    assert!(ask("https://n.test/", Sub).is_none());
    assert!(ask("https://n.test/a.js", Script).is_some());
    // The policies of such a document stay switched off by it.
    let p = build(&["||c.test^$csp=img-src 'none'", "@@||c.test^$urlblock"]);
    assert!(csp(&p, "https://c.test/", Doc, None).is_empty());
}

/// Policies of two indexes (the lists' and a profile's own rules) judged as one set.
fn layered<'a>(lists: &'a ExtIndex, own: &'a ExtIndex, url: &str) -> ResponsePlan<'a> {
    let r = RequestInfo::new(url, "GET", Doc);
    ExtLayers::for_responses(Some(lists), Some(own)).response_plan(
        &r,
        &ResponseInfo {
            status: 200,
            headers: &HTML,
        },
    )
}

#[test]
fn two_layers_meet_as_one_set() {
    let lists = build_trusted(&[
        "||a.test^$csp=font-src 'none'",
        "||a.test^$csp=base-uri 'none'",
        "||imp.test^$csp=worker-src 'none',important",
        "@@||free.test^$csp",
        "||ref.test^$referrerpolicy=no-referrer",
        "||both.test^$csp=img-src 'none'",
    ]);
    let own = build_trusted(&[
        "@@||a.test^$csp=font-src 'none'",
        "@@||imp.test^$csp",
        "||free.test^$csp=img-src 'none'",
        "||mine.test^$csp=media-src 'none'",
        "||imp2.test^$csp=object-src 'none',important",
        "@@||imp2.test^$csp",
        "||ref.test^$referrerpolicy=origin",
        "||doc.test^$csp=frame-src 'none'",
        "@@||doc.test^$urlblock",
        "||both.test^$csp=img-src 'none'",
    ]);
    let l = |u: &str| layered(&lists, &own, u).csp;
    // The profile's exception cancels the lists' policy of that value only.
    assert_eq!(l("https://a.test/"), ["base-uri 'none'"]);
    // An own exception beats a list's `$important` policy; inside the own layer, `$important`
    // still beats a plain exception.
    assert!(l("https://imp.test/").is_empty());
    assert_eq!(l("https://imp2.test/"), ["object-src 'none'"]);
    // A list's exception never cancels the profile's policy.
    assert_eq!(l("https://free.test/"), ["img-src 'none'"]);
    assert_eq!(l("https://mine.test/"), ["media-src 'none'"]);
    // A document-level exception of the own layer cancels everything, important or not.
    assert!(l("https://doc.test/").is_empty());
    // The own `$referrerpolicy` wins over the lists'.
    let p = layered(&lists, &own, "https://ref.test/");
    assert_eq!(p.referrer_policy.as_deref(), Some("origin"));
    assert!(p.referrer_own);
    // The same policy from both layers is sent once per layer; the own ones are the last.
    let p = layered(&lists, &own, "https://both.test/");
    assert_eq!(p.csp, ["img-src 'none'", "img-src 'none'"]);
    assert_eq!(p.csp_own, 1);
}

#[test]
fn every_list_shape_is_active() {
    let raws = [
        "*$doc,csp=worker-src 'none',domain=a.test",
        "||a.test^$doc,csp=x,to=b.test",
        "@@||google.com/recaptcha/$csp,subdocument",
        "@@||recaptcha.net^$frame,csp=script-src 'self'",
        "||au.ign.com^$inline-script",
        "||a.test^$referrerpolicy=origin",
    ];
    let i = build_trusted(&raws);
    for (n, raw) in raws.iter().enumerate() {
        assert_eq!(i.state_of(n), Some(&RuleState::Active), "{raw}");
    }
}

// ---- real lists ---------------------------------------------------------------------------------

use std::collections::BTreeSet;

fn csp_set(v: &[String]) -> BTreeSet<String> {
    v.iter().cloned().collect()
}

/// Where the new evaluation may differ from the engine's old `$csp` (adblock-rust
/// `get_csp_directives`, which `SharedEngine::csp_for` called): the rule's text names the reason.
fn intended_difference(raw: &str) -> Option<&'static str> {
    let (_, opts) = filter_engine::formats::split_options(raw);
    let toks: Vec<String> = opts
        .unwrap_or("")
        .split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .collect();
    let has = |n: &str| {
        toks.iter()
            .any(|t| t == n || t.starts_with(&format!("{n}=")))
    };
    Some(
        if has("doc") || has("document") || has("frame") || has("subdocument") {
            "typed rule or exception ($doc / $frame / $subdocument)"
        } else if has("important") {
            "$important"
        } else if has("inline-script") || has("inline-font") {
            "$inline-script / $inline-font"
        } else if has("denyallow") || has("to") || has("method") {
            "denyallow / to / method (the engine could not hold them)"
        } else if has("urlblock") {
            "$urlblock exception"
        } else {
            return None;
        },
    )
}

/// `ARGUS_LISTS_DIR=<dir> cargo test --release -p ext-rules --test csp_headers -- --ignored
/// --nocapture`: for requests sampled from the lists' own `$csp` rules, the policies injected
/// by the new evaluation (plus `@@$document` exceptions, as the proxy applies them) equal the old
/// engine's, except where a rule involved uses something the old path could not do.
#[test]
#[ignore]
fn real_lists_csp_matches_the_old_engine_except_where_intended() {
    let Ok(dir) = std::env::var("ARGUS_LISTS_DIR") else {
        eprintln!("ARGUS_LISTS_DIR not set; skipped");
        return;
    };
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
    let ext: Vec<ExtRule> = built.ext.clone();
    let shared = filter_engine::SharedEngine::new();
    built.install_into(&shared);
    let idx = ExtIndex::build(&ext);

    // The old behaviour: every `$csp` rule the old converter left to adblock-rust (it handed off
    // `denyallow`, `to` and `method`), fed to adblock-rust as it was, which refuses a type.
    let csp_rules: Vec<&ExtRule> = ext
        .iter()
        .filter(|r| r.kind == filter_engine::formats::ExtKind::Csp && r.raw.contains("csp"))
        .collect();
    let mut fs = adblock::lists::FilterSet::new(true);
    let mut old_held = 0;
    for r in &csp_rules {
        let (_, o) = filter_engine::formats::split_options(&r.raw);
        let o = o.unwrap_or("");
        if ["denyallow=", "to=", "method="]
            .iter()
            .any(|k| o.contains(k))
        {
            continue;
        }
        if fs
            .add_filter(&r.raw, adblock::lists::ParseOptions::default())
            .is_ok()
        {
            old_held += 1;
        }
    }
    let old = adblock::Engine::from_filter_set(fs, true);
    eprintln!(
        "{} $csp rules in the extended index, {old_held} of them held by the old engine",
        csp_rules.len()
    );
    assert!(old_held > 80, "{old_held}");

    // Requests: the host (and path) each rule names, and the pages of its `domain=` list.
    let mut reqs: BTreeSet<(String, bool, Option<String>)> = BTreeSet::new();
    for r in &csp_rules {
        let (pat, opts) = filter_engine::formats::split_options(&r.raw);
        let pat = pat.trim_start_matches("@@");
        let mut urls: Vec<String> = Vec::new();
        if let Some(rest) = pat.strip_prefix("||") {
            let end = rest.find(['^', '*', '|']).unwrap_or(rest.len());
            let hp = &rest[..end];
            if !hp.is_empty() && !hp.contains(['(', '\\']) {
                urls.push(format!(
                    "https://{}",
                    hp.trim_end_matches('/').to_string() + if hp.contains('/') { "" } else { "/" }
                ));
            }
        }
        let doms: Vec<String> = opts
            .unwrap_or("")
            .split(',')
            .find_map(|t| {
                t.strip_prefix("domain=")
                    .or_else(|| t.strip_prefix("from="))
            })
            .map(|d| {
                d.split('|')
                    .filter(|x| !x.starts_with('~') && !x.contains(['*', '/']))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        for d in &doms {
            urls.push(format!("https://{d}/"));
        }
        for u in urls {
            reqs.insert((u.clone(), false, None));
            reqs.insert((u.clone(), true, Some("https://embedder.example/".into())));
            for d in &doms {
                reqs.insert((u.clone(), true, Some(format!("https://{d}/"))));
            }
        }
    }
    reqs.insert(("https://nothing.example/".into(), false, None));
    reqs.insert((
        "https://nothing.example/".into(),
        true,
        Some("https://embedder.example/".into()),
    ));
    eprintln!("{} requests", reqs.len());

    let (mut same_nonempty, mut same_empty) = (0, 0);
    let mut differing: std::collections::BTreeMap<&'static str, Vec<String>> = Default::default();
    let mut unexplained: Vec<String> = Vec::new();
    for (url, sub, src) in &reqs {
        let ty = if *sub { Sub } else { Doc };
        let old_set: BTreeSet<String> = adblock::request::Request::new(
            url,
            src.as_deref().unwrap_or(url),
            if *sub { "subdocument" } else { "document" },
        )
        .ok()
        .and_then(|r| old.get_csp_directives(&r))
        .map(|s| s.split(',').map(str::to_string).collect())
        .unwrap_or_default();
        let mut r = RequestInfo::new(url, "GET", ty);
        r.source_url = src.as_deref();
        let p = idx.response_plan(
            &r,
            &ResponseInfo {
                status: 200,
                headers: &HTML,
            },
        );
        let doc_excepted = shared.document_excepted(url).0;
        let new_set = if doc_excepted {
            BTreeSet::new()
        } else {
            csp_set(&p.csp)
        };
        if old_set == new_set {
            if new_set.is_empty() {
                same_empty += 1
            } else {
                same_nonempty += 1
            }
            continue;
        }
        let involved: Vec<String> = idx
            .debug_net_matches(&r, true, false)
            .into_iter()
            .filter_map(|id| idx.rule(id))
            .filter(|x| x.target_mask() & (target::CSP | target::INLINE) != 0)
            .map(|x| x.raw.clone())
            .collect();
        let reason = if doc_excepted {
            Some("`@@...$document` exception (the old path ignored it)")
        } else {
            involved.iter().find_map(|raw| intended_difference(raw))
        };
        let line = format!(
            "{url} {} src={src:?}\n    old {old_set:?}\n    new {new_set:?}\n    rules {involved:?}",
            if *sub { "subdocument" } else { "document" }
        );
        match reason {
            Some(why) => differing.entry(why).or_default().push(line),
            None => unexplained.push(line),
        }
    }
    eprintln!("identical: {same_nonempty} with policies, {same_empty} with none");
    for (why, v) in &differing {
        eprintln!("intended differences, {why}: {}", v.len());
        for l in v.iter().take(3) {
            eprintln!("  {l}");
        }
    }
    eprintln!("unexplained differences: {}", unexplained.len());
    for l in unexplained.iter().take(10) {
        eprintln!("  {l}");
    }
    assert!(same_nonempty >= 50, "the check is vacuous: {same_nonempty}");
    assert!(unexplained.is_empty());
}

/// What the new rules add to a response that matches none of them: the extended index of the
/// lists with and without its `$csp` / `$inline-*` / `$referrerpolicy` rules (the old index), on
/// requests of every type, interleaved in one process.
/// `ARGUS_LISTS_DIR=<dir> cargo test --release -p ext-rules --test csp_headers hot_path --
/// --ignored --nocapture`
#[test]
#[ignore]
fn hot_path_cost_of_responses_matching_no_csp_rule() {
    let Ok(dir) = std::env::var("ARGUS_LISTS_DIR") else {
        return;
    };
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
    let all = ExtIndex::build(&built.ext);
    let old_rules: Vec<ExtRule> = built
        .ext
        .iter()
        .filter(|r| {
            r.kind != filter_engine::formats::ExtKind::Csp
                && r.kind != filter_engine::formats::ExtKind::ReferrerPolicy
        })
        .cloned()
        .collect();
    let old = ExtIndex::build(&old_rules);
    eprintln!(
        "{} rules with, {} without",
        built.ext.len(),
        old_rules.len()
    );
    let reqs: Vec<(&str, ResourceType, Option<&str>)> = vec![
        ("https://www.nytimes.com/", Doc, None),
        ("https://en.wikipedia.org/wiki/Rust", Doc, None),
        (
            "https://www.bbc.com/news/frame",
            Sub,
            Some("https://www.bbc.com/"),
        ),
        (
            "https://www.bbc.com/static/js/main.4f8a2c1d.chunk.js",
            ResourceType::Script,
            Some("https://www.bbc.com/"),
        ),
        (
            "https://i.imgur.com/media/thumbs/abcdef.jpg?w=320",
            Image,
            Some("https://imgur.com/"),
        ),
        (
            "https://github.com/api/v3/feed?cursor=eyJwIjoyLCJ0IjoxNzMwfQ",
            ResourceType::Xhr,
            Some("https://github.com/"),
        ),
        (
            "https://fonts.gstatic.com/s/roboto/v30/x.woff2",
            ResourceType::Font,
            Some("https://github.com/"),
        ),
    ];
    let hdr = [("content-type", "text/html; charset=utf-8")];
    let ri = ResponseInfo {
        status: 200,
        headers: &hdr,
    };
    // What the old path paid on every frame request that no `$csp` rule matched: the engine's own
    // `$csp` lookup (`SharedEngine::csp_for`, now gone), on the rules it could hold.
    {
        let mut fs = adblock::lists::FilterSet::new(true);
        for r in built
            .ext
            .iter()
            .filter(|r| r.kind == filter_engine::formats::ExtKind::Csp && r.raw.contains("csp="))
        {
            let _ = fs.add_filter(&r.raw, adblock::lists::ParseOptions::default());
        }
        let engine = adblock::Engine::from_filter_set(fs, true);
        for round in 0..3 {
            let mut line = format!("old csp_for round {round}:");
            for (u, t, s) in &reqs {
                if !matches!(t, Doc | Sub) {
                    continue;
                }
                let st = std::time::Instant::now();
                for _ in 0..2000 {
                    let r = adblock::request::Request::new(
                        std::hint::black_box(u),
                        s.unwrap_or(u),
                        if *t == Doc { "document" } else { "subdocument" },
                    )
                    .unwrap();
                    std::hint::black_box(engine.get_csp_directives(&r));
                }
                line += &format!("  {:.0} ns", st.elapsed().as_nanos() as f64 / 2000.0);
            }
            eprintln!("{line}");
        }
    }
    // Exact work (feature `regex-stats`): candidates visited / of the right type per response.
    #[cfg(feature = "regex-stats")]
    {
        use std::sync::atomic::Ordering::Relaxed;
        for (i, (u, t, s)) in reqs.iter().enumerate() {
            let mut r = RequestInfo::new(u, "GET", *t);
            r.source_url = *s;
            let count = |idx: &ExtIndex| {
                for c in CAND.iter() {
                    c.store(0, Relaxed);
                }
                std::hint::black_box(idx.response_plan(&r, &ri));
                [
                    CAND[0].load(Relaxed),
                    CAND[1].load(Relaxed),
                    CAND[3].load(Relaxed),
                ]
            };
            let (a, b) = (count(&all), count(&old));
            eprintln!("[{i}] visited/type_ok/gated: new {a:?} old {b:?}");
        }
    }
    for round in 0..4 {
        let mut line = format!("round {round}:");
        for (i, (u, t, s)) in reqs.iter().enumerate() {
            let mut r = RequestInfo::new(u, "GET", *t);
            r.source_url = *s;
            let time = |idx: &ExtIndex| {
                let st = std::time::Instant::now();
                for _ in 0..2000 {
                    std::hint::black_box(idx.response_plan(std::hint::black_box(&r), &ri));
                }
                st.elapsed().as_nanos() as f64 / 2000.0
            };
            let (a, b) = (time(&all), time(&old));
            assert!(
                all.response_plan(&r, &ri).csp.is_empty(),
                "request {i} matches a $csp rule: pick another"
            );
            line += &format!("  [{i}] new {a:.0} old {b:.0} ns");
        }
        eprintln!("{line}");
    }
}
