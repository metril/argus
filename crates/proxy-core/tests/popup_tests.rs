//! The pop-up / pop-under check: the proxy's verdict (`judge_popup`), the bridge's `popcheck` /
//! `popclosed` handling, and what a finished check logs. Every test builds its own engine and hub.

use api_types::{ExtIdent, ExtOut};
use filter_engine::pipeline::{build_set, ListInput};
use proxy_core::ext::PopKind;
use proxy_core::ext_bridge::{ExtHub, PopCheck, PopNav, MAX_PENDING_CLOSES, PENDING_CLOSE_TTL};
use proxy_core::filtering::ProxyContext;
use proxy_core::request_ctx::{default_profile_slot, ProfileSlot};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

fn engine(rules: &str) -> Arc<filter_engine::SharedEngine> {
    let built = build_set(&[ListInput {
        id: "L".into(),
        content: rules.into(),
        trusted: true,
        ..Default::default()
    }]);
    let mut ext = built.ext.clone();
    for r in &mut ext {
        r.trusted = true;
    }
    let index = Arc::new(ext_rules::ExtIndex::build(&ext));
    let engine = filter_engine::SharedEngine::new();
    engine.set_enabled(true);
    let live = filter_engine::build_engine(&built.blob, &engine.resources());
    engine.install_set_with(
        Arc::new(built.blob),
        live,
        Some(index),
        Arc::new(ext),
        Arc::new(built.ip),
        Arc::new(built.domains),
        Arc::new(built.origins),
    );
    Arc::new(engine)
}

fn setup(rules: &str) -> (Arc<ProxyContext>, ProfileSlot) {
    let e = engine(rules);
    (
        Arc::new(ProxyContext::new(e.clone(), true)),
        default_profile_slot(e),
    )
}

const RULE: &str = "*$popunder,3p,domain=t.test\n||pop.test^$popup\n";

fn under(target: &str, opener: &str, was: &str) -> PopCheck {
    PopCheck {
        id: 1,
        kind: PopKind::Popunder,
        target: target.into(),
        opener: opener.into(),
        opener_was: Some(was.into()),
        clicked: false,
        guarded: Some(true),
        nav: Some(PopNav::Link),
    }
}

fn popup(target: &str, opener: &str) -> PopCheck {
    PopCheck {
        id: 2,
        kind: PopKind::Popup,
        target: target.into(),
        opener: opener.into(),
        opener_was: None,
        clicked: false,
        guarded: None,
        nav: None,
    }
}

#[test]
fn judge_closes_a_matching_popunder_and_popup() {
    let (ctx, slot) = setup(RULE);
    let j = ctx.judge_popup(
        Some(&slot),
        &under("https://t.test/c", "https://ad.test/x", "https://t.test/p"),
    );
    assert!(j.close);
    assert_eq!(j.rule.as_ref().unwrap().0, "*$popunder,3p,domain=t.test");
    assert_eq!(j.rule.unwrap().1.as_deref(), Some("L"));
    assert!(
        ctx.judge_popup(
            Some(&slot),
            &popup("https://pop.test/", "https://page.test/")
        )
        .close
    );
    // no rule matches: nothing closes, nothing is remembered
    let j = ctx.judge_popup(
        Some(&slot),
        &popup("https://fine.test/", "https://page.test/"),
    );
    assert!(!j.close && j.rule.is_none());
}

#[test]
fn judge_popup_off_site_never_closes() {
    // Argus off on the new tab, the opener's new page, or the opener's earlier page
    for off in ["t.test", "ad.test", "w.test"] {
        let (ctx, slot) = setup(&format!("*$popunder,domain=t.test\n@@||{off}^$document\n"));
        let j = ctx.judge_popup(
            Some(&slot),
            &under("https://t.test/c", "https://ad.test/x", "https://w.test/p"),
        );
        assert!(!j.close && j.rule.is_none(), "off on {off}");
    }
    let (ctx, slot) = setup("*$popunder,domain=t.test\n");
    assert!(
        ctx.judge_popup(
            Some(&slot),
            &under("https://t.test/c", "https://ad.test/x", "https://w.test/p")
        )
        .close
    );
    // the same for a pop-up: off on either tab
    for off in ["pop.test", "page.test"] {
        let (ctx, slot) = setup(&format!("||pop.test^$popup\n@@||{off}^$document\n"));
        assert!(
            !ctx.judge_popup(
                Some(&slot),
                &popup("https://pop.test/", "https://page.test/")
            )
            .close,
            "off on {off}"
        );
    }
}

#[test]
fn judge_same_site_navigation_decided_by_the_rule() {
    // No cross-site refusal of its own: the rule's `3p` decides.
    let (ctx, slot) = setup("*$popunder\n");
    for (t, o, w) in [
        (
            "https://t.test/c",
            "https://www.w.test/b",
            "https://w.test/a",
        ),
        (
            "https://t.test/c",
            "https://sub.t.test/b",
            "https://w.test/a",
        ),
        ("https://t.test/c", "https://ad.test/b", "https://w.test/a"),
    ] {
        assert!(ctx.judge_popup(Some(&slot), &under(t, o, w)).close, "{o}");
    }
    let (ctx, slot) = setup("*$popunder,3p\n");
    let j = |t, o, w| ctx.judge_popup(Some(&slot), &under(t, o, w)).close;
    assert!(!j(
        "https://t.test/c",
        "https://sub.t.test/b",
        "https://w.test/a"
    ));
    assert!(j(
        "https://t.test/c",
        "https://ad.test/b",
        "https://w.test/a"
    ));
    // `opener_was` stays required
    let mut c = under("https://t.test/c", "https://ad.test/b", "https://w.test/a");
    c.opener_was = None;
    assert!(!ctx.judge_popup(Some(&slot), &c).close);
}

fn with_overlay(rules: &str, base: &str) -> (Arc<ProxyContext>, ProfileSlot) {
    let (ctx, slot) = setup(base);
    let ov = engine(rules);
    let p = slot.load().with(|p| p.overlay = Some(ov));
    slot.store(Arc::new(p));
    (ctx, slot)
}

#[test]
fn user_exception_beats_base_popup_block() {
    let (ctx, slot) = with_overlay("@@||pop.test^$popup\n", "||pop.test^$popup\n");
    let c = popup("https://pop.test/", "https://page.test/");
    assert!(!ctx.judge_popup(Some(&slot), &c).close);
    // the exception is for another host: the base block stands
    let (ctx, slot) = with_overlay("@@||other.test^$popup\n", "||pop.test^$popup\n");
    assert!(ctx.judge_popup(Some(&slot), &c).close);
}

#[test]
fn user_exception_beats_base_popunder_block() {
    let (ctx, slot) = with_overlay(
        "@@||ad.test^$popunder,domain=t.test\n",
        "*$popunder,domain=t.test\n",
    );
    let c = under("https://t.test/c", "https://ad.test/x", "https://w.test/p");
    assert!(!ctx.judge_popup(Some(&slot), &c).close);
    let c = under("https://t.test/c", "https://ad2.test/x", "https://w.test/p");
    assert!(ctx.judge_popup(Some(&slot), &c).close);
}

#[test]
fn important_block_beats_exception() {
    let c = popup("https://pop.test/", "https://page.test/");
    // an own exception beats the lists' `$important` block (own rules override the lists) ...
    let (ctx, slot) = with_overlay("@@||pop.test^$popup\n", "||pop.test^$popup,important\n");
    assert!(!ctx.judge_popup(Some(&slot), &c).close);
    // ... and so does an `$important` one
    let (ctx, slot) = with_overlay(
        "@@||pop.test^$popup,important\n",
        "||pop.test^$popup,important\n",
    );
    assert!(!ctx.judge_popup(Some(&slot), &c).close);
    // inside one index a plain exception does not beat an `$important` block
    let (ctx, slot) = setup("||pop.test^$popup,important\n@@||pop.test^$popup\n");
    assert!(ctx.judge_popup(Some(&slot), &c).close);
    let (ctx, slot) = with_overlay("||pop.test^$popup,important\n@@||pop.test^$popup\n", "");
    assert!(ctx.judge_popup(Some(&slot), &c).close);
}

#[test]
fn a_list_exception_never_cancels_an_own_popup_block() {
    let c = popup("https://pop.test/", "https://page.test/");
    // the lists' exception does not cancel the profile's own block, important or not
    let (ctx, slot) = with_overlay("||pop.test^$popup\n", "@@||pop.test^$popup\n");
    assert!(ctx.judge_popup(Some(&slot), &c).close);
    let (ctx, slot) = with_overlay("||pop.test^$popup\n", "@@||pop.test^$popup,important\n");
    assert!(ctx.judge_popup(Some(&slot), &c).close);
    // an own exception cancels the lists' block
    let (ctx, slot) = with_overlay("@@||pop.test^$popup\n", "||pop.test^$popup\n");
    assert!(!ctx.judge_popup(Some(&slot), &c).close);
    // a network-engine exception cancels the ext block, as in the request path (the engine
    // reports an exception only next to a block it overrides)
    let (ctx, slot) = setup("||pop.test^$popup\n||pop.test^\n@@||pop.test^\n");
    assert!(!ctx.judge_popup(Some(&slot), &c).close);
    // a user block with no exception anywhere closes
    let (ctx, slot) = with_overlay("||pop.test^$popup\n", "||unrelated.test^\n");
    assert!(ctx.judge_popup(Some(&slot), &c).close);
}

#[test]
fn popunder_close_needs_guard_and_a_non_user_navigation() {
    let (ctx, slot) = setup("*$popunder\n");
    let j = |g: Option<bool>, nav: Option<PopNav>| {
        let mut c = under("https://t.test/c", "https://ad.test/x", "https://w.test/p");
        c.guarded = g;
        c.nav = nav;
        ctx.judge_popup(Some(&slot), &c)
    };
    assert!(!j(Some(true), None).close, "a missing nav fails closed");
    assert!(j(Some(true), Some(PopNav::Link)).close);
    assert!(j(Some(true), Some(PopNav::Other)).close);
    for nav in [PopNav::Typed, PopNav::Reload, PopNav::History] {
        let r = j(Some(true), Some(nav));
        assert!(
            !r.close && r.rule.is_some(),
            "{nav:?} keeps but reports the rule"
        );
    }
    for g in [Some(false), None] {
        let r = j(g, Some(PopNav::Link));
        assert!(!r.close && r.rule.is_some());
    }
    // pop-ups are unchanged: the extension enforces guard and click for them
    let mut p = popup("https://pop.test/", "https://page.test/");
    let (ctx2, slot2) = setup("||pop.test^$popup\n");
    p.nav = Some(PopNav::Typed);
    assert!(ctx2.judge_popup(Some(&slot2), &p).close);
}

#[tokio::test]
async fn guarded_and_nav_fields_on_the_wire() {
    let (_ctx, slot, hub, s, mut rx) = wired("*$popunder\n").await;
    let base = |id: u64| {
        serde_json::from_str::<Value>(&check(
            id,
            "popunder",
            "https://t.test/c",
            "https://ad.test/x",
            Some("https://w.test/p"),
        ))
        .unwrap()
    };
    // (guarded, nav, expected close)
    let cases: [(Option<Value>, Option<&str>, bool); 9] = [
        (Some(json!(true)), None, false),
        (Some(json!(true)), Some("link"), true),
        (Some(json!(true)), Some("other"), true),
        (Some(json!(true)), Some("bogus"), false),
        (Some(json!(true)), Some("typed"), false),
        (Some(json!(true)), Some("reload"), false),
        (Some(json!(true)), Some("history"), false),
        (Some(json!(false)), Some("link"), false),
        (Some(json!("yes")), Some("link"), false),
    ];
    for (n, (g, nav, want)) in cases.into_iter().enumerate() {
        let mut v = base(n as u64 + 1);
        v["guarded"] = g.unwrap();
        match nav {
            Some(nav) => v["nav"] = json!(nav),
            None => {
                v.as_object_mut().unwrap().remove("nav");
            }
        }
        hub.on_text(s, &v.to_string()).await;
        assert_eq!(verdict(&mut rx).await["close"], want, "case {n}");
    }
    // a user navigation: the rule matched, so the extension's `kept`/`user` is logged
    let mut v = base(50);
    v["nav"] = json!("typed");
    hub.on_text(s, &v.to_string()).await;
    verdict(&mut rx).await;
    hub.on_text(
        s,
        r#"{"t":"popclosed","id":50,"outcome":"kept","why":"user"}"#,
    )
    .await;
    let ev = slot.load().engine.recent_requests(1);
    assert_eq!(ev[0].action, filter_engine::EventAction::Allowed);
    assert_eq!(ev[0].request_type, "popunder");
}

#[test]
fn judge_setting_off() {
    let (ctx, slot) = setup(RULE);
    let c = popup("https://pop.test/", "https://page.test/");
    assert!(ctx.judge_popup(Some(&slot), &c).close);
    ctx.set_close_popups(false);
    assert!(!ctx.judge_popup(Some(&slot), &c).close);
    ctx.set_close_popups(true);
    assert!(ctx.judge_popup(Some(&slot), &c).close);
}

#[test]
fn judge_no_profile_fails_open() {
    let (ctx, _slot) = setup(RULE);
    let j = ctx.judge_popup(None, &popup("https://pop.test/", "https://page.test/"));
    assert!(!j.close && j.rule.is_none());
}

fn ident(t: &str) -> ExtIdent {
    ExtIdent {
        token_id: t.into(),
        user: "u".into(),
        profiles: None,
    }
}

async fn verdict(rx: &mut tokio::sync::mpsc::Receiver<ExtOut>) -> Value {
    match rx.recv().await {
        Some(ExtOut::Text(t)) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected a text frame, got {}", other.is_some()),
    }
}

fn check(id: u64, kind: &str, target: &str, opener: &str, was: Option<&str>) -> String {
    let mut v = json!({"t":"popcheck","id":id,"kind":kind,"target":target,"opener":opener});
    if let Some(w) = was {
        v["opener_was"] = json!(w);
        v["guarded"] = json!(true);
        v["nav"] = json!("link");
    }
    v.to_string()
}

/// A hub wired to a proxy context, with one session that has loaded a document (so its profile
/// is known).
async fn wired(
    rules: &str,
) -> (
    Arc<ProxyContext>,
    ProfileSlot,
    Arc<ExtHub>,
    u64,
    tokio::sync::mpsc::Receiver<ExtOut>,
) {
    let (ctx, slot) = setup(rules);
    ctx.install_pop_judge();
    let hub = ctx.internal().gm.ext().clone();
    let (s, _sid, rx) = hub.open(ident("t"));
    hub.bound_document(s, "https://page.test/", &slot, 0);
    (ctx, slot, hub, s, rx)
}

#[tokio::test]
async fn popcheck_answers_and_popclosed_logs_event_and_stats() {
    let (_ctx, slot, hub, s, mut rx) = wired(RULE).await;
    hub.on_text(
        s,
        &check(7, "popup", "https://pop.test/x", "https://page.test/", None),
    )
    .await;
    assert_eq!(
        verdict(&mut rx).await,
        json!({"t":"popverdict","id":7,"close":true})
    );
    assert_eq!(hub.pending_closes_len(s), 1);
    hub.on_text(s, r#"{"t":"popclosed","id":7,"outcome":"removed"}"#)
        .await;
    assert_eq!(hub.pending_closes_len(s), 0, "consumed");
    // a second report for the same id is ignored
    hub.on_text(s, r#"{"t":"popclosed","id":7,"outcome":"removed"}"#)
        .await;
    let engine = slot.load().engine.clone();
    let ev = engine.recent_requests(10);
    assert_eq!(ev.len(), 1, "{ev:?}");
    let e = &ev[0];
    assert_eq!(e.action, filter_engine::EventAction::Blocked);
    assert_eq!(e.method, "TAB");
    assert_eq!(e.request_type, "popup");
    assert_eq!(e.url, "https://pop.test/x");
    assert_eq!(e.source_host, "page.test");
    assert_eq!(e.rule.as_deref(), Some("||pop.test^$popup"));
    assert_eq!(e.list_id.as_deref(), Some("L"));
    let st = engine.stats_handle().snapshot();
    assert_eq!(st.blocked_requests, 1);
    assert_eq!(st.top_blocked_domains, vec![("pop.test".to_string(), 1)]);

    // a pop-under: the closed tab is the opener (its new URL), the other host is the new tab's
    hub.on_text(
        s,
        &check(
            8,
            "popunder",
            "https://t.test/c",
            "https://ad.test/x",
            Some("https://t.test/p"),
        ),
    )
    .await;
    assert_eq!(verdict(&mut rx).await["close"], true);
    hub.on_text(s, r#"{"t":"popclosed","id":8,"outcome":"blanked"}"#)
        .await;
    let ev = engine.recent_requests(1);
    assert_eq!(ev[0].request_type, "popunder");
    assert_eq!(ev[0].url, "https://ad.test/x");
    assert_eq!(ev[0].source_host, "t.test");
    assert_eq!(ev[0].action, filter_engine::EventAction::Blocked);

    // kept: logged as allowed, not counted as blocked
    hub.on_text(
        s,
        &check(9, "popup", "https://pop.test/y", "https://page.test/", None),
    )
    .await;
    verdict(&mut rx).await;
    hub.on_text(
        s,
        r#"{"t":"popclosed","id":9,"outcome":"kept","why":"moved"}"#,
    )
    .await;
    let ev = engine.recent_requests(1);
    assert_eq!(ev[0].action, filter_engine::EventAction::Allowed);
    assert_eq!(engine.stats_handle().snapshot().blocked_requests, 2);
}

#[tokio::test]
async fn clicked_target_is_never_closed_and_is_logged_kept() {
    let (_ctx, slot, hub, s, mut rx) = wired(RULE).await;
    let mut v: Value = serde_json::from_str(&check(
        3,
        "popup",
        "https://pop.test/x",
        "https://page.test/",
        None,
    ))
    .unwrap();
    v["clicked"] = json!(true);
    hub.on_text(s, &v.to_string()).await;
    assert_eq!(
        verdict(&mut rx).await,
        json!({"t":"popverdict","id":3,"close":false})
    );
    hub.on_text(
        s,
        r#"{"t":"popclosed","id":3,"outcome":"kept","why":"clicked"}"#,
    )
    .await;
    let ev = slot.load().engine.recent_requests(5);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].action, filter_engine::EventAction::Allowed);
    assert_eq!(ev[0].request_type, "popup");
    // without a rule, `clicked` leaves nothing to report
    let mut v: Value = serde_json::from_str(&check(
        4,
        "popup",
        "https://fine.test/",
        "https://page.test/",
        None,
    ))
    .unwrap();
    v["clicked"] = json!(true);
    hub.on_text(s, &v.to_string()).await;
    assert_eq!(verdict(&mut rx).await["close"], false);
    assert_eq!(hub.pending_closes_len(s), 0);
}

/// Publish a table with a second profile, so the table alone no longer settles a session's profile.
fn two_profiles(ctx: &ProxyContext, slot: &ProfileSlot) {
    let other = default_profile_slot(engine(""));
    other.store(Arc::new(proxy_core::request_ctx::Profile::new(
        5,
        0,
        other.load().engine.clone(),
    )));
    let t = proxy_core::profiles::ProfileTable::builder(slot.clone())
        .profile(5, other)
        .build();
    ctx.profiles().publish(t);
}

#[tokio::test]
async fn popcheck_without_a_known_profile_or_with_two_fails_open() {
    let (ctx, slot) = setup(RULE);
    ctx.install_pop_judge();
    two_profiles(&ctx, &slot);
    let hub = ctx.internal().gm.ext().clone();
    let (s, _sid, mut rx) = hub.open(ident("t"));
    let c = check(1, "popup", "https://pop.test/x", "https://page.test/", None);
    // no document has been bound yet: no profile (not yet known, which is not "do not close")
    hub.on_text(s, &c).await;
    assert_eq!(
        verdict(&mut rx).await,
        json!({"t":"popverdict","id":1,"close":false,"unknown":true})
    );
    // the first document tells the extension to ask again, once
    hub.bound_document(s, "https://page.test/", &slot, 0);
    assert_eq!(verdict(&mut rx).await, json!({"t":"popretry"}));
    // one profile: judged
    hub.bound_document(s, "https://page.test/", &slot, 0);
    hub.on_text(s, &c).await;
    assert_eq!(verdict(&mut rx).await["close"], true);
    // a document of another profile on the same session: ambiguous from now on
    let other = {
        let e = engine(RULE);
        let p = default_profile_slot(e);
        let cur = p.load();
        p.store(Arc::new(proxy_core::request_ctx::Profile::new(
            9,
            0,
            cur.engine.clone(),
        )));
        p
    };
    hub.bound_document(s, "https://page.test/", &other, 0);
    hub.on_text(s, &c).await;
    assert_eq!(
        verdict(&mut rx).await,
        json!({"t":"popverdict","id":1,"close":false}),
        "ambiguous is final, not 'not yet'"
    );
    hub.bound_document(s, "https://page.test/", &slot, 0);
    hub.on_text(s, &c).await;
    assert_eq!(verdict(&mut rx).await["close"], false, "stays ambiguous");
    assert!(rx.try_recv().is_err(), "no retry for an ambiguous session");
}

/// The ordering that used to lose the pop-up: a new session (a worker that did not resume, or a
/// restarted Argus) is asked about a pop-up before any document of it was seen.
#[tokio::test]
async fn popcheck_before_the_sessions_first_document_is_retried_and_then_closes() {
    let (ctx, slot) = setup(RULE);
    ctx.install_pop_judge();
    two_profiles(&ctx, &slot);
    let hub = ctx.internal().gm.ext().clone();
    let (s, _sid, mut rx) = hub.open(ident("t"));
    let c = check(1, "popup", "https://pop.test/x", "https://page.test/", None);
    hub.on_text(s, &c).await;
    let v = verdict(&mut rx).await;
    assert_eq!(
        (v["close"].clone(), v["unknown"].clone()),
        (json!(false), json!(true))
    );
    // a second unknown answer does not queue a second retry
    hub.on_text(s, &c).await;
    assert_eq!(verdict(&mut rx).await["unknown"], true);
    hub.bound_document(s, "https://page.test/", &slot, 0);
    assert_eq!(verdict(&mut rx).await, json!({"t":"popretry"}));
    hub.bound_document(s, "https://page.test/", &slot, 0);
    assert!(rx.try_recv().is_err(), "one retry per wait");
    hub.on_text(s, &c).await;
    assert_eq!(
        verdict(&mut rx).await,
        json!({"t":"popverdict","id":1,"close":true})
    );
}

/// A note from before the profile table changed is stale: not known (and not judged), then retried.
#[tokio::test]
async fn popcheck_with_a_stale_profile_note_is_not_yet_known() {
    let (ctx, slot) = setup(RULE);
    ctx.install_pop_judge();
    two_profiles(&ctx, &slot);
    let hub = ctx.internal().gm.ext().clone();
    let epoch = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let e = epoch.clone();
    hub.set_epoch_source(Arc::new(move || {
        e.load(std::sync::atomic::Ordering::Relaxed)
    }));
    let (s, _sid, mut rx) = hub.open(ident("t"));
    hub.bound_document(s, "https://page.test/", &slot, 0);
    let c = check(1, "popup", "https://pop.test/x", "https://page.test/", None);
    hub.on_text(s, &c).await;
    assert_eq!(verdict(&mut rx).await["close"], true);
    epoch.store(1, std::sync::atomic::Ordering::Relaxed);
    hub.on_text(s, &c).await;
    assert_eq!(verdict(&mut rx).await["unknown"], true);
    hub.bound_document(s, "https://page.test/", &slot, 1);
    assert_eq!(verdict(&mut rx).await, json!({"t":"popretry"}));
}

/// An Argus with a single profile settles the session's profile without any document.
#[tokio::test]
async fn popcheck_in_a_single_profile_argus_needs_no_document() {
    let (ctx, _slot) = setup(RULE);
    ctx.install_pop_judge();
    let hub = ctx.internal().gm.ext().clone();
    let (s, _sid, mut rx) = hub.open(ident("t"));
    let c = check(1, "popup", "https://pop.test/x", "https://page.test/", None);
    hub.on_text(s, &c).await;
    assert_eq!(
        verdict(&mut rx).await,
        json!({"t":"popverdict","id":1,"close":true})
    );
}

/// A session pinned to a profile (token restricted to it) is judged by the pin once a connection
/// is bound, whatever documents were seen; before that it is not yet known, and binding retries.
#[tokio::test]
async fn popcheck_of_a_pinned_session_uses_the_pin_once_bound() {
    let (ctx, slot) = setup(RULE);
    ctx.install_pop_judge();
    two_profiles(&ctx, &slot);
    let hub = ctx.internal().gm.ext().clone();
    let (s, _sid, mut rx) = hub.open(ExtIdent {
        token_id: "t".into(),
        user: "u".into(),
        profiles: Some(vec!["5".into()]),
    });
    let c = check(1, "popup", "https://pop.test/x", "https://page.test/", None);
    hub.on_text(s, &c).await;
    assert_eq!(verdict(&mut rx).await["unknown"], true);
    assert_eq!(hub.bind_pin(s), Some(5));
    assert_eq!(verdict(&mut rx).await, json!({"t":"popretry"}));
    // profile 5 has no rules: judged by the pin, not by the default profile's `||pop.test^$popup`
    hub.on_text(s, &c).await;
    assert_eq!(
        verdict(&mut rx).await,
        json!({"t":"popverdict","id":1,"close":false})
    );
}

#[tokio::test]
async fn popcheck_oversize_dropped() {
    let (_ctx, _slot, hub, s, mut rx) = wired(RULE).await;
    let long = format!("https://pop.test/{}", "a".repeat(8200));
    hub.on_text(s, &check(1, "popup", &long, "https://page.test/", None))
        .await;
    hub.on_text(s, &check(2, "popup", "https://pop.test/", &long, None))
        .await;
    // non-http(s), bad kind, missing fields, an id beyond u32
    hub.on_text(
        s,
        &check(3, "popup", "about:blank", "https://page.test/", None),
    )
    .await;
    hub.on_text(
        s,
        &check(4, "window", "https://pop.test/", "https://page.test/", None),
    )
    .await;
    hub.on_text(
        s,
        r#"{"t":"popcheck","id":5,"kind":"popup","target":"https://pop.test/"}"#,
    )
    .await;
    hub.on_text(
        s,
        &check(
            5_000_000_000,
            "popup",
            "https://pop.test/",
            "https://page.test/",
            None,
        ),
    )
    .await;
    assert!(rx.try_recv().is_err(), "dropped messages get no answer");
    assert_eq!(hub.pending_closes_len(s), 0);
}

#[tokio::test]
async fn pending_closes_cap_and_ttl() {
    let (_ctx, slot, hub, s, mut rx) = wired(RULE).await;
    for id in 0..(MAX_PENDING_CLOSES as u64 + 8) {
        hub.on_text(
            s,
            &check(
                id,
                "popup",
                "https://pop.test/x",
                "https://page.test/",
                None,
            ),
        )
        .await;
        assert_eq!(verdict(&mut rx).await["close"], true);
    }
    assert_eq!(hub.pending_closes_len(s), MAX_PENDING_CLOSES);
    // the oldest were evicted: id 0 is unknown, the newest is logged
    hub.on_text(s, r#"{"t":"popclosed","id":0,"outcome":"removed"}"#)
        .await;
    assert!(slot.load().engine.recent_requests(5).is_empty());
    let newest = MAX_PENDING_CLOSES as u64 + 7;
    hub.on_text(
        s,
        &json!({"t":"popclosed","id":newest,"outcome":"removed"}).to_string(),
    )
    .await;
    assert_eq!(slot.load().engine.recent_requests(5).len(), 1);
    // an answer older than the TTL is gone
    hub.age_pending_closes_for_test(s, PENDING_CLOSE_TTL + Duration::from_secs(1));
    let before = slot.load().engine.recent_requests(50).len();
    hub.on_text(
        s,
        &json!({"t":"popclosed","id":newest - 1,"outcome":"removed"}).to_string(),
    )
    .await;
    assert_eq!(slot.load().engine.recent_requests(50).len(), before);
    assert_eq!(hub.pending_closes_len(s), 0);
}

#[tokio::test]
async fn popclosed_unknown_id_ignored() {
    let (_ctx, slot, hub, s, _rx) = wired(RULE).await;
    for m in [
        r#"{"t":"popclosed","id":99,"outcome":"removed"}"#,
        r#"{"t":"popclosed","id":"x","outcome":"removed"}"#,
        r#"{"t":"popclosed","outcome":"removed"}"#,
        r#"{"t":"popclosed","id":1,"outcome":"exploded"}"#,
    ] {
        hub.on_text(s, m).await;
    }
    assert!(slot.load().engine.recent_requests(5).is_empty());
}

#[test]
fn document_block_never_answers_a_popup_check() {
    // `$document` blocks the request, but only `$popup` rules answer a pop-up check.
    let (ctx, slot) = setup("||doc.test^$document\n||pop.test^$popup\n");
    let p = |t: &str| ctx.judge_popup(Some(&slot), &popup(t, "https://page.test/"));
    assert!(!p("https://doc.test/").close && p("https://doc.test/").rule.is_none());
    assert!(p("https://pop.test/").close);
    // a `$popunder` rule does not answer a pop-up check either
    let (ctx, slot) = setup("||ad.test^$popunder\n");
    assert!(ctx
        .judge_popup(
            Some(&slot),
            &popup("https://ad.test/", "https://page.test/")
        )
        .rule
        .is_none());
    // and a `$document` rule never answers a pop-under check
    let (ctx, slot) = setup("||ad.test^$document\n");
    assert!(ctx
        .judge_popup(
            Some(&slot),
            &under("https://t.test/c", "https://ad.test/x", "https://t.test/p")
        )
        .rule
        .is_none());
}

#[tokio::test]
async fn popclosed_removed_after_a_keep_verdict_is_not_logged_as_blocked() {
    let (_ctx, slot, hub, s, mut rx) = wired(RULE).await;
    let mut v: Value = serde_json::from_str(&check(
        5,
        "popup",
        "https://pop.test/x",
        "https://page.test/",
        None,
    ))
    .unwrap();
    v["clicked"] = json!(true);
    hub.on_text(s, &v.to_string()).await;
    assert_eq!(verdict(&mut rx).await["close"], false);
    hub.on_text(s, r#"{"t":"popclosed","id":5,"outcome":"removed"}"#)
        .await;
    assert!(slot.load().engine.recent_requests(5).is_empty());
    assert_eq!(
        slot.load()
            .engine
            .stats_handle()
            .snapshot()
            .blocked_requests,
        0
    );
}

#[tokio::test]
async fn fragments_never_reach_the_log() {
    let (_ctx, slot, hub, s, mut rx) = wired(RULE).await;
    hub.on_text(
        s,
        &check(
            6,
            "popup",
            "https://pop.test/x#secret",
            "https://page.test/p#also",
            None,
        ),
    )
    .await;
    assert_eq!(verdict(&mut rx).await["close"], true);
    hub.on_text(s, r#"{"t":"popclosed","id":6,"outcome":"removed"}"#)
        .await;
    let ev = slot.load().engine.recent_requests(1);
    assert_eq!(ev[0].url, "https://pop.test/x");
    assert!(!format!("{ev:?}").contains('#'));
}

#[tokio::test]
async fn argus_own_hosts_are_never_closed() {
    let (ctx, slot, hub, s, mut rx) = wired("||own.test^$popup\n*$popunder\n").await;
    hub.set_own_guard(Arc::new(|h: &str, _| h == "own.test"));
    let _ = (&ctx, &slot);
    hub.on_text(
        s,
        &check(1, "popup", "https://own.test/x", "https://page.test/", None),
    )
    .await;
    let r = verdict(&mut rx).await;
    assert_eq!(r["close"], false);
    hub.on_text(
        s,
        &check(2, "popup", "https://x.test/", "https://own.test/", None),
    )
    .await;
    assert_eq!(verdict(&mut rx).await["close"], false);
    hub.on_text(
        s,
        &check(
            3,
            "popunder",
            "https://t.test/c",
            "https://ad.test/x",
            Some("https://own.test/p"),
        ),
    )
    .await;
    assert_eq!(verdict(&mut rx).await["close"], false);
}

#[tokio::test]
async fn close_popups_flag_is_pushed_to_sessions() {
    let (_ctx, _slot, hub, _s, mut rx) = wired(RULE).await;
    assert!(hub.close_popups());
    hub.set_close_popups(false);
    assert_eq!(verdict(&mut rx).await, json!({"t":"popups","on":false}));
    hub.set_close_popups(false);
    hub.set_close_popups(true);
    assert_eq!(verdict(&mut rx).await, json!({"t":"popups","on":true}));
}

fn report(url: &str, clicked: bool) -> String {
    let mut v = json!({"t":"popup","url":url,"opener":"https://page.test/"});
    if clicked {
        v["clicked"] = json!(true);
    }
    v.to_string()
}

#[tokio::test]
async fn clicked_popup_report_is_never_judged_as_a_popup() {
    let (_ctx, slot, hub, s, _rx) = wired(RULE).await;
    // a script-opened pop-up to the host: noted, so the request is judged by `$popup` rules
    hub.on_text(s, &report("https://pop.test/x#f", false)).await;
    assert_eq!(
        hub.bound_document(s, "https://pop.test/x", &slot, 0)
            .as_deref(),
        Some("https://page.test/")
    );
    // the user's clicked link to the same host: nothing noted, the document is an ordinary one
    hub.on_text(s, &report("https://pop.test/x", true)).await;
    assert_eq!(hub.bound_document(s, "https://pop.test/x", &slot, 0), None);
    // a clicked report also drops an earlier unclicked one for the same URL
    hub.on_text(s, &report("https://pop.test/y", false)).await;
    hub.on_text(s, &report("https://pop.test/y#g", true)).await;
    assert_eq!(hub.bound_document(s, "https://pop.test/y", &slot, 0), None);
}

#[tokio::test]
async fn popup_report_after_the_request_fails_open_and_is_consumed_by_the_next_navigation() {
    let (_ctx, slot, hub, s, _rx) = wired(RULE).await;
    // the request came first: no opener known, so the document is not judged as a pop-up
    assert_eq!(hub.bound_document(s, "https://pop.test/z", &slot, 0), None);
    // the late unclicked report waits for the next navigation to that URL
    hub.on_text(s, &report("https://pop.test/z", false)).await;
    assert!(hub
        .bound_document(s, "https://pop.test/z", &slot, 0)
        .is_some());
    assert_eq!(hub.bound_document(s, "https://pop.test/z", &slot, 0), None);
}

#[tokio::test]
async fn popup_rule_blocks_only_an_unclicked_popup_document() {
    let built = build_set(&[ListInput {
        id: "L".into(),
        content: "||pop.test^$popup\n||plain.test^\n".into(),
        trusted: true,
        ..Default::default()
    }]);
    let mut ext = built.ext.clone();
    for r in &mut ext {
        r.trusted = true;
    }
    let idx = ext_rules::ExtIndex::build(&ext);
    let decide = |url: &str, popup: Option<&str>| {
        proxy_core::ext::request_decision(
            ext_rules::ExtLayers::one(&idx),
            url,
            "GET",
            "",
            proxy_core::RequestType::Document,
            &hyper::HeaderMap::new(),
            proxy_core::ext::DecisionCtx {
                popup,
                ..Default::default()
            },
        )
        .is_some_and(|d| d.block.is_some())
    };
    assert!(decide("https://pop.test/x", Some("https://page.test/")));
    assert!(
        !decide("https://pop.test/x", None),
        "clicked: no opener is noted"
    );
}
