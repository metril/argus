//! The `no-popups` switch in the pop-up check (`judge_popup`): closes a pop-up with no rule, never
//! a pop-under, ahead of any exception, and nothing while Argus is off for the site or
//! `proxy.close_popups` is off. The request-path switches are covered end to end in
//! `crates/e2e/tests/switches_e2e.rs`.

use common::db::Db;
use common::switches::{Switch, SwitchStore};
use filter_engine::pipeline::{build_set, ListInput};
use proxy_core::ext::PopKind;
use proxy_core::ext_bridge::{PopCheck, PopNav};
use proxy_core::filtering::ProxyContext;
use proxy_core::request_ctx::{default_profile_slot, ProfileSlot};
use std::sync::Arc;

fn engine(rules: &str) -> Arc<filter_engine::SharedEngine> {
    let built = build_set(&[ListInput {
        id: "\0custom".into(),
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

/// A context whose default profile has `no-popups` on for `page.test`.
fn setup(
    rules: &str,
) -> (
    tempfile::TempDir,
    Arc<ProxyContext>,
    ProfileSlot,
    SwitchStore,
) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let store = SwitchStore::open(&db);
    store
        .set_site(0, "page.test", Switch::Popups, Some(true))
        .unwrap();
    let e = engine(rules);
    let slot = default_profile_slot(e.clone());
    let cell = store.cell(0);
    slot.store(Arc::new(
        slot.load().with(|p| p.switches = Some(cell.clone())),
    ));
    (dir, Arc::new(ProxyContext::new(e, true)), slot, store)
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

fn popunder(target: &str, opener: &str, was: &str) -> PopCheck {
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

#[test]
fn no_popups_closes_without_rule() {
    let (_d, ctx, slot, _s) = setup("||unrelated.test^\n");
    let j = ctx.judge_popup(
        Some(&slot),
        &popup("https://fine.test/", "https://page.test/a"),
    );
    assert!(j.close);
    assert_eq!(j.rule.unwrap().0, "no-popups: page.test true");
    // a subdomain of the site inherits it
    let j = ctx.judge_popup(
        Some(&slot),
        &popup("https://fine.test/", "https://www.page.test/"),
    );
    assert_eq!(j.rule.unwrap().0, "no-popups: page.test true");
    // another site's pop-ups are not affected
    let j = ctx.judge_popup(
        Some(&slot),
        &popup("https://fine.test/", "https://other.test/"),
    );
    assert!(!j.close && j.rule.is_none());
}

#[test]
fn no_popups_ignores_popunder() {
    let (_d, ctx, slot, _s) = setup("||unrelated.test^\n");
    // the pop-under's opener is the `page.test` tab (its new URL), the new tab another site
    let j = ctx.judge_popup(
        Some(&slot),
        &popunder(
            "https://t.test/c",
            "https://page.test/x",
            "https://page.test/p",
        ),
    );
    assert!(
        !j.close && j.rule.is_none(),
        "uBO: no-popups is for pop-ups only"
    );
}

#[test]
fn no_popups_beats_popup_exception() {
    // an `@@$popup` exception, and an exception for the target, do not cancel the switch
    for rules in [
        "@@||fine.test^$popup\n",
        "@@||fine.test^\n",
        "||fine.test^$popup\n@@||fine.test^$popup,important\n",
    ] {
        let (_d, ctx, slot, _s) = setup(rules);
        let j = ctx.judge_popup(
            Some(&slot),
            &popup("https://fine.test/", "https://page.test/"),
        );
        assert!(j.close, "{rules}");
        assert_eq!(j.rule.unwrap().0, "no-popups: page.test true");
    }
}

#[test]
fn no_popups_inert_when_argus_off_for_site() {
    // Argus off for the opener's site, or for the new tab's site, outranks the switch
    for off in ["page.test", "fine.test"] {
        let (_d, ctx, slot, _s) = setup(&format!(
            "||adblock.invalid^\n@@||adblock.invalid^$domain={off}\n"
        ));
        let j = ctx.judge_popup(
            Some(&slot),
            &popup("https://fine.test/", "https://page.test/"),
        );
        assert!(!j.close && j.rule.is_none(), "off on {off}");
    }
    // F3 (uBO `popupMatch` checks the switch before any static filter and asks only
    // `isTrustedSite` first): a static `@@||x^$document` exception does not lift `no-popups`,
    // as it does not lift `no-scripting`
    for off in ["page.test", "fine.test"] {
        let (_d, ctx, slot, _s) = setup(&format!("@@||{off}^$document\n"));
        let j = ctx.judge_popup(
            Some(&slot),
            &popup("https://fine.test/", "https://page.test/"),
        );
        assert!(j.close, "$document on {off}");
        assert_eq!(j.rule.unwrap().0, "no-popups: page.test true");
    }
    // also with the engine itself off
    let (_d, ctx, slot, _s) = setup("");
    slot.load().engine.set_enabled(false);
    assert!(
        !ctx.judge_popup(
            Some(&slot),
            &popup("https://fine.test/", "https://page.test/")
        )
        .close
    );
}

#[test]
fn no_popups_obeys_close_popups_master() {
    let (_d, ctx, slot, _s) = setup("");
    let chk = popup("https://fine.test/", "https://page.test/");
    assert!(ctx.judge_popup(Some(&slot), &chk).close);
    ctx.set_close_popups(false);
    assert!(!ctx.judge_popup(Some(&slot), &chk).close);
    ctx.set_close_popups(true);
    // an unknown profile never closes either
    assert!(!ctx.judge_popup(None, &chk).close);
}

#[test]
fn no_popups_flip_is_live() {
    let (_d, ctx, slot, store) = setup("");
    let chk = popup("https://fine.test/", "https://page.test/");
    assert!(ctx.judge_popup(Some(&slot), &chk).close);
    store
        .set_site(0, "page.test", Switch::Popups, None)
        .unwrap();
    assert!(!ctx.judge_popup(Some(&slot), &chk).close);
    // an explicit `false` on the site beats `*`
    store.set_site(0, "*", Switch::Popups, Some(true)).unwrap();
    assert!(ctx.judge_popup(Some(&slot), &chk).close);
    store
        .set_site(0, "page.test", Switch::Popups, Some(false))
        .unwrap();
    assert!(!ctx.judge_popup(Some(&slot), &chk).close);
}
