use super::*;
use crate::db::Db;
use crate::switches::SwitchStore;

fn rules(text: &str) -> DynRules {
    let (r, rep) = DynRules::parse(text).unwrap();
    assert_eq!(rep.skipped_count, 0, "{:?}", rep.skipped);
    r
}

fn decide(text: &str, src: &str, url: &str, ty: &str) -> Option<String> {
    let t = rules(text).compile()?;
    let des = host_of(url);
    t.decide(src, url, des, ty).map(|h| h.rule())
}

const PAGE: &str = "example.com";

#[test]
fn dyn_specific_dst_beats_type() {
    // a rule for the destination host outranks a type rule of the same source
    let r = "example.com * 3p-script block\nexample.com cdn.test * allow\n";
    assert_eq!(
        decide(r, PAGE, "https://cdn.test/a.js", "script").unwrap(),
        "example.com cdn.test * allow"
    );
    assert_eq!(
        decide(r, PAGE, "https://other.test/a.js", "script").unwrap(),
        "example.com * 3p-script block"
    );
    // a parent of the destination counts too
    assert_eq!(
        decide(r, PAGE, "https://x.cdn.test/a.js", "script").unwrap(),
        "example.com cdn.test * allow"
    );
}

#[test]
fn dyn_noop_stops_walk() {
    // a noop for the narrower destination ends the walk: the `* *` block is never reached
    let r = "* * * block\nexample.com cdn.test * noop\n";
    assert_eq!(
        decide(r, PAGE, "https://cdn.test/a.js", "script").unwrap(),
        "example.com cdn.test * noop"
    );
    assert_eq!(
        decide(r, PAGE, "https://other.test/a.js", "script").unwrap(),
        "* * * block"
    );
    // the same for a noop on a more specific source
    let r = "* * * block\nexample.com * * noop\n";
    assert_eq!(
        decide(r, PAGE, "https://other.test/", "image").unwrap(),
        "example.com * * noop"
    );
}

#[test]
fn dyn_src_parent_inherits() {
    let r = "example.com * 3p block\n";
    for src in ["example.com", "www.example.com", "a.b.example.com"] {
        assert_eq!(
            decide(r, src, "https://t.test/x", "xhr").unwrap(),
            "example.com * 3p block",
            "{src}"
        );
    }
    assert!(decide(r, "other.com", "https://t.test/x", "xhr").is_none());
    // the more specific source wins over its parent and over `*`
    let r = "* * 3p block\nexample.com * 3p allow\nwww.example.com * 3p noop\n";
    assert_eq!(
        decide(r, "www.example.com", "https://t.test/", "xhr").unwrap(),
        "www.example.com * 3p noop"
    );
    assert_eq!(
        decide(r, "m.example.com", "https://t.test/", "xhr").unwrap(),
        "example.com * 3p allow"
    );
    assert_eq!(
        decide(r, "foo.org", "https://t.test/", "xhr").unwrap(),
        "* * 3p block"
    );
}

#[test]
fn dyn_3p_script_vs_3p() {
    // 3p-script is narrower than 3p for a script; a 3p rule covers every other type
    let r = "* * 3p block\n* * 3p-script allow\n";
    assert_eq!(
        decide(r, PAGE, "https://t.test/a.js", "script").unwrap(),
        "* * 3p-script allow"
    );
    assert_eq!(
        decide(r, PAGE, "https://t.test/a.png", "image").unwrap(),
        "* * 3p block"
    );
    // first-party requests are not 3p
    assert!(decide(r, PAGE, "https://cdn.example.com/a.js", "script").is_none());
    assert!(decide(r, PAGE, "https://example.com/a.png", "image").is_none());
}

#[test]
fn dyn_1p_script() {
    let r = "* * 1p-script block\n";
    assert_eq!(
        decide(r, PAGE, "https://static.example.com/a.js", "script").unwrap(),
        "* * 1p-script block"
    );
    // third-party scripts and first-party non-scripts are untouched
    assert!(decide(r, PAGE, "https://t.test/a.js", "script").is_none());
    assert!(decide(r, PAGE, "https://example.com/a.png", "image").is_none());
}

#[test]
fn dyn_3p_frame() {
    let r = "* * 3p-frame block\n";
    for ty in ["sub_frame", "object"] {
        assert_eq!(
            decide(r, PAGE, "https://t.test/f", ty).unwrap(),
            "* * 3p-frame block",
            "{ty}"
        );
    }
    assert!(decide(r, PAGE, "https://t.test/f", "script").is_none());
    assert!(decide(r, PAGE, "https://example.com/f", "sub_frame").is_none());
    // 3p-frame falls back to the 3p cell when the type itself is asked for
    let r = "* * 3p allow\n";
    assert_eq!(
        decide(r, PAGE, "https://t.test/f", "sub_frame").unwrap(),
        "* * 3p allow"
    );
}

#[test]
fn dyn_image_type() {
    let r = "example.com * image block\n";
    assert_eq!(
        decide(r, PAGE, "https://example.com/a.png", "image").unwrap(),
        "example.com * image block"
    );
    assert_eq!(
        decide(r, PAGE, "https://t.test/a.png", "image").unwrap(),
        "example.com * image block"
    );
    assert!(decide(r, PAGE, "https://t.test/a.css", "stylesheet").is_none());
    assert!(decide(r, "other.com", "https://t.test/a.png", "image").is_none());
}

#[test]
fn dyn_global_star_row() {
    // `* * *` is the last resort for every type, the page's own requests included
    let r = "* * * block\nexample.com * * allow\n";
    assert_eq!(
        decide(r, "news.org", "https://example.com/a", "xhr").unwrap(),
        "* * * block"
    );
    assert_eq!(
        decide(r, PAGE, "https://t.test/a", "xhr").unwrap(),
        "example.com * * allow"
    );
    assert!(decide("", PAGE, "https://t.test/a", "xhr").is_none());
}

#[test]
fn inline_script_cell() {
    let r = "example.com * inline-script block\n";
    let t = rules(r).compile().unwrap();
    let h = t.evaluate(PAGE, PAGE, "inline-script").unwrap();
    assert_eq!(h.action, Action::Block);
    assert_eq!(h.rule(), "example.com * inline-script block");
    assert!(t
        .evaluate("other.com", "other.com", "inline-script")
        .is_none());
}

#[test]
fn text_validation_matches_ubo() {
    let (r, rep) = DynRules::parse(
        "example.com ads.test script block\n\
         example.com * bogus block\n\
         example.com * script frob\n\
         Example.com * * block\n\
         bücher.example * * block\n\
         example.com * *\n\
         # comment\n\
         example.com * * block extra\n",
    )
    .unwrap();
    assert_eq!(rep.skipped_count, 5);
    assert_eq!(r.len(), 2);
    assert_eq!(
        r.to_text(),
        "example.com * * block\nxn--bcher-kva.example * * block\n"
    );
}

#[test]
fn text_roundtrip_hosts_and_urls() {
    let text = "* * 3p block\n* * 3p-script allow\nexample.com * * noop\n\
                example.com cdn.test * allow\n\
                example.com https://a.test/x * allow\n\
                * https://a.test/ script block\n";
    let r = rules(text);
    assert_eq!(r.len(), 6);
    assert_eq!(rules(&r.to_text()), r);
    // a URL rule line needs a scheme and four parts; a bad type is refused
    let (_, rep) = DynRules::parse(
        "a.test /path * block\na.test https://x.test/ main_frame block\n\
         a.test https://x.test/ Script block\na.test https://x.test/ * block extra\n",
    )
    .unwrap();
    assert_eq!(rep.skipped_count, 4);
}

#[test]
fn url_rule_longest_prefix() {
    let r = "example.com https://a.test/ * block\n\
             example.com https://a.test/lib/ * allow\n\
             example.com https://a.test/lib/x.js * noop\n";
    assert_eq!(
        decide(r, PAGE, "https://a.test/lib/x.js?v=1", "script").unwrap(),
        "example.com https://a.test/lib/x.js * noop"
    );
    assert_eq!(
        decide(r, PAGE, "https://a.test/lib/y.js", "script").unwrap(),
        "example.com https://a.test/lib/ * allow"
    );
    assert_eq!(
        decide(r, PAGE, "https://a.test/other", "script").unwrap(),
        "example.com https://a.test/ * block"
    );
    assert!(decide(r, PAGE, "https://b.test/other", "script").is_none());
    // the exact type beats `*` under the same source; a parent source is the next to be asked
    let r = "example.com https://a.test/ script allow\nexample.com https://a.test/ * block\n\
             * https://a.test/ * block\n";
    assert_eq!(
        decide(r, "www.example.com", "https://a.test/x", "script").unwrap(),
        "example.com https://a.test/ script allow"
    );
    assert_eq!(
        decide(r, "www.example.com", "https://a.test/x", "image").unwrap(),
        "example.com https://a.test/ * block"
    );
    assert_eq!(
        decide(r, "news.org", "https://a.test/x", "image").unwrap(),
        "* https://a.test/ * block"
    );
}

#[test]
fn url_rule_before_host_rule() {
    // the URL rule decides even when it is a noop; the host rule is never asked
    let r = "* * * block\nexample.com https://ok.test/ * noop\n";
    assert_eq!(
        decide(r, PAGE, "https://ok.test/a", "script").unwrap(),
        "example.com https://ok.test/ * noop"
    );
    // without a URL hit the host matrix decides
    assert_eq!(
        decide(r, PAGE, "https://bad.test/a", "script").unwrap(),
        "* * * block"
    );
    // an allow URL rule beats a destination block
    let r = "example.com ads.test * block\nexample.com https://ads.test/ok/ * allow\n";
    assert_eq!(
        decide(r, PAGE, "https://ads.test/ok/a.js", "script").unwrap(),
        "example.com https://ads.test/ok/ * allow"
    );
    assert_eq!(
        decide(r, PAGE, "https://ads.test/bad.js", "script").unwrap(),
        "example.com ads.test * block"
    );
}

#[test]
fn behind_the_scene_applies_without_page() {
    let r = "behind-the-scene * * block\nbehind-the-scene updates.test * allow\n";
    assert_eq!(
        decide(r, BEHIND_THE_SCENE, "https://x.test/", "xhr").unwrap(),
        "behind-the-scene * * block"
    );
    assert_eq!(
        decide(r, BEHIND_THE_SCENE, "https://updates.test/", "xhr").unwrap(),
        "behind-the-scene updates.test * allow"
    );
    // a real page is not behind the scene
    assert!(decide(r, PAGE, "https://x.test/", "xhr").is_none());
}

#[test]
fn ipv4_sources_broaden_by_octet() {
    let r = "192.168 * * block\n";
    assert_eq!(
        decide(r, "192.168.1.5", "https://t.test/", "xhr").unwrap(),
        "192.168 * * block"
    );
    assert!(decide(r, "10.1.1.1", "https://t.test/", "xhr").is_none());
}

#[test]
fn party_is_by_registrable_domain() {
    assert!(!is_third_party("www.example.com", "cdn.example.com"));
    assert!(!is_third_party("example.com", "example.com"));
    assert!(is_third_party("example.com", "anotherexample.com"));
    assert!(is_third_party("example.com", "other.test"));
    assert!(is_third_party("a.example.co.uk", "b.other.co.uk"));
    assert!(!is_third_party("a.example.co.uk", "b.example.co.uk"));
    assert!(!is_third_party("*", "x.test") && !is_third_party("", "x.test"));
    assert!(is_third_party("127.0.0.1", "10.0.0.1"));
}

#[test]
fn host_of_urls() {
    assert_eq!(host_of("https://User@Ex.com:8443/a?b#c"), "Ex.com");
    assert_eq!(host_of("wss://a.test"), "a.test");
    assert_eq!(host_of("https://[::1]:80/x"), "[::1]");
    assert_eq!(host_of("https://a.test./x"), "a.test");
}

fn store() -> (tempfile::TempDir, Arc<Db>, SwitchStore) {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let s = SwitchStore::open(&db);
    (dir, db, s)
}

#[test]
fn empty_profile_zero_cost() {
    let (_d, _db, s) = store();
    let cell = s.cell(0);
    assert!(cell.dynamic().is_none());
    assert!(cell.load().is_none());
    // editing then clearing goes back to no table at all
    s.dynamic_edit(0, |r| {
        r.set_cell("example.com", "*", "3p", Some(Action::Block));
        Ok(())
    })
    .unwrap();
    assert!(cell.dynamic().is_some());
    s.dynamic_edit(0, |r| {
        r.set_cell("example.com", "*", "3p", None);
        Ok(())
    })
    .unwrap();
    assert!(cell.dynamic().is_none());
}

#[test]
fn session_vs_permanent_commit_revert() {
    let (dir, db, s) = store();
    let cell = s.cell(0);
    s.dynamic_edit(0, |r| {
        r.set_cell("example.com", "*", "3p", Some(Action::Block));
        Ok(())
    })
    .unwrap();
    // live at once, not stored
    let l = s.dynamic(0).unwrap();
    assert!(l.dirty() && l.permanent.is_empty() && l.session.len() == 1);
    assert!(cell
        .dynamic()
        .as_ref()
        .unwrap()
        .evaluate("example.com", "t.test", "image")
        .is_some());
    drop(s);
    let s2 = SwitchStore::open(&db);
    assert!(
        s2.cell(0).dynamic().is_none(),
        "uncommitted rules do not survive a restart"
    );

    s2.dynamic_edit(0, |r| {
        r.set_cell("example.com", "*", "3p", Some(Action::Block));
        Ok(())
    })
    .unwrap();
    s2.dynamic_commit(0).unwrap();
    assert!(!s2.dynamic(0).unwrap().dirty());
    drop(s2);
    let s3 = SwitchStore::open(&db);
    assert!(s3.cell(0).dynamic().is_some(), "committed rules survive");
    // revert drops a session edit
    s3.dynamic_edit(0, |r| {
        r.set_cell("example.com", "*", "3p", Some(Action::Allow));
        r.set_cell("*", "ads.test", "*", Some(Action::Block));
        Ok(())
    })
    .unwrap();
    assert_eq!(s3.dynamic(0).unwrap().session.len(), 2);
    s3.dynamic_revert(0).unwrap();
    let l = s3.dynamic(0).unwrap();
    assert!(!l.dirty());
    assert_eq!(
        l.session.cell("example.com", "*", "3p"),
        Some(Action::Block)
    );
    assert!(s3
        .cell(0)
        .dynamic()
        .as_ref()
        .unwrap()
        .evaluate("x.com", "ads.test", "image")
        .is_none());
    drop(dir);
}

#[test]
fn permanent_set_and_import_modes() {
    let (_d, _db, s) = store();
    s.dynamic_set_permanent(0, rules("* * 3p block\n")).unwrap();
    let l = s.dynamic(0).unwrap();
    assert!(!l.dirty());
    // merge keeps what is there and uncommitted edits
    s.dynamic_edit(0, |r| {
        r.set_cell("a.com", "*", "image", Some(Action::Block));
        Ok(())
    })
    .unwrap();
    s.dynamic_import(0, &rules("b.com * * allow\n"), ImportMode::Merge)
        .unwrap();
    let l = s.dynamic(0).unwrap();
    assert_eq!(l.permanent.len(), 2);
    assert_eq!(l.session.len(), 3);
    s.dynamic_import(0, &rules("c.com * * noop\n"), ImportMode::Replace)
        .unwrap();
    let l = s.dynamic(0).unwrap();
    assert_eq!((l.permanent.len(), l.session.len()), (1, 1));
    assert_eq!(s.export_text(0).unwrap(), "c.com * * noop\n");
}

#[test]
fn deleting_a_profile_removes_its_rules() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(dir.path()).unwrap();
    let ps = crate::profile_store::ProfileStore::open(&db).unwrap();
    let p = ps
        .put(crate::profile_store::ProfileRecord {
            id: 0,
            name: "dyn".into(),
            description: String::new(),
            lists: vec![],
            rules: String::new(),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        })
        .unwrap();
    ps.switches()
        .dynamic_set_permanent(p.id, rules("* * 3p block\n"))
        .unwrap();
    assert!(ps.switches().cell(p.id).dynamic().is_some());
    ps.delete(p.id).unwrap();
    assert!(ps.switches().dynamic(p.id).unwrap().permanent.is_empty());
    assert!(ps.switches().cell(p.id).dynamic().is_none());
}

#[test]
fn grid_rules_migrated_once() {
    let (_d, _db, s) = store();
    let custom = "||ads.test^$domain=example.com\n@@||cdn.test^$domain=example.com\n\
                  ||keep.test^\n||two.test^$domain=a.com|b.com\n||x.test^$script,domain=a.com\n! c\n";
    let (kept, grid) = split_grid_rules(custom);
    assert_eq!(
        kept,
        "||keep.test^\n||two.test^$domain=a.com|b.com\n||x.test^$script,domain=a.com\n! c\n"
    );
    assert_eq!(
        grid,
        vec![
            (
                "example.com".to_string(),
                "ads.test".to_string(),
                Action::Block
            ),
            (
                "example.com".to_string(),
                "cdn.test".to_string(),
                Action::Allow
            ),
        ]
    );
    let moved = s.migrate_grid_rules(0, custom).unwrap();
    assert_eq!(moved.as_deref(), Some(kept.as_str()));
    let l = s.dynamic(0).unwrap();
    assert!(!l.dirty());
    assert_eq!(
        l.permanent.cell("example.com", "ads.test", "*"),
        Some(Action::Block)
    );
    assert_eq!(
        l.permanent.cell("example.com", "cdn.test", "*"),
        Some(Action::Allow)
    );
    // the second run does nothing, even when such a rule is typed again
    assert!(s.migrate_grid_rules(0, custom).unwrap().is_none());
}
