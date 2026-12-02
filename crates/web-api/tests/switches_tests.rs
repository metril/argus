//! Per-site switches API (`/my-rules/...`): `rules:site` flips one site's switch and nothing
//! else, the whole text needs `rules:read` / `rules:write`, profile-restricted tokens stay inside
//! their profiles, hosts are validated and normalised, imports are bounded and every write is
//! audited.

mod common;

use axum::http::StatusCode;
use common::TestContext;
use serde_json::{json, Value};

const S: &str = "/api/v1/my-rules/switches/site";
const T: &str = "/api/v1/my-rules/text";
const SET: &str = "/api/v1/my-rules/settings";

async fn token(sess: &common::Sess, scopes: &[&str], profiles: Option<&[&str]>) -> String {
    let mut body = json!({"name": "t", "scopes": scopes});
    if let Some(p) = profiles {
        body["profiles"] = json!(p);
    }
    let resp = sess.post("/api/v1/tokens").json(&body).await;
    resp.assert_status(StatusCode::CREATED);
    resp.json::<Value>()["secret"].as_str().unwrap().to_string()
}

fn state(v: &Value, switch: &str) -> Value {
    v["switches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["switch"] == switch)
        .unwrap_or_else(|| panic!("{switch} in {v}"))
        .clone()
}

#[tokio::test]
async fn site_switch_with_rules_site_only() {
    let ctx = TestContext::new().await.unwrap();
    let admin = ctx.admin().await;
    let t = token(&admin, &["rules:site"], None).await;
    let url = format!("{S}/www.example.com");
    // a fresh site: six switches, all off, nothing sets them
    let r = ctx.bearer("GET", &url, &t).await;
    r.assert_status_ok();
    let v: Value = r.json();
    assert_eq!(v["site"], "www.example.com");
    assert_eq!(v["switches"].as_array().unwrap().len(), 6);
    assert_eq!(state(&v, "no-scripting")["on"], false);
    assert!(state(&v, "no-scripting").get("source").is_none());

    let r = ctx
        .bearer("PUT", &format!("{url}/no-scripting"), &t)
        .json(&json!({"on": true}))
        .await;
    r.assert_status_ok();
    let v: Value = r.json();
    let st = state(&v, "no-scripting");
    assert_eq!(
        (
            st["on"].clone(),
            st["explicit"].clone(),
            st["source"].clone()
        ),
        (json!(true), json!(true), json!("www.example.com"))
    );
    // a child inherits and says from where
    let v: Value = ctx
        .bearer("GET", &format!("{S}/a.www.example.com"), &t)
        .await
        .json();
    let st = state(&v, "no-scripting");
    assert_eq!(
        (st["on"].clone(), st["source"].clone()),
        (json!(true), json!("www.example.com"))
    );
    assert!(st.get("explicit").is_none());
    // clearing it
    let v: Value = ctx
        .bearer("DELETE", &format!("{url}/no-scripting"), &t)
        .await
        .json();
    assert_eq!(state(&v, "no-scripting")["on"], false);

    // nothing else: not the text, not the settings, not another route of the rules
    for (m, p) in [
        ("GET", T),
        ("PUT", T),
        ("GET", SET),
        ("PUT", SET),
        ("GET", "/api/v1/rules/custom"),
    ] {
        let r = ctx
            .bearer(m, p, &t)
            .json(&json!({"text": "", "large_media_kib": 1}))
            .await;
        assert_eq!(r.status_code(), StatusCode::FORBIDDEN, "{m} {p}");
    }
    // a read-only token reads a site, and cannot flip it
    let ro = token(&admin, &["rules:read"], None).await;
    ctx.bearer("GET", &url, &ro).await.assert_status_ok();
    ctx.bearer("PUT", &format!("{url}/no-popups"), &ro)
        .json(&json!({"on": true}))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    ctx.bearer("DELETE", &format!("{url}/no-popups"), &ro)
        .await
        .assert_status(StatusCode::FORBIDDEN);

    // the flips are audited with the route, the site, the token and the scope
    let log: Value = admin.get("/api/v1/audit?limit=100").await.json();
    let put = log["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| {
            e["method"] == "PUT"
                && e["route"] == "/api/v1/my-rules/switches/site/{host}/{switch}"
                && e["status"] == 200
        })
        .unwrap_or_else(|| panic!("no audit entry for the flip: {log}"));
    assert_eq!(put["actor_type"], "token");
    // the audit says what changed: site, switch and the new state
    assert_eq!(put["target"], "www.example.com no-scripting=on");
    assert!(
        put["scope"].as_str().unwrap().contains("rules:site"),
        "{put}"
    );
    assert!(log["items"].as_array().unwrap().iter().any(|e| {
        e["method"] == "DELETE"
            && e["route"] == "/api/v1/my-rules/switches/site/{host}/{switch}"
            && e["target"] == "www.example.com no-scripting=inherit"
    }));
}

#[tokio::test]
async fn rules_site_cannot_put_text() {
    let ctx = TestContext::new().await.unwrap();
    let admin = ctx.admin().await;
    let t = token(&admin, &["rules:site"], None).await;
    let r = ctx
        .bearer("PUT", T, &t)
        .json(&json!({"text": "no-popups: * true", "mode": "replace"}))
        .await;
    r.assert_status(StatusCode::FORBIDDEN);
    let g: Value = admin.get(T).await.json();
    assert_eq!(g["text"], "");
    // the admin can; the text is uBO's, sorted
    let r = admin
        .put(T)
        .json(&json!({"text": "no-scripting: b.test true\nno-popups: a.test true\n", "mode": "replace"}))
        .await;
    r.assert_status_ok();
    let g: Value = admin.get(T).await.json();
    assert_eq!(
        g["text"],
        "no-popups: a.test true\nno-scripting: b.test true\n"
    );
}

#[tokio::test]
async fn profile_restricted_token_scoped() {
    let ctx = TestContext::new().await.unwrap();
    let admin = ctx.admin().await;
    let mk = |n: &'static str| {
        let admin = &admin;
        async move {
            let r = admin
                .post("/api/v1/profiles")
                .json(&json!({"name": n}))
                .await;
            r.json::<Value>()["id"].as_str().unwrap().to_string()
        }
    };
    let (p1, p2) = (mk("One").await, mk("Two").await);
    let t = token(
        &admin,
        &["rules:site", "rules:read", "rules:write"],
        Some(&[p1.as_str()]),
    )
    .await;
    let flip = |profile: Option<&str>| {
        let url = match profile {
            Some(p) => format!("{S}/example.com/no-popups?profile={p}"),
            None => format!("{S}/example.com/no-popups"),
        };
        ctx.bearer("PUT", &url, &t).json(&json!({"on": true}))
    };
    flip(Some(&p1)).await.assert_status_ok();
    for other in [Some(p2.as_str()), Some("0"), None] {
        flip(other).await.assert_status(StatusCode::FORBIDDEN);
    }
    // reading and importing are fenced the same way
    for other in [p2.as_str(), "0"] {
        for (m, path) in [
            ("GET", T),
            ("GET", SET),
            ("GET", &format!("{S}/example.com")),
        ] {
            ctx.bearer(m, &format!("{path}?profile={other}"), &t)
                .await
                .assert_status(StatusCode::FORBIDDEN);
        }
        ctx.bearer("PUT", &format!("{T}?profile={other}"), &t)
            .json(&json!({"text": "no-popups: x.test true"}))
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }
    // the switches of the three profiles are separate
    let own: Value = ctx
        .bearer("GET", &format!("{T}?profile={p1}"), &t)
        .await
        .json();
    assert_eq!(own["text"], "no-popups: example.com true\n");
    assert_eq!(admin.get(T).await.json::<Value>()["text"], "");
    assert_eq!(
        admin
            .get(&format!("{T}?profile={p2}"))
            .await
            .json::<Value>()["text"],
        ""
    );
    // an unknown profile is 404
    admin
        .get(&format!("{T}?profile=424242"))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    // deleting the profile drops its switches
    admin
        .delete(&format!("/api/v1/profiles/{p1}"))
        .await
        .assert_status_ok();
    ctx.bearer("GET", &format!("{T}?profile={p1}"), &t)
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn invalid_host_400() {
    let ctx = TestContext::new().await.unwrap();
    let admin = ctx.admin().await;
    let long = format!("{}.com", "a".repeat(260));
    for bad in [
        "example.com:8080",
        "a%2Fb.com",
        "a%20b.com",
        "*.example.com",
        "behind-the-scene",
        "user%40example.com",
        "%5B%3A%3A1%5D",
        "a..b",
        "ex%25ample.com",
        long.as_str(),
    ] {
        for r in [
            admin
                .put(&format!("{S}/{bad}/no-popups"))
                .json(&json!({"on": true}))
                .await,
            admin.get(&format!("{S}/{bad}")).await,
            admin.delete(&format!("{S}/{bad}/no-popups")).await,
        ] {
            assert_eq!(
                r.status_code(),
                StatusCode::BAD_REQUEST,
                "{bad}: {}",
                r.text()
            );
        }
    }
    // unknown switch names are not accepted
    for m in ["PUT", "DELETE"] {
        let r = ctx
            .bearer(m, &format!("{S}/example.com/no-strict-blocking"), "x")
            .json(&json!({"on": true}))
            .await;
        assert_ne!(r.status_code(), StatusCode::OK, "{m}");
    }
    admin
        .delete(&format!("{S}/example.com/nope"))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    // nothing was stored
    assert_eq!(admin.get(T).await.json::<Value>()["text"], "");
    // hosts come back normalised: lowercase, IDN as punycode, `*` for every site
    let v: Value = admin
        .put(&format!("{S}/B%C3%9CCHER.Example./no-popups"))
        .json(&json!({"on": true}))
        .await
        .json();
    assert_eq!(v["site"], "xn--bcher-kva.example");
    let v: Value = admin
        .put(&format!("{S}/*/no-csp-reports"))
        .json(&json!({"on": true}))
        .await
        .json();
    assert_eq!(v["site"], "*");
    assert_eq!(
        admin.get(T).await.json::<Value>()["text"],
        "no-csp-reports: * true\nno-popups: xn--bcher-kva.example true\n"
    );
    // large-media threshold bounds
    admin
        .put(SET)
        .json(&json!({"large_media_kib": 4_000_000_000u64}))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    admin
        .put(SET)
        .json(&json!({"large_media_kib": 2_000_000u32}))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    admin
        .put(SET)
        .json(&json!({"large_media_kib": 0}))
        .await
        .assert_status_ok();
    assert_eq!(admin.get(SET).await.json::<Value>()["large_media_kib"], 0);
}

#[tokio::test]
async fn import_reports_skipped() {
    let ctx = TestContext::new().await.unwrap();
    let admin = ctx.admin().await;
    assert_eq!(admin.get(SET).await.json::<Value>()["large_media_kib"], 50);
    let text = "behind-the-scene * * noop\n\
                no-large-media: behind-the-scene false\n\
                no-csp-reports: * true\n\
                * * 3p-script block\n\
                example.com * * allow\n\
                no-strict-blocking: example.com true\n\
                no-popups: bad/host true\n\
                no-popups: ok.test true\n";
    let r = admin.put(T).json(&json!({"text": text})).await;
    r.assert_status_ok();
    let v: Value = r.json();
    assert_eq!(v["applied"], 6);
    assert_eq!(v["skipped_count"], 2);
    let skipped = v["skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 2);
    assert_eq!(skipped[0]["line"], 6);
    assert!(skipped[0]["reason"]
        .as_str()
        .unwrap()
        .contains("no-strict-blocking"));
    assert!(skipped[1]["reason"].as_str().unwrap().contains("host"));
    // `behind-the-scene` is kept and exported; the dynamic rules follow the switches
    let g: Value = admin.get(T).await.json();
    assert_eq!(
        g["text"],
        "no-csp-reports: * true\nno-large-media: behind-the-scene false\nno-popups: ok.test true\n\
         * * 3p-script block\nbehind-the-scene * * noop\nexample.com * * allow\n"
    );
    // merge keeps, replace replaces
    admin
        .put(T)
        .json(&json!({"text": "no-scripting: m.test true", "mode": "merge"}))
        .await
        .assert_status_ok();
    assert_eq!(
        admin.get(T).await.json::<Value>()["text"]
            .as_str()
            .unwrap()
            .lines()
            .count(),
        7
    );
    // a switch-only replace (no scope, as an older client sends) keeps the dynamic rules
    admin
        .put(T)
        .json(&json!({"text": "no-scripting: s.test true", "mode": "replace"}))
        .await
        .assert_status_ok();
    let t = admin.get(T).await.json::<Value>()["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        t.contains("no-scripting: s.test true") && t.contains("* * 3p-script block"),
        "{t}"
    );
    // the whole-text replace replaces both
    admin
        .put(T)
        .json(&json!({"text": "no-scripting: r.test true", "mode": "replace", "scope": "all"}))
        .await
        .assert_status_ok();
    assert_eq!(
        admin.get(T).await.json::<Value>()["text"],
        "no-scripting: r.test true\n"
    );

    // bounded: over 256 KiB of text, and over the body limit, are 413
    let big = "no-popups: a.test true\n".repeat(20_000);
    admin
        .put(T)
        .json(&json!({"text": big}))
        .await
        .assert_status(StatusCode::PAYLOAD_TOO_LARGE);
    let huge = "x".repeat(3 * 1024 * 1024);
    admin
        .put(T)
        .json(&json!({"text": huge}))
        .await
        .assert_status(StatusCode::PAYLOAD_TOO_LARGE);
    // too many sites
    let many: String = (0..4100)
        .map(|i| format!("no-popups: h{i}.test true\n"))
        .collect();
    let r = admin
        .put(T)
        .json(&json!({"text": many, "mode": "replace", "scope": "all"}))
        .await;
    r.assert_status_ok();
    let v: Value = r.json();
    assert_eq!(v["applied"], 4096);
    assert_eq!(v["skipped_count"], 4);
    // nothing of the refused imports was stored
    assert_eq!(
        admin.get(T).await.json::<Value>()["text"]
            .as_str()
            .unwrap()
            .lines()
            .count(),
        4096
    );

    // the imports are audited
    let log: Value = admin.get("/api/v1/audit?limit=100").await.json();
    assert!(log["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["method"] == "PUT"
            && e["route"] == "/api/v1/my-rules/text"
            && e["status"] == 200));
}

/// A token with `rules:site` only may set or clear a switch for a real site, never for `*`, a
/// public suffix or an IPv4 prefix; `rules:write` keeps uBO's full freedom.
#[tokio::test]
async fn rules_site_may_only_change_a_real_site() {
    let ctx = TestContext::new().await.unwrap();
    let admin = ctx.admin().await;
    let site = token(&admin, &["rules:site"], None).await;
    let write = token(&admin, &["rules:write"], None).await;
    let put = |host: &str, t: &str| {
        ctx.bearer("PUT", &format!("{S}/{host}/no-scripting"), t)
            .json(&json!({"on": true}))
    };
    // refused: every site, TLDs, public suffixes, IPv4 prefixes
    for wide in [
        "*",
        "com",
        "co.uk",
        "herokuapp.com",
        "COM",
        "1",
        "192.168",
        "10.1.2",
        "lan",
        "intranet",
        "internal",
        "github.io",
    ] {
        let r = put(wide, &site).await;
        assert_eq!(
            r.status_code(),
            StatusCode::FORBIDDEN,
            "PUT {wide}: {}",
            r.text()
        );
        let r = ctx
            .bearer("DELETE", &format!("{S}/{wide}/no-scripting"), &site)
            .await;
        assert_eq!(r.status_code(), StatusCode::FORBIDDEN, "DELETE {wide}");
    }
    assert_eq!(admin.get(T).await.json::<Value>()["text"], "");
    // allowed: full host names at any depth, a name no list knows, a full IPv4 address
    for ok in [
        "example.com",
        "a.b.example.co.uk",
        "localhost",
        "foo.herokuapp.com",
        "192.168.1.5",
        "router.lan",
        "foo.internal",
        "user.github.io",
    ] {
        let r = put(ok, &site).await;
        assert_eq!(r.status_code(), StatusCode::OK, "PUT {ok}: {}", r.text());
        ctx.bearer("DELETE", &format!("{S}/{ok}/no-scripting"), &site)
            .await
            .assert_status_ok();
    }
    // a subdomain of a site is a site of its own, and clears like one
    put("example.com", &site).await.assert_status_ok();
    put("deep.sub.example.com", &site).await.assert_status_ok();
    assert_eq!(
        admin.get(T).await.json::<Value>()["text"],
        "no-scripting: deep.sub.example.com true\nno-scripting: example.com true\n"
    );
    // `rules:write` keeps the whole freedom: the default for every site, a suffix, a prefix
    for wide in ["*", "com", "192.168"] {
        let r = put(wide, &write).await;
        assert_eq!(r.status_code(), StatusCode::OK, "PUT {wide}: {}", r.text());
        ctx.bearer("DELETE", &format!("{S}/{wide}/no-scripting"), &write)
            .await
            .assert_status_ok();
    }
}

/// `no-popups` says when it cannot do anything: Settings > Close pop-ups is off.
#[tokio::test]
async fn no_popups_reports_when_it_is_inert() {
    let ctx = TestContext::new().await.unwrap();
    let admin = ctx.admin().await;
    let v: Value = admin.get(&format!("{S}/a.test")).await.json();
    assert!(state(&v, "no-popups").get("inert").is_none(), "{v}");
    let etag = admin
        .get("/api/v1/config")
        .await
        .header("etag")
        .to_str()
        .unwrap()
        .to_string();
    let r = admin
        .put("/api/v1/config")
        .add_header("if-match", etag)
        .json(&json!({"close_popups": false}))
        .await;
    r.assert_status_ok();
    let v: Value = admin.get(&format!("{S}/a.test")).await.json();
    let reason = state(&v, "no-popups")["inert"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(reason.contains("Close pop-ups"), "{reason}");
    assert!(state(&v, "no-scripting").get("inert").is_none());
}

const TABLE: &str = "/api/v1/my-rules/switches";

/// The list endpoint: sorted (`*`, then host, then uBO's switch order), per profile, `rules:read`
/// only, empty for a profile with no table, and the reserved scope is not listed.
#[tokio::test]
async fn list_endpoint_sorted_scoped_and_empty() {
    let ctx = TestContext::new().await.unwrap();
    let admin = ctx.admin().await;
    // a profile that never had a switch: an empty table, not an error
    let p1 = admin
        .post("/api/v1/profiles")
        .json(&json!({"name": "One"}))
        .await
        .json::<Value>()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let v: Value = admin.get(&format!("{TABLE}?profile={p1}")).await.json();
    assert_eq!(v["entries"], json!([]));
    assert_eq!(v["large_media_kib"], 50);
    assert_eq!(v["max_sites"], 4096);

    let text = "no-scripting: b.test true\nno-popups: b.test false\nno-popups: * true\n\
                no-remote-fonts: a.test true\nno-popups: behind-the-scene false\n\
                no-scripting: 192.168 true\n";
    admin
        .put(&format!("{T}?profile={p1}"))
        .json(&json!({"text": text, "mode": "replace"}))
        .await
        .assert_status_ok();
    let v: Value = admin.get(&format!("{TABLE}?profile={p1}")).await.json();
    let got: Vec<(String, String, bool)> = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["host"].as_str().unwrap().into(),
                e["switch"].as_str().unwrap().into(),
                e["on"].as_bool().unwrap(),
            )
        })
        .collect();
    let want = [
        ("*", "no-popups", true),
        ("192.168", "no-scripting", true),
        ("a.test", "no-remote-fonts", true),
        ("b.test", "no-popups", false),
        ("b.test", "no-scripting", true),
    ]
    .map(|(h, s, o)| (h.to_string(), s.to_string(), o));
    assert_eq!(got, want, "{v}");
    // the default profile is separate
    assert_eq!(admin.get(TABLE).await.json::<Value>()["entries"], json!([]));

    // the threshold travels with the table
    admin
        .put(&format!("{SET}?profile={p1}"))
        .json(&json!({"large_media_kib": 7}))
        .await
        .assert_status_ok();
    let v: Value = admin.get(&format!("{TABLE}?profile={p1}")).await.json();
    assert_eq!(v["large_media_kib"], 7);

    // scope: rules:read lists; rules:site alone does not; a token fenced to another profile gets 403
    let ro = token(&admin, &["rules:read"], None).await;
    ctx.bearer("GET", TABLE, &ro).await.assert_status_ok();
    let site = token(&admin, &["rules:site"], None).await;
    ctx.bearer("GET", TABLE, &site)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let fenced = token(&admin, &["rules:read"], Some(&[p1.as_str()])).await;
    ctx.bearer("GET", &format!("{TABLE}?profile={p1}"), &fenced)
        .await
        .assert_status_ok();
    ctx.bearer("GET", TABLE, &fenced)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    admin
        .get(&format!("{TABLE}?profile=424242"))
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

/// The dashboard writes `*` percent-encoded (`%2A`) in the path, as the other site paths are;
/// it names the same entry as a literal `*`, and shows up first in the list.
#[tokio::test]
async fn star_entry_in_the_path_may_be_percent_encoded() {
    let ctx = TestContext::new().await.unwrap();
    let admin = ctx.admin().await;
    admin
        .put(&format!("{S}/b.test/no-scripting"))
        .json(&json!({"on": true}))
        .await
        .assert_status_ok();
    let r = admin
        .put(&format!("{S}/%2A/no-popups"))
        .json(&json!({"on": true}))
        .await;
    r.assert_status_ok();
    assert_eq!(r.json::<Value>()["site"], "*");
    let v: Value = admin.get(TABLE).await.json();
    assert_eq!(
        v["entries"][0],
        json!({"host": "*", "switch": "no-popups", "on": true})
    );
    assert_eq!(v["entries"].as_array().unwrap().len(), 2);
    admin
        .delete(&format!("{S}/*/no-popups"))
        .await
        .assert_status_ok();
    let v: Value = admin.get(TABLE).await.json();
    assert_eq!(v["entries"].as_array().unwrap().len(), 1);
}
