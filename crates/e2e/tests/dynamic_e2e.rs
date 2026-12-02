//! uBO dynamic filtering through the real proxy and API: a session edit is live on the next
//! request, outranks static filtering, commits and reverts, and goes out with My rules.

use e2e::{e2e_test, was_blocked, MockResponse, TestApi, TestEnv};
use serde_json::{json, Value};

const PAGE: &str = "rw.test";

fn js(body: &str) -> MockResponse {
    MockResponse::ok(body).header("content-type", "application/javascript")
}

async fn put_rules(api: &TestApi, layer: &str, text: &str) -> Value {
    let r = api
        .put("/my-rules/dynamic")
        .json(&json!({"layer": layer, "text": text}))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    r.json::<Value>()
}

async fn script(
    env: &TestEnv,
    host: &str,
    path: &str,
) -> Result<reqwest::Response, reqwest::Error> {
    env.client()
        .request(reqwest::Method::GET, &env.origin.https_url(host, path))
        .header("sec-fetch-dest", "script")
        .header("referer", format!("https://{PAGE}/p"))
        .send()
        .await
}

e2e_test!(
    session_rules_are_live_and_beat_static_filtering,
    rules = ["||ads.test^$important", "@@||cdn.test^"],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/a.js", js("1"));
        assert!(was_blocked(&script(&env, "ads.test", "/a.js").await));
        assert!(!was_blocked(&script(&env, "cdn.test", "/a.js").await));
        // allow lifts a static block, $important included; block beats a static exception
        let r = put_rules(
            &api,
            "session",
            "rw.test ads.test * allow\nrw.test cdn.test * block\n",
        )
        .await;
        assert_eq!(r["applied"], 2);
        assert_eq!(r["rules"]["dirty"], true);
        assert!(!was_blocked(&script(&env, "ads.test", "/a.js").await));
        assert!(was_blocked(&script(&env, "cdn.test", "/a.js").await));
        // another page is not covered
        let other = env
            .client()
            .request(
                reqwest::Method::GET,
                &env.origin.https_url("cdn.test", "/a.js"),
            )
            .header("sec-fetch-dest", "script")
            .header("referer", "https://other.test/p")
            .send()
            .await;
        assert!(!was_blocked(&other));
        // the log names the rule
        let ev = env.proxy.engine.recent_requests(50);
        assert!(
            ev.iter()
                .any(|e| e.rule.as_deref() == Some("rw.test cdn.test * block")),
            "{ev:?}"
        );
        // revert: back to the static verdicts
        let r = api.post("/my-rules/dynamic/revert").await;
        assert_eq!(r.status_code(), 200, "{}", r.text());
        assert!(was_blocked(&script(&env, "ads.test", "/a.js").await));
        assert!(!was_blocked(&script(&env, "cdn.test", "/a.js").await));
    }
);

e2e_test!(
    noop_defers_and_url_rules_come_first,
    rules = ["||ads.test^"],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/a.js", js("1"));
        env.origin.route("/lib/b.js", js("2"));
        put_rules(
            &api,
            "session",
            &format!(
                "rw.test * 3p-script allow\nrw.test ads.test * noop\n\
             rw.test {} * block\nrw.test {} script allow\n",
                env.origin.https_url("ads.test", "/"),
                env.origin.https_url("ads.test", "/lib/")
            ),
        )
        .await;
        // the URL rule (longest prefix) decides before any host rule
        assert!(!was_blocked(&script(&env, "ads.test", "/lib/b.js").await));
        assert!(was_blocked(&script(&env, "ads.test", "/a.js").await));
        // a host with only the 3p-script allow
        assert!(!was_blocked(&script(&env, "cdn.test", "/a.js").await));
        // noop on the host: the URL rule is still asked first, and static decides when none hits
        put_rules(
            &api,
            "session",
            "rw.test * 3p-script allow\nrw.test ads.test * noop\n",
        )
        .await;
        assert!(was_blocked(&script(&env, "ads.test", "/a.js").await));
    }
);

e2e_test!(
    commit_makes_rules_permanent_and_my_rules_text_carries_them,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/a.js", js("1"));
        put_rules(&api, "session", "* * 3p-script block\n").await;
        let g = api.get("/my-rules/dynamic").await.json::<Value>();
        assert_eq!(g["permanent"], "");
        assert_eq!(g["session"], "* * 3p-script block\n");
        // not in My rules until committed
        let t = api.get("/my-rules/text").await.json::<Value>();
        assert_eq!(t["text"], "");
        let r = api.post("/my-rules/dynamic/commit").await;
        assert_eq!(r.status_code(), 200, "{}", r.text());
        assert_eq!(r.json::<Value>()["dirty"], false);
        let t = api.get("/my-rules/text").await.json::<Value>();
        assert_eq!(t["text"], "* * 3p-script block\n");
        assert!(was_blocked(&script(&env, "cdn.test", "/a.js").await));
        // one text carries the switches and the dynamic rules; import replaces both layers
        let imp = api
        .put("/my-rules/text")
        .json(&json!({"text": "no-popups: * true\nrw.test * image block\nrw.test https://x.test/ * allow\nbogus line\n", "mode": "replace", "scope": "all"}))
        .await;
        assert_eq!(imp.status_code(), 200, "{}", imp.text());
        let imp = imp.json::<Value>();
        assert_eq!(
            (imp["applied"].as_u64(), imp["skipped_count"].as_u64()),
            (Some(3), Some(1))
        );
        let t = api.get("/my-rules/text").await.json::<Value>();
        assert_eq!(
            t["text"],
            "no-popups: * true\nrw.test * image block\nrw.test https://x.test/ * allow\n"
        );
        assert!(!was_blocked(&script(&env, "cdn.test", "/a.js").await));
        // an older client's replace (no scope) is for the switches: the dynamic rules stay
        let old = api
            .put("/my-rules/text")
            .json(&json!({"text": "no-popups: x.test true\n", "mode": "replace"}))
            .await;
        assert_eq!(old.status_code(), 200, "{}", old.text());
        let t = api.get("/my-rules/text").await.json::<Value>();
        assert_eq!(
            t["text"],
            "no-popups: x.test true\nrw.test * image block\nrw.test https://x.test/ * allow\n"
        );
        // a bad body
        let bad = api
            .put("/my-rules/dynamic")
            .json(&json!({"layer": "nope", "text": ""}))
            .await;
        assert!(bad.status_code().is_client_error(), "{}", bad.status_code());
    }
);

e2e_test!(
    matrix_api_edits_cells_and_reports_effective_state,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/a.js", js("1"));
        let r = api
        .put("/ext/matrix")
        .json(&json!({"site": PAGE, "hosts": ["cdn.test"], "src": PAGE, "dst": "cdn.test", "type": "*", "action": "block"}))
        .await;
        assert_eq!(r.status_code(), 200, "{}", r.text());
        let m = r.json::<Value>();
        assert_eq!(m["dirty"], true);
        let row = m["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["host"] == "cdn.test")
            .unwrap();
        assert_eq!(row["local"]["own"], "block");
        assert_eq!(row["local"]["effective"], "block");
        assert!(row["global"].get("own").is_none());
        assert!(was_blocked(&script(&env, "cdn.test", "/a.js").await));
        // a global rule shows as effective in the local column, not as its own
        let r = api
        .put("/ext/matrix")
        .json(&json!({"site": PAGE, "hosts": ["x.test"], "src": "*", "dst": "*", "type": "3p", "action": "allow"}))
        .await
        .json::<Value>();
        let all3p = r["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["type"] == "3p")
            .unwrap();
        assert_eq!(all3p["global"]["own"], "allow");
        assert_eq!(all3p["local"]["effective"], "allow");
        assert_eq!(all3p["local"]["from"], "*");
        assert!(all3p["local"].get("own").is_none());
        // a column other than * or the site, and a host row with a type, are refused
        for body in [
            json!({"site": PAGE, "src": "elsewhere.test", "dst": "*", "type": "3p", "action": "block"}),
            json!({"site": PAGE, "src": "*", "dst": "x.test", "type": "image", "action": "block"}),
            json!({"site": PAGE, "src": "*", "dst": "*", "type": "frob", "action": "block"}),
        ] {
            assert_eq!(
                api.put("/ext/matrix").json(&body).await.status_code(),
                400,
                "{body}"
            );
        }
        // the padlock commits; a revert after it has nothing left to drop
        let c = api.post(&format!("/ext/matrix/commit?site={PAGE}")).await;
        assert_eq!(c.status_code(), 200, "{}", c.text());
        assert_eq!(c.json::<Value>()["dirty"], false);
        api.put("/ext/matrix")
            .json(&json!({"site": PAGE, "src": PAGE, "dst": "cdn.test", "type": "*"}))
            .await;
        assert!(!was_blocked(&script(&env, "cdn.test", "/a.js").await));
        let v = api
            .post(&format!("/ext/matrix/revert?site={PAGE}"))
            .await
            .json::<Value>();
        let row = v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["type"] == "3p")
            .unwrap();
        assert_eq!(
            row["global"]["own"], "allow",
            "revert restores the committed state"
        );
        assert!(was_blocked(&script(&env, "cdn.test", "/a.js").await));
    }
);

e2e_test!(
    inline_script_block_adds_a_csp_to_the_page,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route(
            "/p",
            MockResponse::html(
                "<html><head><title>t</title></head><body><script>x()</script></body></html>",
            ),
        );
        let doc = |host: &'static str| {
            let env = &env;
            async move {
                env.client()
                    .request(reqwest::Method::GET, &env.origin.https_url(host, "/p"))
                    .header("sec-fetch-dest", "document")
                    .header("accept", "text/html")
                    .send()
                    .await
                    .unwrap()
            }
        };
        let policies = |r: &reqwest::Response| -> Vec<String> {
            r.headers()
                .get_all("content-security-policy")
                .iter()
                .map(|v| v.to_str().unwrap().to_string())
                .collect()
        };
        assert!(policies(&doc(PAGE).await).is_empty());
        put_rules(&api, "session", "rw.test * inline-script block\n").await;
        let v = policies(&doc(PAGE).await);
        assert!(
            v.iter()
                .any(|p| p.starts_with("script-src") && p.ends_with("'unsafe-eval' * blob: data:")),
            "{v:?}"
        );
        assert!(policies(&doc("other.test").await).is_empty());
        api.post("/my-rules/dynamic/revert").await;
        assert!(policies(&doc(PAGE).await).is_empty());
    }
);

e2e_test!(
    behind_the_scene_applies_to_page_less_requests,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/a.js", js("1"));
        let bare = || async {
            env.client()
                .request(
                    reqwest::Method::GET,
                    &env.origin.https_url("cdn.test", "/a.js"),
                )
                .header("sec-fetch-dest", "empty")
                .header("sec-fetch-site", "cross-site")
                .send()
                .await
        };
        assert!(!was_blocked(&bare().await));
        put_rules(&api, "session", "behind-the-scene * * block\n").await;
        assert!(was_blocked(&bare().await));
        // a page's request is not behind the scene
        assert!(!was_blocked(&script(&env, "cdn.test", "/a.js").await));
    }
);

e2e_test!(
    an_empty_profile_is_judged_as_before,
    rules = ["||ads.test^"],
    |env| {
        env.origin.route("/a.js", js("1"));
        assert!(was_blocked(&script(&env, "ads.test", "/a.js").await));
        assert!(!was_blocked(&script(&env, "cdn.test", "/a.js").await));
        let _api = env.proxy.api().await;
        let cell = env
            .proxy
            .ctx
            .default_profile()
            .load()
            .switches
            .clone()
            .unwrap();
        assert!(cell.dynamic().is_none());
    }
);

e2e_test!(
    allow_also_lifts_extended_blocks_important_ones_too,
    rules = [
        "/ext.js$script,denyallow=cdn.test",
        "/extimp.js$script,denyallow=cdn.test,important"
    ],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/ext.js", js("1"));
        env.origin.route("/extimp.js", js("2"));
        assert!(was_blocked(&script(&env, "ads.test", "/ext.js").await));
        assert!(was_blocked(&script(&env, "ads.test", "/extimp.js").await));
        put_rules(&api, "session", "rw.test ads.test * allow\n").await;
        assert!(!was_blocked(&script(&env, "ads.test", "/ext.js").await));
        assert!(!was_blocked(&script(&env, "ads.test", "/extimp.js").await));
        // another host is still judged by the extended rules
        assert!(was_blocked(&script(&env, "other.test", "/ext.js").await));
    }
);

e2e_test!(
    no_dynamic_rule_applies_where_filtering_is_off_for_the_page,
    rules = ["@@$domain=rw.test"],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/a.js", js("1"));
        put_rules(&api, "session", "rw.test cdn.test * block\n").await;
        assert!(!was_blocked(&script(&env, "cdn.test", "/a.js").await));
    }
);
