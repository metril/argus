//! Per-site switches through the real proxy and the real API: a flip is live on the next request
//! (no rebuild), a page Argus is off for is left alone, and a profile's switches reach its devices.

use e2e::{e2e_test, was_blocked, ClientOpts, MockResponse, TestApi, TestEnv};
use proxy_core::ext_bridge::ExtHub;
use serde_json::json;
use std::sync::Arc;

const H: &str = "rw.test";
const PAGE: &str = "<!DOCTYPE html><html><head><title>t</title><noscript><style>.ns{display:block}</style></noscript></head><body><div class=\"ad\">x</div><noscript><p id=\"ns\">no script</p></noscript></body></html>";

fn js(body: &str) -> MockResponse {
    MockResponse::ok(body).header("content-type", "application/javascript")
}

async fn flip(api: &TestApi, host: &str, switch: &str, on: bool) {
    let r = api
        .put(&format!("/my-rules/switches/site/{host}"))
        .json(&json!({"switch": switch, "on": on}))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
}

async fn unflip(api: &TestApi, host: &str, switch: &str) {
    let r = api
        .delete(&format!("/my-rules/switches/site/{host}?switch={switch}"))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
}

async fn doc(env: &TestEnv, host: &str, path: &str) -> reqwest::Response {
    env.client()
        .request(reqwest::Method::GET, &env.origin.https_url(host, path))
        .header("sec-fetch-dest", "document")
        .header("sec-fetch-mode", "navigate")
        .header("accept", "text/html")
        .send()
        .await
        .expect("document")
}

async fn sub(
    env: &TestEnv,
    host: &str,
    path: &str,
    dest: &str,
    page: &str,
) -> Result<reqwest::Response, reqwest::Error> {
    env.client()
        .request(reqwest::Method::GET, &env.origin.https_url(host, path))
        .header("sec-fetch-dest", dest)
        .header("referer", format!("https://{page}/p"))
        .send()
        .await
}

fn csp(r: &reqwest::Response) -> Vec<String> {
    r.headers()
        .get_all("content-security-policy")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

async fn text(r: reqwest::Response) -> String {
    String::from_utf8(r.bytes().await.unwrap().to_vec()).unwrap()
}

/// What the page's scriptlet bundles contain (the scripts the document loads from the proxy).
async fn bundles(env: &TestEnv, html: &str) -> String {
    let mut all = String::new();
    let mut rest = html;
    while let Some(i) = rest.find("src=\"/__adblock__/s/") {
        let r = &rest[i + 5..];
        let path = &r[..r.find('"').unwrap()];
        all.push_str(&text(env.client().get(&env.origin.https_url(H, path)).await).await);
        rest = &r[1..];
    }
    all
}

/// One document, two scripts and a font of a page.
async fn touch_all(env: &TestEnv) {
    doc(env, H, "/p").await;
    let _ = sub(env, H, "/app.js", "script", H).await;
    let _ = sub(env, H, "/f.woff2", "font", H).await;
    let _ = sub(env, H, "/app.js", "script", H).await;
}

fn walks(env: &TestEnv) -> u64 {
    env.proxy
        .ctx
        .default_profile()
        .load()
        .switches
        .as_ref()
        .expect("the default profile has its cell")
        .walks()
}

e2e_test!(
    no_scripting_blocks_script_despite_exception,
    rules = ["@@||rw.test^$script", "@@||cdn.test^$script"],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/app.js", js("1"));
        for (host, page) in [(H, H), ("cdn.test", H)] {
            let r = sub(&env, host, "/app.js", "script", page).await;
            assert!(!was_blocked(&r), "{host} before the switch");
        }
        flip(&api, H, "no-scripting", true).await;
        // first and third party scripts of the page, workers too; the exception does not help
        for dest in ["script", "worker", "sharedworker", "serviceworker"] {
            for host in [H, "cdn.test"] {
                let r = sub(&env, host, "/app.js", dest, H).await;
                assert!(was_blocked(&r), "{dest} from {host}");
            }
        }
        // another page's scripts are not touched, nor are other request types
        assert!(!was_blocked(
            &sub(&env, H, "/app.js", "script", "other.test").await
        ));
        env.origin.route("/i.png", MockResponse::ok("png"));
        assert!(!was_blocked(&sub(&env, H, "/i.png", "image", H).await));
        // the block is logged with uBO's line
        let ev = env.proxy.engine.recent_requests(50);
        assert!(
            ev.iter()
                .any(|e| e.rule.as_deref() == Some("no-scripting: rw.test true")),
            "{ev:?}"
        );
        unflip(&api, H, "no-scripting").await;
        assert!(!was_blocked(&sub(&env, H, "/app.js", "script", H).await));
    }
);

e2e_test!(
    no_scripting_csp_and_noscript_unwrap,
    rules = ["rw.test##.ad"],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/p", MockResponse::html(PAGE));
        let before = doc(&env, H, "/p").await;
        assert!(csp(&before).is_empty());
        assert!(text(before).await.contains("<noscript>"));
        flip(&api, "rw.test", "no-scripting", true).await;
        let r = doc(&env, H, "/p").await;
        assert_eq!(csp(&r), vec!["script-src http: https:".to_string()]);
        let html = text(r).await;
        assert!(
            !html.contains("<noscript>") && !html.contains("</noscript>"),
            "{html}"
        );
        assert!(html.contains("<p id=\"ns\">no script</p>"), "{html}");
        assert!(html.contains(".ns{display:block}"), "{html}");
        // a subdomain inherits; an unrelated site does not
        env.origin.route("/q", MockResponse::html(PAGE));
        assert_eq!(csp(&doc(&env, "www.rw.test", "/q").await).len(), 1);
        assert!(csp(&doc(&env, "other.test", "/q").await).is_empty());
        // the site's own policy stays, ours comes on top
        env.origin.route(
            "/c",
            MockResponse::html(PAGE).header("content-security-policy", "img-src 'self'"),
        );
        let r = doc(&env, H, "/c").await;
        let v = csp(&r);
        assert!(v.contains(&"script-src http: https:".to_string()), "{v:?}");
        assert!(v.iter().any(|p| p.contains("img-src 'self'")), "{v:?}");
    }
);

e2e_test!(no_scripting_blocks_and_sets_csp, rules = [], |env| {
    let api = env.proxy.api().await;
    env.origin.route("/p", MockResponse::html(PAGE));
    env.origin.route("/app.js", js("1"));
    flip(&api, "*", "no-scripting", true).await;
    assert!(
        csp(&doc(&env, "any.test", "/p").await).contains(&"script-src http: https:".to_string())
    );
    assert!(was_blocked(
        &sub(&env, "any.test", "/app.js", "script", "any.test").await
    ));
    // an explicit false beats the inherited true
    flip(&api, "ok.test", "no-scripting", false).await;
    assert!(csp(&doc(&env, "ok.test", "/p").await).is_empty());
    assert!(!was_blocked(
        &sub(&env, "ok.test", "/app.js", "script", "ok.test").await
    ));
    // the API tells where the state comes from
    let s: serde_json::Value = api.get("/my-rules/switches/site/www.any.test").await.json();
    let st = s["switches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["switch"] == "no-scripting")
        .unwrap()
        .clone();
    assert_eq!(
        (st["on"].clone(), st["source"].clone()),
        (json!(true), json!("*"))
    );
});

e2e_test!(
    no_remote_fonts_blocks_1p_and_3p_adds_font_src,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/f.woff2", MockResponse::ok("font"));
        env.origin.route("/p", MockResponse::html(PAGE));
        assert!(!was_blocked(
            &sub(&env, "cdn.test", "/f.woff2", "font", H).await
        ));
        flip(&api, H, "no-remote-fonts", true).await;
        for host in [H, "cdn.test"] {
            assert!(
                was_blocked(&sub(&env, host, "/f.woff2", "font", H).await),
                "{host}"
            );
        }
        assert!(!was_blocked(
            &sub(&env, "cdn.test", "/f.woff2", "font", "other.test").await
        ));
        let r = doc(&env, H, "/p").await;
        assert_eq!(csp(&r), vec!["font-src *".to_string()]);
        assert!(text(r).await.contains("<noscript>"), "scripting stays on");
        // both on: one header carrying both policies
        flip(&api, H, "no-scripting", true).await;
        assert_eq!(
            csp(&doc(&env, H, "/p").await),
            vec!["script-src http: https:, font-src *".to_string()]
        );
    }
);

e2e_test!(no_remote_fonts_blocked, rules = [], |env| {
    let api = env.proxy.api().await;
    env.origin.route("/f.woff2", MockResponse::ok("font"));
    flip(&api, "*", "no-remote-fonts", true).await;
    let r = sub(&env, "cdn.test", "/f.woff2", "font", "a.test").await;
    assert!(was_blocked(&r));
    assert!(env
        .proxy
        .engine
        .recent_requests(10)
        .iter()
        .any(|e| e.rule.as_deref() == Some("no-remote-fonts: * true")));
});

e2e_test!(
    no_cosmetic_masks_hides_keeps_scriptlets,
    rules = ["rw.test##.ad", "rw.test#%#window.__sw_marker=1;"],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/p", MockResponse::html(PAGE));
        let html = text(doc(&env, H, "/p").await).await;
        assert!(html.contains(".ad{display:none!important}"), "{html}");
        assert!(bundles(&env, &html).await.contains("window.__sw_marker=1;"));
        flip(&api, H, "no-cosmetic-filtering", true).await;
        let html = text(doc(&env, H, "/p").await).await;
        assert!(!html.contains(".ad{display:none"), "{html}");
        assert!(
            bundles(&env, &html).await.contains("window.__sw_marker=1;"),
            "scriptlets stay on"
        );
        unflip(&api, H, "no-cosmetic-filtering").await;
        assert!(text(doc(&env, H, "/p").await)
            .await
            .contains(".ad{display:none!important}"));
    }
);

e2e_test!(
    no_cosmetic_no_hide_css,
    rules = ["any.test##.ad", "ok.test##.ad"],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/p", MockResponse::html(PAGE));
        flip(&api, "*", "no-cosmetic-filtering", true).await;
        assert!(!text(doc(&env, "any.test", "/p").await)
            .await
            .contains("display:none!important"));
        flip(&api, "ok.test", "no-cosmetic-filtering", false).await;
        assert!(text(doc(&env, "ok.test", "/p").await)
            .await
            .contains(".ad{display:none!important}"));
    }
);

e2e_test!(no_csp_reports_blocks_report, rules = [], |env| {
    let api = env.proxy.api().await;
    env.origin.route("/r", MockResponse::ok("ok"));
    let post = |host: &'static str, ct: &'static str| {
        let c = env.client();
        let url = env.origin.https_url(host, "/r");
        async move {
            c.request(reqwest::Method::POST, &url)
                .header("content-type", ct)
                .header("sec-fetch-dest", "report")
                .header("referer", "https://page.test/p")
                .body("{}")
                .send()
                .await
        }
    };
    assert!(!was_blocked(
        &post("rep.test", "application/csp-report").await
    ));
    // uBO judges a report by the report's own host
    flip(&api, "rep.test", "no-csp-reports", true).await;
    assert!(was_blocked(
        &post("rep.test", "application/csp-report").await
    ));
    assert!(was_blocked(
        &post("rep.test", "application/reports+json").await
    ));
    assert!(!was_blocked(
        &post("other.test", "application/csp-report").await
    ));
    // other beacons are not CSP reports
    assert!(!was_blocked(&post("rep.test", "text/plain").await));
    flip(&api, "*", "no-csp-reports", true).await;
    assert!(was_blocked(
        &post("other.test", "application/csp-report").await
    ));
});

e2e_test!(no_lookup_when_table_empty, rules = [], |env| {
    let api = env.proxy.api().await;
    env.origin.route("/p", MockResponse::html(PAGE));
    env.origin.route("/app.js", js("1"));
    env.origin.route("/f.woff2", MockResponse::ok("font"));
    touch_all(&env).await;
    assert_eq!(walks(&env), 0, "no switches: no lookup at all");
    // a switch that only a pop-up can feel: scripts, fonts and documents need no lookup
    flip(&api, H, "no-popups", true).await;
    touch_all(&env).await;
    assert_eq!(walks(&env), 0, "no request type this switch affects");
    // switches that are only ever off turn nothing on
    flip(&api, H, "no-scripting", false).await;
    touch_all(&env).await;
    assert_eq!(walks(&env), 0);
    flip(&api, H, "no-scripting", true).await;
    touch_all(&env).await;
    // the document and both scripts; the font is not affected by no-scripting
    assert_eq!(walks(&env), 3);
    env.origin.route("/i.png", MockResponse::ok("png"));
    let _ = sub(&env, H, "/i.png", "image", H).await;
    assert_eq!(walks(&env), 3, "images are not affected");
});

e2e_test!(switch_flip_live_without_rebuild, rules = [], |env| {
    let api = env.proxy.api().await;
    let h = env.proxy.profiles();
    h.sync().await;
    let before = env.proxy.ctx.default_profile().load_full();
    let passes = h.builder.passes();
    env.origin.route("/app.js", js("1"));
    for _ in 0..3 {
        flip(&api, H, "no-scripting", true).await;
        assert!(was_blocked(&sub(&env, H, "/app.js", "script", H).await));
        unflip(&api, H, "no-scripting").await;
        assert!(!was_blocked(&sub(&env, H, "/app.js", "script", H).await));
    }
    // the very same profile object serves, and nothing was rebuilt
    assert!(Arc::ptr_eq(
        &before,
        &env.proxy.ctx.default_profile().load_full()
    ));
    assert_eq!(h.builder.passes(), passes);
    assert_eq!(h.store.list().unwrap().len(), 1);
});

e2e_test!(
    site_exception_outranks_switches,
    rules = ["@@||rw.test^$document"],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/p", MockResponse::html(PAGE));
        env.origin.route("/app.js", js("1"));
        flip(&api, "*", "no-scripting", true).await;
        flip(&api, "*", "no-remote-fonts", true).await;
        flip(&api, "*", "no-cosmetic-filtering", true).await;
        // Argus is off for rw.test: nothing of the switches applies there
        let r = doc(&env, H, "/p").await;
        assert!(csp(&r).is_empty());
        assert!(text(r).await.contains("<noscript>"));
        assert!(!was_blocked(&sub(&env, H, "/app.js", "script", H).await));
        // another site still gets them
        assert!(was_blocked(
            &sub(&env, "b.test", "/app.js", "script", "b.test").await
        ));
    }
);

e2e_test!(profile_switches_apply_to_its_devices, rules = [], |env| {
    let api = env.proxy.api().await;
    let h = env.proxy.profiles();
    let p = h.profile("kids", "");
    let dev = h.device("tablet", p, &["127.0.0.2"]);
    let _ = dev;
    h.sync().await;
    env.origin.route("/app.js", js("1"));
    let r = api
        .put(&format!("/my-rules/switches/site/{H}?profile={p}"))
        .json(&json!({"switch": "no-scripting", "on": true}))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
    let kid = env.client_as(&ClientOpts::source("127.0.0.2"));
    let go = |c: e2e::TestClient| {
        let url = env.origin.https_url(H, "/app.js");
        async move {
            c.request(reqwest::Method::GET, &url)
                .header("sec-fetch-dest", "script")
                .header("referer", format!("https://{H}/p"))
                .send()
                .await
        }
    };
    assert!(was_blocked(&go(kid).await), "the profile's device");
    assert!(!was_blocked(&go(env.client()).await), "the default profile");
});

// ---- pop-ups: the extension names the opener of a pop-up's document ---------------------------

fn hub(env: &TestEnv) -> Arc<ExtHub> {
    let h = env.proxy.ctx.internal().gm.ext().clone();
    h.set_ctx(proxy_core::ext_bridge::HubCtx {
        manager: env.proxy.userscripts(),
        profiles: None,
        bypass: env.proxy.ctx.bypass().clone(),
    });
    h
}

e2e_test!(
    no_popups_blocks_reported_popup_document,
    rules = [],
    explicit_only,
    |env| {
        let api = env.proxy.api().await;
        let h = hub(&env);
        let (s, sid, _rx) = h.open(api_types::ExtIdent {
            token_id: "t".into(),
            user: "u".into(),
            profiles: None,
        });
        env.origin.route("/x", MockResponse::html(PAGE));
        let addr = env.proxy.ext_addr().await;
        let c = e2e::TestClient::via_ext(&env.proxy, addr, &sid, "");
        let go = |url: String| {
            let c = &c;
            async move {
                c.request(reqwest::Method::GET, &url)
                    .header("sec-fetch-dest", "document")
                    .header("accept", "text/html")
                    .send()
                    .await
            }
        };
        let url = env.origin.https_url("pop.test", "/x");
        let report = |clicked: bool| {
            json!({"t":"popup","url":url,"opener":"https://page.test/","clicked":clicked})
                .to_string()
        };
        // no switch: the reported pop-up loads
        h.on_text(s, &report(false)).await;
        assert!(!was_blocked(&go(url.clone()).await));
        flip(&api, "page.test", "no-popups", true).await;
        // an unclicked pop-up of that site is blocked, with the switch's line in the log
        h.on_text(s, &report(false)).await;
        assert!(was_blocked(&go(url.clone()).await));
        assert!(env
            .proxy
            .engine
            .recent_requests(20)
            .iter()
            .any(|e| e.rule.as_deref() == Some("no-popups: page.test true")));
        // the user's clicked link to the same URL is not a pop-up
        h.on_text(s, &report(true)).await;
        assert!(!was_blocked(&go(url.clone()).await));
        // `close_popups` off: nothing is closed or blocked
        env.proxy.ctx.set_close_popups(false);
        h.on_text(s, &report(false)).await;
        assert!(!was_blocked(&go(url.clone()).await));
        env.proxy.ctx.set_close_popups(true);
        // another opener's pop-up is not affected
        h.on_text(
            s,
            &json!({"t":"popup","url":url,"opener":"https://elsewhere.test/"}).to_string(),
        )
        .await;
        assert!(!was_blocked(&go(url).await));
    }
);
