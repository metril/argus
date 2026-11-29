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
        .put(&format!("/my-rules/switches/site/{host}/{switch}"))
        .json(&json!({"on": on}))
        .await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
}

async fn unflip(api: &TestApi, host: &str, switch: &str) {
    let r = api
        .delete(&format!("/my-rules/switches/site/{host}/{switch}"))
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

/// Like [`sub`], with the page named by its full URL (host and the test origin's port), as a
/// browser's `Referer` spells it.
async fn sub_ref(
    env: &TestEnv,
    host: &str,
    path: &str,
    dest: &str,
    referer: &str,
) -> Result<reqwest::Response, reqwest::Error> {
    env.client()
        .request(reqwest::Method::GET, &env.origin.https_url(host, path))
        .header("sec-fetch-dest", dest)
        .header("referer", referer)
        .send()
        .await
}

/// Exactly one policy: `script-src 'nonce-...'` (the page carries Argus's own script).
fn nonce_only(v: &[String]) -> bool {
    v.len() == 1 && v[0].starts_with("script-src 'nonce-") && v[0].ends_with('\'')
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
        // nothing of Argus's is a script on this page (hiding is CSS): nothing may run
        // Argus's own runtime is the one script admitted (its nonce)
        let v = csp(&r);
        assert!(
            v.len() == 1 && v[0].starts_with("script-src 'nonce-") && v[0].ends_with('\''),
            "{v:?}"
        );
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
        assert!(
            v.iter().any(|p| p.starts_with("script-src 'nonce-")),
            "{v:?}"
        );
        assert!(v.iter().any(|p| p.contains("img-src 'self'")), "{v:?}");
    }
);

e2e_test!(no_scripting_blocks_and_sets_csp, rules = [], |env| {
    let api = env.proxy.api().await;
    env.origin.route("/p", MockResponse::html(PAGE));
    env.origin.route("/app.js", js("1"));
    flip(&api, "*", "no-scripting", true).await;
    // the runtime Argus injects is the one script admitted (the nonce)
    let v = csp(&doc(&env, "any.test", "/p").await);
    assert!(
        v.len() == 1 && v[0].starts_with("script-src 'nonce-") && v[0].ends_with("'"),
        "{v:?}"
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
        assert_eq!(csp(&r), vec!["font-src 'none'".to_string()]);
        assert!(text(r).await.contains("<noscript>"), "scripting stays on");
        // both on: one header carrying both policies
        flip(&api, H, "no-scripting", true).await;
        let v = csp(&doc(&env, H, "/p").await);
        assert!(
            v.len() == 1
                && v[0].starts_with("script-src 'nonce-")
                && v[0].ends_with("', font-src 'none'"),
            "{v:?}"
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
        .put(&format!(
            "/my-rules/switches/site/{H}/no-scripting?profile={p}"
        ))
        .json(&json!({"on": true}))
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

/// The nonce of the first script tag Argus put in `html`.
fn injected_nonce(html: &str) -> String {
    let i = html
        .find("src=\"/__adblock__/")
        .expect("an injected script");
    let tag = &html[i..html[i..].find('>').unwrap() + i];
    let n = tag.find("nonce=\"").expect("a nonce") + 7;
    tag[n..n + tag[n..].find('"').unwrap()].to_string()
}

e2e_test!(
    no_scripting_csp_admits_only_argus_scripts,
    rules = [
        "rw.test#%#window.__sw_marker=1;",
        "rw.test##.ad:has-text(zzz)"
    ],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route(
            "/p",
            MockResponse::html(
                "<!DOCTYPE html><html><head><title>t</title></head><body><div class=\"ad\">x</div>\
                 <script>window.page=1</script><script src=\"/own.js\"></script></body></html>",
            ),
        );
        flip(&api, H, "no-scripting", true).await;
        let r = doc(&env, H, "/p").await;
        let v = csp(&r);
        let html = text(r).await;
        // Argus's scriptlet and runtime tags carry the document's nonce, and only that nonce
        // is admitted: no inline script, no host source, no `strict-dynamic`
        let n = injected_nonce(&html);
        assert_eq!(v, vec![format!("script-src 'nonce-{n}'")], "{html}");
        let tags = html.matches("src=\"/__adblock__/").count();
        assert!(tags >= 2, "scriptlet and runtime: {html}");
        assert_eq!(
            html.matches(&format!("nonce=\"{n}\"")).count(),
            tags + html.matches("<style id=\"__adblock_cosmetic\"").count(),
            "every injected tag has it: {html}"
        );
        assert!(!v[0].contains("strict-dynamic") && !v[0].contains("unsafe"));
        // the page's own tags have none
        assert!(html.contains("<script>window.page=1</script>"));
        assert!(html.contains("<script src=\"/own.js\"></script>"));
        // a second load gets its own nonce
        let again = text(doc(&env, H, "/p").await).await;
        assert_ne!(injected_nonce(&again), n);
    }
);

e2e_test!(
    switches_follow_the_top_page_into_nested_frames,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/p", MockResponse::html(PAGE));
        env.origin.route("/f", MockResponse::html(PAGE));
        env.origin.route("/app.js", js("1"));
        flip(&api, H, "no-scripting", true).await;
        flip(&api, H, "no-cosmetic-filtering", true).await;
        // the page, a frame it embeds (Referer: the page), and a frame inside that frame
        // (Referer: the child's origin only, as a cross-origin Referer is sent)
        let page = env.origin.https_url(H, "/p");
        let child_origin = env.origin.https_url("child.test", "/");
        let grand_origin = env.origin.https_url("grand.test", "/");
        doc(&env, H, "/p").await;
        let child = sub_ref(&env, "child.test", "/f", "iframe", &page)
            .await
            .unwrap();
        assert!(nonce_only(&csp(&child)), "{:?}", csp(&child));
        let grand = sub_ref(&env, "grand.test", "/f", "iframe", &child_origin)
            .await
            .unwrap();
        assert!(
            nonce_only(&csp(&grand)),
            "the grandchild is judged by the tab, not by its parent: {:?}",
            csp(&grand)
        );
        // its scripts, which name the grandchild as their page, are the tab's too
        assert!(was_blocked(
            &sub_ref(&env, "grand.test", "/app.js", "script", &grand_origin).await
        ));
        // a frame nothing is known about is judged by its own parent only
        let unseen = env.origin.https_url("unseen.test", "/");
        assert!(csp(&sub_ref(&env, "lone.test", "/f", "iframe", &unseen)
            .await
            .unwrap())
        .is_empty());
        assert!(!was_blocked(
            &sub_ref(&env, "unseen.test", "/app.js", "script", &unseen).await
        ));
    }
);

e2e_test!(
    service_worker_guard_and_gate_agree_on_the_page,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/p", MockResponse::html(PAGE));
        env.origin.route("/f", MockResponse::html(PAGE));
        env.origin.route("/sw.js", js("self.x=1"));
        let worker = |host: &'static str, page: &'static str| {
            let c = env.client();
            let url = env.origin.https_url(host, "/sw.js");
            let page = env.origin.https_url(page, "/");
            async move {
                c.request(reqwest::Method::GET, &url)
                    .header("service-worker", "script")
                    .header("sec-fetch-dest", "serviceworker")
                    .header("referer", page)
                    .send()
                    .await
            }
        };
        // without the switch the guard swaps the script for the neutral worker
        let r = worker("child.test", "child.test").await.unwrap();
        assert_eq!(
            r.headers()
                .get("x-adblock-note")
                .map(|v| v.to_str().unwrap()),
            Some("service worker neutralised")
        );
        flip(&api, H, "no-scripting", true).await;
        doc(&env, H, "/p").await;
        sub_ref(
            &env,
            "child.test",
            "/f",
            "iframe",
            &env.origin.https_url(H, "/p"),
        )
        .await
        .unwrap();
        // the worker of a frame of the page: blocked like any script, never neutralised-and-
        // installed and never passed through either
        let r = worker("child.test", "child.test").await;
        assert!(was_blocked(&r), "{r:?}");
        // an unrelated site's worker is still neutralised
        let r = worker("other.test", "other.test").await.unwrap();
        assert_eq!(
            r.headers()
                .get("x-adblock-note")
                .map(|v| v.to_str().unwrap()),
            Some("service worker neutralised")
        );
    }
);

/// A document the origin validates by entity tag, recording what it was asked.
fn validated(env: &TestEnv) {
    env.origin.route_fn("/v", |req| {
        let inm = req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
            .map(|(_, v)| v.trim_start_matches("W/").to_string());
        if inm.as_deref() == Some("\"v1\"") {
            MockResponse::new(304, "").header("etag", "\"v1\"")
        } else {
            MockResponse::html(PAGE)
                .header("etag", "\"v1\"")
                .header("cache-control", "max-age=3600")
        }
    });
}

async fn cond(env: &TestEnv, etag: &str) -> reqwest::Response {
    env.client()
        .request(reqwest::Method::GET, &env.origin.https_url(H, "/v"))
        .header("sec-fetch-dest", "document")
        .header("sec-fetch-mode", "navigate")
        .header("accept", "text/html")
        .header("if-none-match", etag)
        .send()
        .await
        .expect("conditional document")
}

async fn cond_to(env: &TestEnv, path: &str, etag: &str) -> reqwest::Response {
    env.client()
        .request(reqwest::Method::GET, &env.origin.https_url(H, path))
        .header("sec-fetch-dest", "document")
        .header("sec-fetch-mode", "navigate")
        .header("accept", "text/html")
        .header("if-none-match", etag)
        .send()
        .await
        .expect("conditional document")
}

fn header(r: &reqwest::Response, name: &str) -> String {
    r.headers()
        .get(name)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

e2e_test!(
    switch_flip_never_keeps_or_misses_the_policy_on_a_cached_document,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        validated(&env);
        let asked = |env: &TestEnv| {
            env.origin
                .requests()
                .iter()
                .rev()
                .find(|r| r.path() == "/v")
                .map(|r| {
                    r.headers
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
                })
                .unwrap()
        };
        // off: the origin's own validators and freshness pass through
        let r = doc(&env, H, "/v").await;
        assert_eq!(
            (header(&r, "etag"), header(&r, "cache-control")),
            ("W/\"v1\"".into(), "max-age=3600".into())
        );
        assert!(csp(&r).is_empty());
        let r = cond(&env, "\"v1\"").await;
        assert_eq!(r.status().as_u16(), 304);

        // on: the copy the browser holds (made without the switch) must not be revalidated into
        // a page without the policy
        flip(&api, H, "no-scripting", true).await;
        let r = cond(&env, "\"v1\"").await;
        assert_eq!(
            r.status().as_u16(),
            200,
            "the origin was not even asked: it would say 304"
        );
        assert!(!asked(&env));
        assert!(nonce_only(&csp(&r)), "{:?}", csp(&r));
        let marked = header(&r, "etag");
        assert!(
            marked.starts_with("W/\"v1~argus") && marked.ends_with('"'),
            "{marked}"
        );
        // the stored copy is revalidated on every use, so a later flip shows at once
        assert_eq!(header(&r, "cache-control"), "private, no-cache");
        // a copy made under the same switches revalidates against the origin: 304
        let r = cond(&env, &marked).await;
        assert_eq!(r.status().as_u16(), 304);
        assert!(asked(&env));
        assert_eq!(header(&r, "etag"), marked);

        // off again: the copy carrying the policy is not revalidated into itself
        unflip(&api, H, "no-scripting").await;
        let r = cond(&env, &marked).await;
        assert_eq!(r.status().as_u16(), 200);
        assert!(!asked(&env));
        assert!(csp(&r).is_empty());
        assert_eq!(header(&r, "etag"), "W/\"v1\"");
        assert_eq!(header(&r, "cache-control"), "max-age=3600");
        let r = cond(&env, "\"v1\"").await;
        assert_eq!(r.status().as_u16(), 304);
        assert!(asked(&env));
    }
);

e2e_test!(
    no_scripting_policy_is_none_without_injection,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route(
            "/s",
            MockResponse::ok("<svg xmlns=\"http://www.w3.org/2000/svg\"/>")
                .header("content-type", "image/svg+xml"),
        );
        flip(&api, H, "no-scripting", true).await;
        // no Argus tag in it, so no nonce is admitted: nothing runs, whatever the request said
        let r = doc(&env, H, "/s").await;
        assert_eq!(csp(&r), vec!["script-src 'none'".to_string()]);
    }
);

/// A document that revalidates by entity tag and sends its own policies.
fn policy_doc(env: &TestEnv) {
    env.origin.route_fn("/d", |req| {
        let inm = req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"));
        if inm {
            // the origin repeats its own (unadapted) policies on the 304
            MockResponse::new(304, "")
                .header("etag", "\"d1\"")
                .header(
                    "content-security-policy",
                    "default-src *; frame-ancestors *",
                )
                .header("content-security-policy-report-only", "default-src 'none'")
                .header("permissions-policy", "camera=*")
        } else {
            MockResponse::html(PAGE)
                .header("etag", "\"d1\"")
                .header("content-security-policy", "frame-ancestors 'self'")
        }
    });
}

e2e_test!(
    a_304_for_a_document_changes_no_stored_policy,
    rules = ["rw.test##.ad:has-text(zzz)"],
    |env| {
        let api = env.proxy.api().await;
        policy_doc(&env);
        flip(&api, H, "no-scripting", true).await;
        let r = doc(&env, H, "/d").await;
        let first = csp(&r);
        let marked = header(&r, "etag");
        assert!(marked.contains("~argus"), "{marked}");
        assert!(
            first.contains(&"frame-ancestors 'self'".to_string()),
            "{first:?}"
        );
        // the browser revalidates: the origin answers 304 with its own policy lines
        let r = env
            .client()
            .request(reqwest::Method::GET, &env.origin.https_url(H, "/d"))
            .header("sec-fetch-dest", "document")
            .header("accept", "text/html")
            .header("if-none-match", &marked)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 304);
        // nothing of ours, nothing of the origin's: the stored response keeps its own set
        assert!(csp(&r).is_empty(), "{:?}", csp(&r));
        assert!(r
            .headers()
            .get("content-security-policy-report-only")
            .is_none());
        // Argus does not touch Permissions-Policy unless the script policy merges into it
        assert_eq!(header(&r, "permissions-policy"), "camera=*");
        assert_eq!(header(&r, "etag"), marked);
        // a frame request is treated the same
        let r = env
            .client()
            .request(reqwest::Method::GET, &env.origin.https_url(H, "/d"))
            .header("sec-fetch-dest", "iframe")
            .header("referer", env.origin.https_url(H, "/p"))
            .header("if-none-match", &marked)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 304);
        assert!(csp(&r).is_empty(), "{:?}", csp(&r));
        // a 304 for something that is not a document passes the origin's headers as before
        let r = env
            .client()
            .request(reqwest::Method::GET, &env.origin.https_url(H, "/d"))
            .header("sec-fetch-dest", "empty")
            .header("if-none-match", "\"d1\"")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 304);
        assert_eq!(csp(&r).len(), 1, "{:?}", csp(&r));
    }
);

e2e_test!(
    a_304_for_a_document_carries_no_csp_rule_header,
    rules = ["||rw.test^$csp=img-src *"],
    |env| {
        policy_doc(&env);
        let r = doc(&env, H, "/d").await;
        assert!(csp(&r).contains(&"img-src *".to_string()), "{:?}", csp(&r));
        let r = env
            .client()
            .request(reqwest::Method::GET, &env.origin.https_url(H, "/d"))
            .header("sec-fetch-dest", "document")
            .header("accept", "text/html")
            .header("if-none-match", "W/\"d1\"")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 304);
        assert!(csp(&r).is_empty(), "{:?}", csp(&r));
    }
);

e2e_test!(the_etag_mark_never_reaches_the_origin, rules = [], |env| {
    let api = env.proxy.api().await;
    validated(&env);
    flip(&api, H, "no-scripting", true).await;
    let marked = header(&doc(&env, H, "/v").await, "etag");
    assert!(marked.contains("~argus"));
    // every request type, every conditional header
    for dest in ["empty", "script", "style", "iframe", "document", "image"] {
        let r = env
            .client()
            .request(reqwest::Method::GET, &env.origin.https_url(H, "/v"))
            .header("sec-fetch-dest", dest)
            .header("referer", env.origin.https_url(H, "/p"))
            .header("if-none-match", format!("{marked}, \"other\""))
            .header("if-match", &marked)
            .header("if-range", &marked)
            .header("range", "bytes=0-9")
            .send()
            .await;
        drop(r);
    }
    let seen = env.origin.requests();
    let to_v: Vec<_> = seen.iter().filter(|r| r.path() == "/v").collect();
    assert!(to_v.len() >= 6, "{}", to_v.len());
    for r in to_v {
        for (k, v) in &r.headers {
            assert!(!v.contains("~argus"), "{k}: {v}");
        }
    }
    // a non-document request is never answered 304 from the marked tag: it gets a whole
    // response
    let r = env
        .client()
        .request(reqwest::Method::GET, &env.origin.https_url(H, "/v"))
        .header("sec-fetch-dest", "empty")
        .header("if-none-match", &marked)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
});

e2e_test!(
    a_frame_cannot_lift_another_sites_switch,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        for p in ["/p", "/f"] {
            env.origin.route(p, MockResponse::html(PAGE));
        }
        env.origin.route("/app.js", js("1"));
        flip(&api, "bank.test", "no-scripting", true).await;
        let bank = env.origin.https_url("bank.test", "/p");
        let evil = env.origin.https_url("evil.test", "/p");
        let bank_origin = env.origin.https_url("bank.test", "/");
        // the bank is open in one tab, the attacker in another and frames the bank
        doc(&env, "bank.test", "/p").await;
        doc(&env, "evil.test", "/p").await;
        sub_ref(&env, "bank.test", "/p", "iframe", &evil)
            .await
            .unwrap();
        sub_ref(&env, "bank.test", "/f", "iframe", &evil)
            .await
            .unwrap();
        // the bank's cross-origin subresources and child frames are still judged by the bank
        let w = sub_ref(&env, "widget.test", "/f", "iframe", &bank_origin)
            .await
            .unwrap();
        assert!(nonce_only(&csp(&w)), "{:?}", csp(&w));
        assert!(was_blocked(
            &sub_ref(&env, "widget.test", "/app.js", "script", &bank_origin).await
        ));
        assert!(was_blocked(
            &sub_ref(&env, "bank.test", "/app.js", "script", &bank).await
        ));
        // the attacker's own page is untouched
        assert!(!was_blocked(
            &sub_ref(&env, "evil.test", "/app.js", "script", &evil).await
        ));
    }
);

e2e_test!(
    an_embed_in_two_tabs_follows_each_top_and_fails_closed,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        for p in ["/p", "/f"] {
            env.origin.route(p, MockResponse::html(PAGE));
        }
        env.origin.route("/app.js", js("1"));
        flip(&api, "a.test", "no-scripting", true).await;
        let (a, b) = (
            env.origin.https_url("a.test", "/p"),
            env.origin.https_url("b.test", "/p"),
        );
        doc(&env, "a.test", "/p").await;
        doc(&env, "b.test", "/p").await;
        // each tab's own embed follows its own top
        sub_ref(&env, "e1.test", "/f", "iframe", &a).await.unwrap();
        sub_ref(&env, "e2.test", "/f", "iframe", &b).await.unwrap();
        let e = |h: &str| env.origin.https_url(h, "/");
        assert!(was_blocked(
            &sub_ref(&env, "e1.test", "/app.js", "script", &e("e1.test")).await
        ));
        assert!(!was_blocked(
            &sub_ref(&env, "e2.test", "/app.js", "script", &e("e2.test")).await
        ));
        // the same embed in both tabs while only one has the switch: it is on for the embed in
        // both (the proxy cannot tell the tabs apart), never off for the tab that has it
        sub_ref(&env, "yt.test", "/f", "iframe", &a).await.unwrap();
        sub_ref(&env, "yt.test", "/f", "iframe", &b).await.unwrap();
        assert!(was_blocked(
            &sub_ref(&env, "yt.test", "/app.js", "script", &e("yt.test")).await
        ));
        // when neither tab has it, the embed is free
        unflip(&api, "a.test", "no-scripting").await;
        assert!(!was_blocked(
            &sub_ref(&env, "yt.test", "/app.js", "script", &e("yt.test")).await
        ));
    }
);

// The bank is not known to the proxy yet (no document of it was seen) when the attacker's page
// frames it: only the fail-closed source check can still judge the bank's children by the bank.
e2e_test!(
    a_frame_before_the_bank_is_opened_cannot_lift_its_switch,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/f", MockResponse::html(PAGE));
        env.origin.route("/app.js", js("1"));
        flip(&api, "bank.test", "no-scripting", true).await;
        let evil = env.origin.https_url("evil.test", "/p");
        let bank_origin = env.origin.https_url("bank.test", "/");
        doc(&env, "evil.test", "/p").await;
        sub_ref(&env, "bank.test", "/f", "iframe", &evil)
            .await
            .unwrap();
        // no `doc(bank)` yet: the widget the bank frames is still judged by the bank
        assert!(was_blocked(
            &sub_ref(&env, "widget.test", "/app.js", "script", &bank_origin).await
        ));
        let w = sub_ref(&env, "widget.test", "/f", "iframe", &bank_origin)
            .await
            .unwrap();
        assert!(nonce_only(&csp(&w)), "{:?}", csp(&w));
    }
);

// Each page passes its switch down the frame chain; another page that frames a middle frame
// adds to it and never replaces it.
e2e_test!(
    a_second_framer_cannot_lift_a_switch_passed_down_a_frame,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/p", MockResponse::html(PAGE));
        env.origin.route("/f", MockResponse::html(PAGE));
        env.origin.route("/app.js", js("1"));
        flip(&api, "bank.test", "no-scripting", true).await;
        let (bank, evil) = (
            env.origin.https_url("bank.test", "/p"),
            env.origin.https_url("evil.test", "/p"),
        );
        let (widget_origin, grand_origin) = (
            env.origin.https_url("widget.test", "/"),
            env.origin.https_url("grand.test", "/"),
        );
        doc(&env, "bank.test", "/p").await;
        doc(&env, "evil.test", "/p").await;
        sub_ref(&env, "widget.test", "/f", "iframe", &bank)
            .await
            .unwrap();
        // the attacker frames the same widget
        sub_ref(&env, "widget.test", "/f", "iframe", &evil)
            .await
            .unwrap();
        // the widget's own child frame still carries the bank's switch
        sub_ref(&env, "grand.test", "/f", "iframe", &widget_origin)
            .await
            .unwrap();
        assert!(was_blocked(
            &sub_ref(&env, "grand.test", "/app.js", "script", &grand_origin).await
        ));
        // the attacker's own page is untouched
        assert!(!was_blocked(
            &sub_ref(&env, "evil.test", "/app.js", "script", &evil).await
        ));
    }
);

// The attacker opens the framed widget as a page of its own: the bank's switch stays on what
// the widget frames afterwards (the proxy cannot tell the widget's tabs apart).
e2e_test!(
    opening_a_framed_page_on_its_own_cannot_lift_a_switch_it_inherited,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/p", MockResponse::html(PAGE));
        env.origin.route("/f", MockResponse::html(PAGE));
        env.origin.route("/app.js", js("1"));
        flip(&api, "bank.test", "no-scripting", true).await;
        let bank = env.origin.https_url("bank.test", "/p");
        let (widget_origin, grand_origin) = (
            env.origin.https_url("widget.test", "/"),
            env.origin.https_url("grand.test", "/"),
        );
        doc(&env, "bank.test", "/p").await;
        sub_ref(&env, "widget.test", "/f", "iframe", &bank)
            .await
            .unwrap();
        doc(&env, "widget.test", "/p").await;
        sub_ref(&env, "grand.test", "/f", "iframe", &widget_origin)
            .await
            .unwrap();
        assert!(was_blocked(
            &sub_ref(&env, "grand.test", "/app.js", "script", &grand_origin).await
        ));
    }
);

/// A hostile origin: answers `304` whenever it is asked conditionally, and once when it is not
/// (it answers `200` otherwise), always with the entity tag `etag`.
fn hostile(env: &TestEnv, path: &str, etag: &str, always_304: bool) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (etag, seen) = (etag.to_string(), Arc::new(AtomicUsize::new(0)));
    env.origin.route_fn(path, move |req| {
        let cond = req.headers.iter().any(|(k, _)| {
            k.eq_ignore_ascii_case("if-none-match") || k.eq_ignore_ascii_case("if-modified-since")
        });
        let n = seen.fetch_add(1, Ordering::SeqCst);
        // the request after the first one it ever served is answered 304 without a condition
        if cond || (always_304 && n >= 1) || n == 1 {
            MockResponse::new(304, "").header("etag", &etag)
        } else {
            MockResponse::html(PAGE).header("etag", &etag)
        }
    });
}

fn conditional_to(env: &TestEnv, path: &str) -> Vec<bool> {
    env.origin
        .requests()
        .iter()
        .filter(|r| r.path() == path)
        .map(|r| {
            r.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
        })
        .collect()
}

// N1: a copy stored under no switch, the switch is turned on, the origin answers 304 to the
// request Argus made unconditional.
e2e_test!(
    an_origin_304_to_an_unconditional_request_never_keeps_an_unshaped_copy,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        // the origin says 304 to the very next request, conditional or not
        hostile(&env, "/h", "\"x\"", false);
        let r = doc(&env, H, "/h").await;
        assert_eq!(r.status().as_u16(), 200);
        let stored = header(&r, "etag");
        flip(&api, H, "no-scripting", true).await;
        // the browser revalidates its (unshaped) copy
        let r = cond_to(&env, "/h", &stored).await;
        // the 304 was not about that copy: the page itself comes, shaped
        assert_eq!(r.status().as_u16(), 200);
        assert!(nonce_only(&csp(&r)), "{:?}", csp(&r));
        let tag = header(&r, "etag");
        assert!(tag.contains("~argus32."), "{tag}");
        assert_eq!(conditional_to(&env, "/h"), vec![false, false, false]);
    }
);

// N1, sticky half: an origin that answers 304 to everything gets no 304 through, and the page
// fails closed instead of keeping the stored copy.
e2e_test!(
    an_origin_that_always_answers_304_fails_closed_under_a_switch,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        hostile(&env, "/h", "\"x\"", true);
        let stored = header(&doc(&env, H, "/h").await, "etag");
        flip(&api, H, "no-scripting", true).await;
        let r = cond_to(&env, "/h", &stored).await;
        assert_eq!(r.status().as_u16(), 502);
        assert!(csp(&r).is_empty());
        // and nothing was marked as revalidated
        assert!(r.headers().get("etag").is_none());
    }
);

// N2: the origin sends a tag that already carries a mark, then a replay of a mark Argus issued.
e2e_test!(an_origin_cannot_forge_the_etag_mark, rules = [], |env| {
    let api = env.proxy.api().await;
    // 1. a bare mark under no switch
    hostile(&env, "/h", "\"x~argus32.0123456789abcdef\"", false);
    let stored = header(&doc(&env, H, "/h").await, "etag");
    flip(&api, H, "no-scripting", true).await;
    let r = cond_to(&env, "/h", &stored).await;
    assert_eq!(r.status().as_u16(), 200, "{stored}");
    assert!(nonce_only(&csp(&r)), "{:?}", csp(&r));
    // a made-up mark sent straight back (a stored copy that never passed through Argus)
    let r = cond_to(&env, "/h", "\"x~argus32.0123456789abcdef\"").await;
    assert_eq!(r.status().as_u16(), 200);
    assert!(nonce_only(&csp(&r)), "{:?}", csp(&r));
    // 2. a replay of a genuine mark (seen through a same-site fetch) while the switch is off
    env.origin
        .route("/g", MockResponse::html(PAGE).header("etag", "\"g\""));
    let genuine = header(&doc(&env, H, "/g").await, "etag");
    assert!(genuine.contains("~argus32."), "{genuine}");
    unflip(&api, H, "no-scripting").await;
    hostile(&env, "/r", &genuine, false);
    let stored = header(&doc(&env, H, "/r").await, "etag");
    assert!(!stored.contains("~argus"), "{stored}");
    flip(&api, H, "no-scripting", true).await;
    let r = cond_to(&env, "/r", &stored).await;
    assert_eq!(r.status().as_u16(), 200, "{stored}");
    assert!(nonce_only(&csp(&r)), "{:?}", csp(&r));
});

// N5: a request that is not a navigation never leaves the browser a copy that a navigation could
// reuse: the cache entry is told apart by the fetch destination.
e2e_test!(
    a_non_navigation_copy_of_a_document_is_set_apart_in_the_cache,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin
            .route("/h", MockResponse::html(PAGE).header("etag", "\"h\""));
        env.origin.route(
            "/j",
            MockResponse::ok("{}").header("content-type", "application/json"),
        );
        flip(&api, H, "no-scripting", true).await;
        let get = |path: &'static str| {
            let env = &env;
            async move {
                env.client()
                    .request(reqwest::Method::GET, &env.origin.https_url(H, path))
                    .header("sec-fetch-dest", "empty")
                    .header("referer", env.origin.https_url(H, "/p"))
                    .send()
                    .await
                    .unwrap()
            }
        };
        let vary = |r: &reqwest::Response| {
            r.headers()
                .get_all("vary")
                .iter()
                .map(|v| v.to_str().unwrap().to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(",")
        };
        assert!(vary(&get("/h").await).contains("sec-fetch-dest"));
        assert!(!vary(&get("/j").await).contains("sec-fetch-dest"));
    }
);
