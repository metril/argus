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
    v.len() == 1 && v[0].starts_with("script-src 'nonce-") && v[0].ends_with("'; object-src 'none'")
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

/// A policy without the `'sha256-...'` source Argus adds for the inline script friendly frames run
/// (see `inject::frame_script`); the hash changes with every build.
fn no_frame_hash(policy: &str) -> String {
    let mut out = String::new();
    let mut rest = policy;
    while let Some(i) = rest.find(" 'sha256-") {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 2..];
        rest = tail.find('\'').map_or("", |e| &tail[e + 1..]);
    }
    out.push_str(rest);
    out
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
        for dest in ["script", "worker", "sharedworker"] {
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
        assert!(nonce_only(&v), "{v:?}");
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
    env.origin.route(
        "/f.woff2",
        MockResponse::ok("font").header("content-type", "font/woff2"),
    );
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
    env.origin.route(
        "/i.png",
        MockResponse::ok("png").header("content-type", "image/png"),
    );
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
    rules = ["||adblock.invalid^", "@@||adblock.invalid^$domain=rw.test"],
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
        assert!(
            v[0].contains("'sha256-"),
            "frames are admitted by hash: {v:?}"
        );
        assert_eq!(
            v.iter().map(|p| no_frame_hash(p)).collect::<Vec<_>>(),
            vec![format!("script-src 'nonce-{n}'; object-src 'none'")],
            "{html}"
        );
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

// ---------------------------------------------------------------------------------------------
// Cache, validators, frames and workers (the per-site switch design: rules A1-A8, B1-B6).
// ---------------------------------------------------------------------------------------------

fn header(r: &reqwest::Response, name: &str) -> String {
    r.headers()
        .get(name)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

fn has_header(r: &reqwest::Response, name: &str) -> bool {
    r.headers().contains_key(name)
}

/// A document request with a validator, as a browser revalidating a stored copy sends it.
async fn cond_to(env: &TestEnv, host: &str, path: &str, etag: &str) -> reqwest::Response {
    env.client()
        .request(reqwest::Method::GET, &env.origin.https_url(host, path))
        .header("sec-fetch-dest", "document")
        .header("sec-fetch-mode", "navigate")
        .header("accept", "text/html")
        .header("if-none-match", etag)
        .send()
        .await
        .expect("conditional document")
}

/// A frame request: `referer` as the browser sends it (or none), `site` its `Sec-Fetch-Site`.
async fn frame(
    env: &TestEnv,
    host: &str,
    path: &str,
    referer: Option<&str>,
    site: &str,
    extra: &[(&str, &str)],
) -> reqwest::Response {
    let mut r = env
        .client()
        .request(reqwest::Method::GET, &env.origin.https_url(host, path))
        .header("sec-fetch-dest", "iframe")
        .header("sec-fetch-site", site);
    if let Some(x) = referer {
        r = r.header("referer", x);
    }
    for (k, v) in extra {
        r = r.header(*k, *v);
    }
    r.send().await.expect("frame")
}

/// A request of any destination, with the headers given.
async fn get(
    env: &TestEnv,
    host: &str,
    path: &str,
    dest: &str,
    extra: &[(&str, &str)],
) -> reqwest::Response {
    let mut r = env
        .client()
        .request(reqwest::Method::GET, &env.origin.https_url(host, path))
        .header("sec-fetch-dest", dest);
    for (k, v) in extra {
        r = r.header(*k, *v);
    }
    r.send().await.expect("request")
}

/// How the origin saw each request to `path`: did it carry a validator or a range?
fn asked_with_conditions(env: &TestEnv, path: &str) -> Vec<bool> {
    env.origin
        .requests()
        .iter()
        .filter(|r| r.path() == path)
        .map(|r| {
            r.headers.iter().any(|(k, _)| {
                [
                    "if-none-match",
                    "if-modified-since",
                    "if-unmodified-since",
                    "if-range",
                    "range",
                ]
                .iter()
                .any(|n| k.eq_ignore_ascii_case(n))
            })
        })
        .collect()
}

const ALL_304_HEADERS: [(&str, &str); 9] = [
    ("cache-control", "max-age=31536000, immutable"),
    ("expires", "Wed, 21 Oct 2037 07:28:00 GMT"),
    ("pragma", "cache"),
    ("content-type", "text/plain"),
    ("content-disposition", "attachment"),
    ("x-content-type-options", "nosniff"),
    ("content-security-policy", "default-src *"),
    ("content-security-policy-report-only", "default-src *"),
    ("permissions-policy", "camera=*"),
];

fn page_with_cache(env: &TestEnv, path: &str, cc: Option<&str>) {
    let mut r = MockResponse::html(PAGE)
        .header("etag", "\"v1\"")
        .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
        .header("expires", "Wed, 21 Oct 2037 07:28:00 GMT");
    if let Some(cc) = cc {
        r = r.header("cache-control", cc);
    }
    env.origin.route(path, r);
}

// I1: a profile with no switch table is served as without the feature: the golden set of headers
// (validators, freshness, a `304`'s own lines, a `304` nobody asked for) is the origin's.
e2e_test!(
    a_profile_without_a_table_is_served_as_without_the_feature,
    rules = [],
    |env| {
        let _api = env.proxy.api().await;
        env.origin.route_fn("/g", |req| {
            if req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
            {
                let mut r = MockResponse::new(304, "").header("etag", "\"g1\"");
                for (k, v) in ALL_304_HEADERS {
                    r = r.header(k, v);
                }
                r
            } else {
                MockResponse::html(PAGE)
                    .header("etag", "\"g1\"")
                    .header("cache-control", "public, max-age=3600")
                    .header("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")
                    .header("expires", "Wed, 21 Oct 2037 07:28:00 GMT")
            }
        });
        env.origin.route("/n", MockResponse::new(304, ""));
        let r = doc(&env, H, "/g").await;
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(header(&r, "cache-control"), "public, max-age=3600");
        assert_eq!(header(&r, "expires"), "Wed, 21 Oct 2037 07:28:00 GMT");
        assert_eq!(header(&r, "last-modified"), "Wed, 21 Oct 2015 07:28:00 GMT");
        assert_eq!(header(&r, "etag"), "W/\"g1\"");
        assert!(!has_header(&r, "clear-site-data"));
        assert_eq!(
            header(&r, "vary"),
            "Sec-Fetch-Dest",
            "main's own Vary, nothing more"
        );
        // the `304` and everything it says reach the browser, whatever the destination
        for dest in ["document", "iframe", "empty", "image"] {
            let r = get(
                &env,
                H,
                "/g",
                dest,
                &[
                    ("if-none-match", "\"g1\""),
                    ("referer", "https://rw.test/p"),
                ],
            )
            .await;
            assert_eq!(r.status().as_u16(), 304, "{dest}");
            for (k, v) in ALL_304_HEADERS {
                if dest == "document" || dest == "iframe" {
                    // a frame's `304` is the one thing the feature-free path already changes
                    // nothing about: the origin's lines go through
                }
                assert_eq!(header(&r, k), v, "{dest} {k}");
            }
        }
        // a `304` to a request that asked about nothing is the origin's too
        assert_eq!(doc(&env, H, "/n").await.status().as_u16(), 304);
        assert_eq!(walks(&env), 0, "no table: not one lookup");
    }
);

// A1/A2, I2/I3: on a profile with a table, a document a switch shapes (or that belongs to a
// switched host) is never stored; every other document is never fresh but keeps its validators.
e2e_test!(
    documents_are_never_stored_under_a_switch_and_never_fresh_elsewhere,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        page_with_cache(&env, "/v", Some("public, max-age=3600"));
        flip(&api, H, "no-scripting", true).await;
        // top-level document of the switched host
        let r = doc(&env, H, "/v").await;
        assert!(nonce_only(&csp(&r)), "{:?}", csp(&r));
        assert_eq!(header(&r, "cache-control"), "no-store");
        for h in ["etag", "last-modified", "expires"] {
            assert!(!has_header(&r, h), "{h}");
        }
        // a frame of another host under it (shaped by the parent's switch)
        let page = env.origin.https_url(H, "/p");
        let r = frame(&env, "child.test", "/v", Some(&page), "cross-site", &[]).await;
        assert!(nonce_only(&csp(&r)));
        assert_eq!(header(&r, "cache-control"), "no-store");
        assert!(!has_header(&r, "etag") && !has_header(&r, "expires"));
        // any destination for the switched host: a `fetch`, an `<object>`, a prefetch, a frame
        for dest in ["empty", "object", "embed", "document", "iframe"] {
            let r = get(&env, H, "/v", dest, &[("sec-purpose", "prefetch")]).await;
            assert_eq!(header(&r, "cache-control"), "no-store", "{dest}");
            assert!(
                !has_header(&r, "etag") && !has_header(&r, "last-modified"),
                "{dest}"
            );
        }
        // another host's document: never fresh, validators kept, `public` kept
        let r = doc(&env, "other.test", "/v").await;
        assert_eq!(header(&r, "cache-control"), "public, no-cache");
        assert!(!has_header(&r, "expires"));
        assert!(has_header(&r, "etag") && has_header(&r, "last-modified"));
        assert!(csp(&r).is_empty());
        // ... for every destination, since a prefetch or a `fetch` may be stored and reused later
        for dest in ["empty", "object", "iframe", "frame", "image"] {
            let r = get(
                &env,
                "other.test",
                "/v",
                dest,
                &[("referer", "https://x.test/")],
            )
            .await;
            assert_eq!(header(&r, "cache-control"), "public, no-cache", "{dest}");
            assert!(!has_header(&r, "expires"), "{dest}");
        }
        // a prefetch of anything document-like that is not a navigation is stored never
        for (name, v) in [
            ("sec-purpose", "prefetch"),
            ("purpose", "prefetch"),
            ("x-moz", "prefetch"),
        ] {
            let r = get(&env, "other.test", "/v", "empty", &[(name, v)]).await;
            assert_eq!(header(&r, "cache-control"), "no-store", "{name}");
            assert!(!has_header(&r, "etag"), "{name}");
        }
        // ... but a speculative navigation (destination document) is a navigation of its host
        let r = get(
            &env,
            "other.test",
            "/v",
            "document",
            &[("sec-purpose", "prefetch")],
        )
        .await;
        assert_eq!(header(&r, "cache-control"), "public, no-cache");
        // the origin's own no-store stays; private stays; no header at all becomes no-cache
        for (path, cc, want) in [
            ("/ns", Some("max-age=60, no-store"), "max-age=60, no-store"),
            (
                "/pv",
                Some("private, max-age=60, stale-while-revalidate=5"),
                "private, no-cache",
            ),
            ("/nh", None, "no-cache"),
        ] {
            page_with_cache(&env, path, cc);
            assert_eq!(
                header(&doc(&env, "other.test", path).await, "cache-control"),
                want
            );
        }
        // what is not a document is left alone
        env.origin.route(
            "/j",
            MockResponse::ok("{}")
                .header("content-type", "application/json")
                .header("cache-control", "max-age=60")
                .header("etag", "\"j\""),
        );
        let r = get(&env, "other.test", "/j", "empty", &[]).await;
        assert_eq!(header(&r, "cache-control"), "max-age=60");
        let r = get(&env, H, "/j", "empty", &[]).await;
        assert_eq!(header(&r, "cache-control"), "max-age=60");
        assert!(has_header(&r, "etag"));
        // a redirect is not a document
        env.origin.route(
            "/r",
            MockResponse::new(301, "")
                .header("location", "/v")
                .header("cache-control", "max-age=600"),
        );
        let r = doc(&env, "other.test", "/r").await;
        assert_eq!(header(&r, "cache-control"), "max-age=600");
        // the switch off again: the table is gone and so is every rule (I1)
        unflip(&api, H, "no-scripting").await;
        let r = doc(&env, H, "/v").await;
        assert_eq!(header(&r, "cache-control"), "public, max-age=3600");
        assert!(has_header(&r, "expires"));
    }
);

// A1: a shaped document is requested whole: nothing the browser held can stand in for it.
e2e_test!(
    a_shaped_document_goes_upstream_with_no_validators_or_range,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        page_with_cache(&env, "/v", None);
        flip(&api, H, "no-scripting", true).await;
        let page = env.origin.https_url(H, "/p");
        let r = env
            .client()
            .request(reqwest::Method::GET, &env.origin.https_url(H, "/v"))
            .header("sec-fetch-dest", "document")
            .header("accept", "text/html")
            .header("if-none-match", "\"v1\"")
            .header("if-modified-since", "Wed, 21 Oct 2037 07:28:00 GMT")
            .header("if-unmodified-since", "Wed, 21 Oct 2037 07:28:00 GMT")
            .header("if-range", "\"v1\"")
            .header("range", "bytes=0-9")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "the whole page, shaped");
        assert!(nonce_only(&csp(&r)));
        let r = frame(
            &env,
            "child.test",
            "/v",
            Some(&page),
            "cross-site",
            &[("if-none-match", "\"v1\""), ("range", "bytes=0-9")],
        )
        .await;
        assert_eq!(r.status().as_u16(), 200);
        // an unswitched host keeps its conditional requests: the origin is asked, and answers 304
        let r = cond_to(&env, "other.test", "/v", "\"v1\"").await;
        assert_eq!(r.status().as_u16(), 200);
        env.origin
            .route("/c", MockResponse::new(304, "").header("etag", "\"v1\""));
        let r = cond_to(&env, "other.test", "/c", "\"v1\"").await;
        assert_eq!(
            r.status().as_u16(),
            304,
            "sites with no switch keep their 304s"
        );
        assert_eq!(asked_with_conditions(&env, "/c"), vec![true]);
        assert_eq!(asked_with_conditions(&env, "/v"), vec![false, false, true]);
    }
);

// A5, I4: a `304` on a profile with a table carries none of the headers a browser merges into
// the stored entry; its etag and the rest stay. Subresources keep their `304`s.
e2e_test!(
    a_304_changes_no_stored_freshness_type_or_policy,
    rules = ["rw.test##.ad:has-text(zzz)"],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route_fn("/d", |req| {
            if req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
            {
                let mut r = MockResponse::new(304, "")
                    .header("etag", "\"d1\"")
                    .header("x-kept", "yes");
                for (k, v) in ALL_304_HEADERS {
                    r = r.header(k, v);
                }
                r
            } else {
                MockResponse::html(PAGE).header("etag", "\"d1\"")
            }
        });
        flip(&api, "elsewhere.test", "no-scripting", true).await;
        for dest in ["document", "iframe", "empty", "image", "style", "script"] {
            let r = get(
                &env,
                H,
                "/d",
                dest,
                &[("if-none-match", "\"d1\""), ("referer", "https://x.test/p")],
            )
            .await;
            assert_eq!(r.status().as_u16(), 304, "{dest}");
            for (k, _) in ALL_304_HEADERS {
                assert!(!has_header(&r, k), "{dest}: {k}");
            }
            assert_eq!(header(&r, "etag"), "\"d1\"", "{dest}");
            assert_eq!(header(&r, "x-kept"), "yes", "{dest}");
        }
    }
);

// A3, I5: a `304` to a request whose validators Argus took off is never passed on, and the origin
// is asked once. A request that carried none is not Argus's doing: its `304` is the origin's.
e2e_test!(
    a_304_to_a_request_that_asked_about_nothing_becomes_a_502,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin
            .route("/h", MockResponse::new(304, "").header("etag", "\"x\""));
        flip(&api, H, "no-scripting", true).await;
        // top-level document of the switched host: the browser's validator is dropped, the
        // origin answers 304 anyway
        let r = cond_to(&env, H, "/h", "\"x\"").await;
        assert_eq!(r.status().as_u16(), 502);
        assert_eq!(
            asked_with_conditions(&env, "/h"),
            vec![false],
            "one request, unconditional"
        );
        // a frame shaped by its parent
        let page = env.origin.https_url(H, "/p");
        let r = frame(
            &env,
            "child.test",
            "/h",
            Some(&page),
            "cross-site",
            &[("if-none-match", "\"x\"")],
        )
        .await;
        assert_eq!(r.status().as_u16(), 502);
        assert_eq!(asked_with_conditions(&env, "/h"), vec![false, false]);
        // a request Argus took nothing off (no validators sent): the origin's own answer, even a
        // `304` to a plain GET (an API that says "no change")
        let r = get(&env, "other.test", "/h", "empty", &[]).await;
        assert_eq!(r.status().as_u16(), 304);
        let r = doc(&env, H, "/h").await;
        assert_eq!(r.status().as_u16(), 304, "nothing was stripped from it");
        // a request that did ask is answered as the origin answered
        let r = cond_to(&env, "other.test", "/h", "\"x\"").await;
        assert_eq!(r.status().as_u16(), 304);
        let r = frame(
            &env,
            "other.test",
            "/h",
            Some("https://x.test/"),
            "cross-site",
            &[("if-none-match", "\"x\"")],
        )
        .await;
        assert_eq!(
            r.status().as_u16(),
            304,
            "an unswitched frame keeps its 304"
        );
        assert_eq!(
            asked_with_conditions(&env, "/h"),
            vec![false, false, false, false, true, true]
        );
    }
);

// B1, I6: a top-level document answers to its own host only; nothing recorded by frames
// touches it, and it records nothing.
e2e_test!(
    a_top_level_document_uses_only_its_own_hosts_switches,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/f", MockResponse::html(PAGE));
        flip(&api, "t.test", "no-scripting", true).await;
        let t = env.origin.https_url("t.test", "/p");
        // s.test is framed under the switched page ...
        let r = frame(&env, "s.test", "/f", Some(&t), "cross-site", &[]).await;
        assert!(nonce_only(&csp(&r)));
        // ... and then opened on its own: no policy
        let r = doc(&env, "s.test", "/f").await;
        assert!(csp(&r).is_empty(), "{:?}", csp(&r));
        // a top-level navigation to the switched host writes nothing for others: a frame of
        // u.test under a page nobody switched stays free
        doc(&env, "t.test", "/f").await;
        let r = frame(
            &env,
            "u.test",
            "/f",
            Some(&env.origin.https_url("v.test", "/p")),
            "cross-site",
            &[],
        )
        .await;
        assert!(csp(&r).is_empty());
        // s.test under an unrelated page is not switched either
        let r = frame(
            &env,
            "s.test",
            "/f",
            Some(&env.origin.https_url("evil.test", "/p")),
            "cross-site",
            &[],
        )
        .await;
        assert!(csp(&r).is_empty());
    }
);

// B2/B3, I7: a frame gets its own switches, its parent's and what was recorded for the parent's
// origin: a grandchild follows the tab, and nothing a later page does lifts it.
e2e_test!(
    a_grandchild_frame_inherits_through_its_parents_origin_and_nothing_lifts_it,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/f", MockResponse::html(PAGE));
        env.origin.route("/app.js", js("1"));
        flip(&api, "t.test", "no-scripting", true).await;
        let t = env.origin.https_url("t.test", "/p");
        let w_origin = env.origin.https_url("w.test", "/");
        let g_origin = env.origin.https_url("g.test", "/");
        doc(&env, "t.test", "/f").await;
        // t -> w (Referer: t's page) -> g (Referer: w's origin only, as a cross-origin one is sent)
        assert!(nonce_only(&csp(&frame(
            &env,
            "w.test",
            "/f",
            Some(&t),
            "cross-site",
            &[]
        )
        .await)));
        let g = frame(&env, "g.test", "/f", Some(&w_origin), "cross-site", &[]).await;
        assert!(nonce_only(&csp(&g)), "{:?}", csp(&g));
        // w opened on its own, and framed by an unrelated page: g under w is judged just the same
        assert!(csp(&doc(&env, "w.test", "/f").await).is_empty());
        let evil = env.origin.https_url("evil.test", "/p");
        assert!(csp(&frame(&env, "w.test", "/f", Some(&evil), "cross-site", &[]).await).is_empty());
        let g = frame(&env, "g.test", "/f", Some(&w_origin), "cross-site", &[]).await;
        assert!(nonce_only(&csp(&g)), "nothing lifted it: {:?}", csp(&g));
        // the switch is off for t: the record does not undo a direct parent's own switch, and a
        // frame of a site nothing ever recorded is free
        let free = frame(
            &env,
            "free.test",
            "/f",
            Some(&g_origin.replace("g.test", "other.test")),
            "cross-site",
            &[],
        )
        .await;
        assert!(csp(&free).is_empty());
        // the direct parent's own switch never needs the record
        flip(&api, "w2.test", "no-scripting", true).await;
        let w2 = env.origin.https_url("w2.test", "/p");
        assert!(nonce_only(&csp(&frame(
            &env,
            "x.test",
            "/f",
            Some(&w2),
            "cross-site",
            &[]
        )
        .await)));
    }
);

// B4: a switched page that withholds the Referer from its frames: they cannot be tied to a
// parent, so the device's register of such pages stands in (header, meta tag, iframe attribute).
async fn withholds(env: &TestEnv, page_html: String, policy_header: Option<&str>) {
    let api = env.proxy.api().await;
    env.origin.route("/f", MockResponse::html(PAGE));
    let mut r = MockResponse::html(page_html);
    if let Some(p) = policy_header {
        r = r.header("referrer-policy", p);
    }
    env.origin.route("/t", r);
    flip(&api, "t.test", "no-scripting", true).await;
    // control: before the page is served, a Referer-less cross-site frame is free
    let r = frame(env, "w.test", "/f", None, "cross-site", &[]).await;
    assert!(csp(&r).is_empty(), "{:?}", csp(&r));
    let html = text(doc(env, "t.test", "/t").await).await;
    assert!(html.contains("<iframe"), "{html}");
    let r = frame(env, "w.test", "/f", None, "cross-site", &[]).await;
    assert!(nonce_only(&csp(&r)), "{:?}", csp(&r));
    // a same-origin frame with no Referer is judged by its own origin, not by the register
    let r = frame(
        env,
        "free.test",
        "/f",
        Some(&env.origin.https_url("free.test", "/")),
        "same-origin",
        &[],
    )
    .await;
    assert!(nonce_only(&csp(&r)) || csp(&r).is_empty());
}

e2e_test!(a_no_referrer_header_registers_the_page, rules = [], |env| {
    withholds(
        &env,
        "<!doctype html><title>t</title><iframe src=\"/f\"></iframe>".into(),
        Some("no-referrer"),
    )
    .await;
});

e2e_test!(a_no_referrer_meta_registers_the_page, rules = [], |env| {
    withholds(
        &env,
        "<!doctype html><meta name=\"referrer\" content=\"same-origin\"><title>t</title><iframe src=\"/f\"></iframe>".into(),
        None,
    )
    .await;
});

e2e_test!(
    a_no_referrer_iframe_attribute_registers_the_page,
    rules = [],
    |env| {
        withholds(
        &env,
        "<!doctype html><title>t</title><iframe referrerpolicy=\"no-referrer\" src=\"/f\"></iframe>".into(),
        None,
    )
    .await;
    }
);

// B6, I8: a script or font request is blocked on the literal Referer host only (a subset of what
// the page's own policy blocks); a font fetched by a CDN stylesheet is the CSP's to stop.
e2e_test!(
    requests_are_judged_by_the_referer_host_only,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/app.js", js("1"));
        env.origin.route(
            "/f.woff2",
            MockResponse::ok("font").header("content-type", "font/woff2"),
        );
        env.origin.route(
            "/a.css",
            MockResponse::ok("@font-face{}").header("content-type", "text/css"),
        );
        env.origin.route("/f", MockResponse::html(PAGE));
        flip(&api, H, "no-remote-fonts", true).await;
        flip(&api, H, "no-scripting", true).await;
        let page = env.origin.https_url(H, "/p");
        let sheet = env.origin.https_url("cdn.test", "/a.css");
        // the page's document carries the font policy
        let d = csp(&doc(&env, H, "/f").await);
        assert!(d.iter().any(|p| p.contains("font-src 'none'")), "{d:?}");
        // the stylesheet is loaded by the page, the font by the stylesheet (Referer: the sheet)
        let r = sub_ref(&env, "cdn.test", "/a.css", "style", &page).await;
        assert!(!was_blocked(&r));
        let r = sub_ref(&env, "cdn.test", "/f.woff2", "font", &sheet).await;
        assert!(
            !was_blocked(&r),
            "not on the request side: the CSP stops it"
        );
        // the font the page itself asks for names the page
        let r = sub_ref(&env, "cdn.test", "/f.woff2", "font", &page).await;
        assert!(was_blocked(&r));
        // no Referer: not blocked on the request side either (the CSP covers it)
        let r = get(
            &env,
            "cdn.test",
            "/app.js",
            "script",
            &[("sec-fetch-site", "cross-site")],
        )
        .await;
        assert!(!was_blocked(&Ok(r)));
        // a recorded frame does not widen it: g.test's script names g.test
        let r = frame(&env, "g.test", "/f", Some(&page), "cross-site", &[]).await;
        assert!(
            csp(&r).iter().any(|p| p.starts_with("script-src 'nonce-")),
            "{:?}",
            csp(&r)
        );
        let r = sub_ref(
            &env,
            "cdn.test",
            "/app.js",
            "script",
            &env.origin.https_url("g.test", "/"),
        )
        .await;
        assert!(
            !was_blocked(&r),
            "the map is for the page's policy, never the request side"
        );
        let r = sub_ref(&env, "cdn.test", "/app.js", "script", &page).await;
        assert!(was_blocked(&r));
    }
);

// A7, I10: a worker script under a document switch is the neutral worker, never a refusal, with
// or without the guard and its exempt list; and no worker script is ever fresh.
e2e_test!(
    a_service_worker_script_under_a_switch_is_the_neutral_worker,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route(
            "/sw.js",
            js("self.real=1")
                .header("cache-control", "max-age=86400")
                .header("etag", "\"s1\""),
        );
        let worker = |host: &'static str, page: &'static str| {
            let url = env.origin.https_url(host, "/sw.js");
            let page = env.origin.https_url(page, "/p");
            let c = env.client();
            async move {
                c.request(reqwest::Method::GET, &url)
                    .header("service-worker", "script")
                    .header("sec-fetch-dest", "serviceworker")
                    .header("referer", page)
                    .send()
                    .await
                    .unwrap()
            }
        };
        let neutral = |r: &reqwest::Response| {
            header(r, "x-adblock-note") == "service worker neutralised by a site switch"
        };
        flip(&api, H, "no-scripting", true).await;
        for (guard, exempt) in [
            (true, vec![]),
            (false, vec![]),
            (true, vec![H.to_string()]),
            (false, vec![H.to_string()]),
        ] {
            env.proxy.ctx.set_guard_service_workers(guard);
            env.proxy
                .ctx
                .set_guard_service_workers_exempt(exempt.clone());
            let r = worker(H, H).await;
            assert_eq!(r.status().as_u16(), 200, "{guard} {exempt:?}");
            assert!(neutral(&r), "{guard} {exempt:?}");
            assert_eq!(header(&r, "cache-control"), "no-store");
            let body = r.text().await.unwrap();
            assert!(
                body.contains("unregister()") && !body.contains("self.real"),
                "{body}"
            );
        }
        // only `no-scripting` is a boundary: a font or cosmetic switch, or a pop-up one, leaves
        // the worker alone
        flip(&api, "fonts.test", "no-remote-fonts", true).await;
        flip(&api, "cosm.test", "no-cosmetic-filtering", true).await;
        flip(&api, "pop.test", "no-popups", true).await;
        env.proxy.ctx.set_guard_service_workers(false);
        for h in ["fonts.test", "cosm.test", "pop.test"] {
            let r = worker(h, h).await;
            assert!(!neutral(&r), "{h}");
            assert_eq!(r.text().await.unwrap(), "self.real=1", "{h}");
        }
        // the `Referer` page's own switch counts (Chromium sends it)
        assert!(neutral(&worker("other.test", H).await));
        // nothing recorded from other pages does: a site framed by the switched page (recorded for
        // its origin) keeps its own top-level worker
        env.origin.route("/f", MockResponse::html(PAGE));
        let page = env.origin.https_url(H, "/p");
        assert!(nonce_only(&csp(&frame(
            &env,
            "yt.test",
            "/f",
            Some(&page),
            "cross-site",
            &[]
        )
        .await)));
        let r = worker("yt.test", "yt.test").await;
        assert!(!neutral(&r), "a top-level site's worker is its own");
        assert_eq!(r.text().await.unwrap(), "self.real=1");
        // an unrelated site's worker passes, with its freshness removed (updateViaCache: all)
        let r = worker("other.test", "other.test").await;
        assert!(!neutral(&r));
        assert_eq!(header(&r, "cache-control"), "no-cache");
        assert_eq!(header(&r, "etag"), "\"s1\"");
        assert_eq!(r.text().await.unwrap(), "self.real=1");
        // and the guard still neutralises it on its own terms
        env.proxy.ctx.set_guard_service_workers(true);
        let r = worker("other.test", "other.test").await;
        assert_eq!(header(&r, "x-adblock-note"), "service worker neutralised");
    }
);

// A8: every document a switch shapes unregisters the site's workers, guard or exempt list aside.
e2e_test!(
    a_shaped_document_unregisters_the_sites_workers,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.proxy.ctx.set_guard_service_workers(false);
        env.proxy
            .ctx
            .set_guard_service_workers_exempt(vec![H.into(), "child.test".into()]);
        env.origin.route("/p", MockResponse::html(PAGE));
        let html = text(doc(&env, H, "/p").await).await;
        assert!(!html.contains("\"sw\":1"), "{html}");
        flip(&api, H, "no-scripting", true).await;
        let html = text(doc(&env, H, "/p").await).await;
        assert!(html.contains("\"sw\":1"), "{html}");
        // a frame the switch reaches too
        let r = frame(
            &env,
            "child.test",
            "/p",
            Some(&env.origin.https_url(H, "/p")),
            "cross-site",
            &[],
        )
        .await;
        assert!(text(r).await.contains("\"sw\":1"));
        // a document nothing shapes is left alone
        assert!(!text(doc(&env, "other.test", "/p").await)
            .await
            .contains("\"sw\":1"));
    }
);

// A6: the HTTP cache of an origin is cleared once when a switch turns on for it; never storage
// or cookies, never on a `304`, never over plain HTTP (not exercised here), once per transition.
e2e_test!(
    the_cache_is_cleared_once_when_a_switch_turns_on,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/p", MockResponse::html(PAGE));
        env.origin
            .route("/c", MockResponse::new(304, "").header("etag", "\"c\""));
        let csd = |r: &reqwest::Response| header(r, "clear-site-data");
        assert_eq!(
            csd(&doc(&env, H, "/p").await),
            "",
            "nothing on: nothing cleared"
        );
        flip(&api, H, "no-scripting", true).await;
        assert_eq!(csd(&doc(&env, H, "/p").await), "\"cache\"");
        assert_eq!(csd(&doc(&env, H, "/p").await), "", "once");
        // a frame is its own record (a browser may keep a separate cache for it)
        let page = env.origin.https_url("t.test", "/p");
        let r = frame(&env, H, "/p", Some(&page), "cross-site", &[]).await;
        assert_eq!(csd(&r), "\"cache\"");
        assert_eq!(
            csd(&frame(&env, H, "/p", Some(&page), "cross-site", &[]).await),
            ""
        );
        // a frame that is only shaped by its parent (no switch of its own host) is cleared too:
        // a copy of it stored before any switch would be used without asking, under the policy
        // of no page
        let parent = env.origin.https_url(H, "/p");
        let r = frame(&env, "child.test", "/p", Some(&parent), "cross-site", &[]).await;
        assert!(nonce_only(&csp(&r)));
        assert_eq!(csd(&r), "\"cache\"");
        let r = frame(&env, "child.test", "/p", Some(&parent), "cross-site", &[]).await;
        assert_eq!(csd(&r), "", "once per origin and kind of document");
        // a subresource never does
        assert_eq!(csd(&get(&env, H, "/p", "empty", &[]).await), "");
        // a font or cosmetic switch alone clears nothing (it is not a boundary)
        flip(&api, "fonts.test", "no-remote-fonts", true).await;
        flip(&api, "cosm.test", "no-cosmetic-filtering", true).await;
        assert_eq!(csd(&doc(&env, "fonts.test", "/p").await), "");
        assert_eq!(csd(&doc(&env, "cosm.test", "/p").await), "");
        // off and on again while other switches keep the table: copies stored in between are
        // never fresh, so nothing is cleared again
        unflip(&api, H, "no-scripting").await;
        assert_eq!(csd(&doc(&env, H, "/p").await), "");
        flip(&api, H, "no-scripting", true).await;
        assert_eq!(csd(&doc(&env, H, "/p").await), "");
        // the last switch off: pages are served as without the feature (and stored fresh); on
        // again, the origin is cleared once more
        unflip(&api, H, "no-scripting").await;
        unflip(&api, "fonts.test", "no-remote-fonts").await;
        unflip(&api, "cosm.test", "no-cosmetic-filtering").await;
        assert_eq!(csd(&doc(&env, H, "/p").await), "");
        flip(&api, H, "no-scripting", true).await;
        let r = doc(&env, H, "/p").await;
        assert_eq!(csd(&r), "\"cache\"");
        let v: Vec<_> = r.headers().get_all("clear-site-data").iter().collect();
        assert_eq!(v.len(), 1);
        // never on a 304 (a frame of the switched host asking with a validator is a 502, an
        // unswitched host's 304 carries none)
        flip(&api, "fresh.test", "no-scripting", true).await;
        let r = cond_to(&env, "other.test", "/c", "\"c\"").await;
        assert_eq!(r.status().as_u16(), 304);
        assert_eq!(csd(&r), "");
    }
);

// The earlier regression: the policy never admits the page's own scripts, only Argus's, and the
// site's own `frame-ancestors` survives a revalidation (E=0 frame `304`: its CSP lines are dropped
// so the stored ones stand).
e2e_test!(
    a_304_for_an_unswitched_frame_keeps_the_stored_policy,
    rules = ["rw.test##.ad:has-text(zzz)"],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route_fn("/d", |req| {
            if req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
            {
                MockResponse::new(304, "").header("etag", "\"d1\"").header(
                    "content-security-policy",
                    "default-src *; frame-ancestors *",
                )
            } else {
                MockResponse::html(PAGE)
                    .header("etag", "\"d1\"")
                    .header("content-security-policy", "frame-ancestors 'self'")
            }
        });
        flip(&api, "elsewhere.test", "no-scripting", true).await;
        let r = frame(&env, H, "/d", Some("https://x.test/"), "cross-site", &[]).await;
        assert!(
            csp(&r).contains(&"frame-ancestors 'self'".to_string()),
            "{:?}",
            csp(&r)
        );
        let r = frame(
            &env,
            H,
            "/d",
            Some("https://x.test/"),
            "cross-site",
            &[("if-none-match", "W/\"d1\"")],
        )
        .await;
        assert_eq!(r.status().as_u16(), 304);
        assert!(csp(&r).is_empty(), "{:?}", csp(&r));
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
        assert_eq!(
            csp(&r),
            vec!["script-src 'none'; object-src 'none'".to_string()]
        );
    }
);

// N3: while shaping is suppressed for an origin (the engine off, a listener off, Argus off for the
// site) its documents leave Argus with the origin's own caching and may be stored. The origin is
// then no longer "cleared": the first shaped document response after shaping is back sends
// `Clear-Site-Data: "cache"` again, once.
async fn clears_again_after(
    env: &TestEnv,
    suppress: impl AsyncFn(&TestEnv),
    resume: impl AsyncFn(&TestEnv),
    host: &str,
) {
    let api = env.proxy.api().await;
    env.origin.route(
        "/p",
        MockResponse::html(PAGE).header("cache-control", "max-age=3600"),
    );
    let csd = |r: &reqwest::Response| header(r, "clear-site-data");
    flip(&api, host, "no-scripting", true).await;
    assert_eq!(csd(&doc(env, host, "/p").await), "\"cache\"");
    assert_eq!(csd(&doc(env, host, "/p").await), "", "once");
    let parent = env.origin.https_url("t.test", "/p");
    assert_eq!(
        csd(&frame(env, host, "/p", Some(&parent), "cross-site", &[]).await),
        "\"cache\""
    );
    assert_eq!(
        csd(&frame(env, host, "/p", Some(&parent), "cross-site", &[]).await),
        ""
    );
    suppress(env).await;
    let r = doc(env, host, "/p").await;
    assert_eq!(
        header(&r, "cache-control"),
        "no-cache",
        "R1: not shaped, but never fresh while `no-scripting` is on somewhere"
    );
    assert!(csp(&r).is_empty() && csd(&r).is_empty());
    let _ = frame(env, host, "/p", Some(&parent), "cross-site", &[]).await;
    resume(env).await;
    assert_eq!(
        csd(&doc(env, host, "/p").await),
        "\"cache\"",
        "the stored copy is cleared again"
    );
    assert_eq!(csd(&doc(env, host, "/p").await), "", "and once");
    // the frame record is forgotten the same way
    assert_eq!(
        csd(&frame(env, host, "/p", Some(&parent), "cross-site", &[]).await),
        "\"cache\""
    );
}

e2e_test!(
    an_origin_is_cleared_again_after_the_engine_was_off,
    rules = [],
    |env| {
        clears_again_after(
            &env,
            async |e| e.proxy.engine.set_enabled(false),
            async |e| e.proxy.engine.set_enabled(true),
            H,
        )
        .await;
    }
);

e2e_test!(
    an_origin_is_cleared_again_after_argus_was_off_for_the_site,
    rules = ["||adblock.invalid^", "@@||adblock.invalid^$domain=rw.test"],
    |env| {
        // (the rule text decides: replace it to turn Argus off for the site, then on again)
        let off = ["||adblock.invalid^", "@@||adblock.invalid^$domain=rw.test"];
        let on = ["||adblock.invalid^"];
        env.proxy.install_rules(&on);
        clears_again_after(
            &env,
            async |e| e.proxy.install_rules(&off),
            async |e| e.proxy.install_rules(&on),
            H,
        )
        .await;
    }
);

// A listener with ad blocking off shapes nothing (no policy, no Cache-Control, no clear), and
// leaves its origins "not cleared" like the other suppressions.
#[tokio::test]
async fn a_listener_with_blocking_off_is_never_shaped() {
    use e2e::EntryMode;
    let env = TestEnv::start_tweaked(EntryMode::Explicit, &[], &|c| {
        c.proxy.explicit.enable_adblock = Some(false);
    })
    .await;
    let api = env.proxy.api().await;
    env.origin.route(
        "/p",
        MockResponse::html(PAGE).header("cache-control", "max-age=3600"),
    );
    flip(&api, H, "no-scripting", true).await;
    let r = doc(&env, H, "/p").await;
    assert_eq!(
        header(&r, "cache-control"),
        "no-cache",
        "R1: never fresh, nothing else"
    );
    assert!(csp(&r).is_empty());
    assert!(!has_header(&r, "clear-site-data"));
}

// ---------------------------------------------------------------------------------------------
// Scope: only `no-scripting` is a security boundary; the master switch outranks every switch.
// ---------------------------------------------------------------------------------------------

/// Is a `Referer`-less cross-site frame shaped (is the device's register set)?
async fn referless_frame_is_shaped(env: &TestEnv) -> bool {
    !csp(&frame(env, "w.test", "/f", None, "cross-site", &[]).await).is_empty()
}

fn worker_request(env: &TestEnv, url: String, referer: String) -> reqwest::RequestBuilder {
    env.client()
        .request(reqwest::Method::GET, &url)
        .header("service-worker", "script")
        .header("sec-fetch-dest", "serviceworker")
        .header("referer", referer)
}

// A fonts switch and a cosmetic switch, even for every site, get A2 only: never fresh, validators
// kept, `304`s allowed (with the browser-merged lines stripped); no `no-store`, no
// `Clear-Site-Data`, no unregistering, no neutral worker, no own-host policy on a fetch.
e2e_test!(
    a_fonts_or_cosmetic_switch_gets_only_a_never_fresh_copy,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.proxy.ctx.set_guard_service_workers(false);
        flip(&api, "*", "no-remote-fonts", true).await;
        flip(&api, "*", "no-cosmetic-filtering", true).await;
        page_with_cache(&env, "/v", Some("public, max-age=3600"));
        env.origin
            .route("/c", MockResponse::new(304, "").header("etag", "\"v1\""));
        env.origin.route(
            "/i.svg",
            MockResponse::ok("<svg xmlns=\"http://www.w3.org/2000/svg\"/>")
                .header("content-type", "image/svg+xml")
                .header("cache-control", "max-age=600")
                .header("etag", "\"s\""),
        );
        env.origin.route(
            "/sw.js",
            js("self.real=1").header("cache-control", "max-age=86400"),
        );
        let page = env.origin.https_url(H, "/p");
        // top-level document and a frame: the policies of the switches, a never-fresh copy
        let r = doc(&env, H, "/v").await;
        assert_eq!(csp(&r), vec!["font-src 'none'".to_string()]);
        assert_eq!(header(&r, "cache-control"), "public, no-cache");
        assert!(has_header(&r, "etag") && has_header(&r, "last-modified"));
        assert!(!has_header(&r, "expires") && !has_header(&r, "clear-site-data"));
        let r = frame(&env, "child.test", "/v", Some(&page), "cross-site", &[]).await;
        assert_eq!(header(&r, "cache-control"), "public, no-cache");
        assert!(!has_header(&r, "clear-site-data"));
        assert!(
            !text(r).await.contains("\"sw\":1"),
            "no worker is unregistered for a font or cosmetic switch"
        );
        // the validators go upstream and a `304` is allowed
        let r = cond_to(&env, H, "/c", "\"v1\"").await;
        assert_eq!(r.status().as_u16(), 304);
        let r = frame(
            &env,
            "child.test",
            "/c",
            Some(&page),
            "cross-site",
            &[("if-none-match", "\"v1\"")],
        )
        .await;
        assert_eq!(r.status().as_u16(), 304);
        assert_eq!(asked_with_conditions(&env, "/c"), vec![true, true]);
        // an `<img>` SVG, a prefetch and a `fetch` of a document: never fresh, never `no-store`
        let r = get(&env, H, "/i.svg", "image", &[]).await;
        assert_eq!(header(&r, "cache-control"), "no-cache");
        assert_eq!(header(&r, "etag"), "\"s\"");
        let r = get(&env, H, "/v", "empty", &[("sec-purpose", "prefetch")]).await;
        assert_eq!(header(&r, "cache-control"), "public, no-cache");
        assert!(has_header(&r, "etag"));
        assert!(csp(&r).is_empty(), "no own-host policy: {:?}", csp(&r));
        // the worker is the site's own, as it sent it
        let r = worker_request(
            &env,
            env.origin.https_url(H, "/sw.js"),
            env.origin.https_url(H, "/p"),
        )
        .send()
        .await
        .unwrap();
        assert!(!has_header(&r, "x-adblock-note"));
        assert_eq!(header(&r, "cache-control"), "max-age=86400");
        assert_eq!(r.text().await.unwrap(), "self.real=1");
    }
);

// `no-scripting` for every site (what uBO's "My rules" can say): every origin is cleared once,
// every worker is replaced, every document unregisters; and a flood of other origins, or the
// restart a `PageTracker` test covers, never makes the record forget one.
e2e_test!(
    a_scripting_switch_for_every_site_clears_each_origin_once,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.proxy.ctx.set_guard_service_workers(false);
        env.origin.route("/p", MockResponse::html(PAGE));
        env.origin.route("/sw.js", js("self.real=1"));
        flip(&api, "*", "no-scripting", true).await;
        let csd = |r: &reqwest::Response| header(r, "clear-site-data");
        for h in ["a.test", "b.test", "victim.test"] {
            assert_eq!(csd(&doc(&env, h, "/p").await), "\"cache\"", "{h}");
        }
        // framing many other origins does not make a victim's record go
        for i in 0..300 {
            let r = frame(
                &env,
                &format!("s{i}.evil.test"),
                "/p",
                Some("https://evil.test/"),
                "cross-site",
                &[],
            )
            .await;
            assert_eq!(
                csd(&r),
                "\"cache\"",
                "frame {i}: {} {:?}",
                r.status(),
                r.headers()
            );
        }
        for h in ["a.test", "b.test", "victim.test"] {
            assert_eq!(csd(&doc(&env, h, "/p").await), "", "{h} again");
        }
        // every document unregisters, every worker is the neutral one
        assert!(text(doc(&env, "a.test", "/p").await)
            .await
            .contains("\"sw\":1"));
        for h in ["a.test", "victim.test"] {
            let r = worker_request(
                &env,
                env.origin.https_url(h, "/sw.js"),
                env.origin.https_url(h, "/p"),
            )
            .send()
            .await
            .unwrap();
            assert_eq!(
                header(&r, "x-adblock-note"),
                "service worker neutralised by a site switch",
                "{h}"
            );
        }
        // every document-like response of every host is never stored (an `<img>` SVG too)
        env.origin.route(
            "/i.svg",
            MockResponse::ok("<svg xmlns=\"http://www.w3.org/2000/svg\"/>")
                .header("content-type", "image/svg+xml")
                .header("etag", "\"s\""),
        );
        let r = get(&env, "a.test", "/i.svg", "image", &[]).await;
        assert_eq!(header(&r, "cache-control"), "no-store");
        assert!(!has_header(&r, "etag"));
    }
);

// B4 by construction: a document served under `no-scripting` puts the device in the no-referrer
// register whatever its headers, markup or redirects say, and a cross-site frame request that
// carries no `Referer` is shaped while the register is set. Nothing about the page is consulted,
// so no way of making frames lose the `Referer` (policy header, meta tag, attribute, `data:`
// frame, entity encoding, meta refresh, redirect, a body Argus cannot read) can lift the switch.
// One test per way, each its own environment (the register is per device).
async fn registers_after(env: &TestEnv, page: MockResponse) -> bool {
    let api = env.proxy.api().await;
    env.origin.route("/f", MockResponse::html(PAGE));
    env.origin.route("/t", page);
    flip(&api, "t.test", "no-scripting", true).await;
    assert!(
        !referless_frame_is_shaped(env).await,
        "control: nothing registered yet"
    );
    let page = doc(env, "t.test", "/t").await;
    assert!(!csp(&page).is_empty());
    referless_frame_is_shaped(env).await
}

e2e_test!(
    a_page_that_sends_its_referer_registers_too,
    rules = [],
    |env| {
        let page = MockResponse::html("<!doctype html><meta name=referrer content=origin><iframe referrerpolicy=origin src=\"/f\"></iframe>")
            .header("referrer-policy", "strict-origin-when-cross-origin");
        assert!(registers_after(&env, page).await);
    }
);

e2e_test!(a_page_with_no_frames_registers_too, rules = [], |env| {
    assert!(registers_after(&env, MockResponse::html("<!doctype html><title>t</title>")).await);
});

e2e_test!(
    an_entity_encoded_data_frame_registers_the_page,
    rules = [],
    |env| {
        let w = env.origin.https_url("w.test", "/f");
        let page = MockResponse::html(format!(
            "<!doctype html><iframe src=\"&#100;ata:text/html,&lt;iframe src='{w}'&gt;&lt;/iframe&gt;\"></iframe>"
        ));
        assert!(registers_after(&env, page).await);
    }
);

e2e_test!(
    an_entity_encoded_referrer_meta_registers_the_page,
    rules = [],
    |env| {
        let page = MockResponse::html(
            "<!doctype html><meta name=\"referrer\" content=\"no&#45;referrer\"><iframe src=\"/f\"></iframe>",
        );
        assert!(registers_after(&env, page).await);
    }
);

e2e_test!(
    a_meta_refresh_to_data_registers_the_page,
    rules = [],
    |env| {
        let w = env.origin.https_url("w.test", "/f");
        let page = MockResponse::html(format!(
        "<!doctype html><meta http-equiv=refresh content=\"0;url=data:text/html,<iframe src='{w}'></iframe>\">"
    ));
        assert!(registers_after(&env, page).await);
    }
);

e2e_test!(a_srcdoc_frame_registers_the_page, rules = [], |env| {
    let w = env.origin.https_url("w.test", "/f");
    let page = MockResponse::html(format!(
        "<!doctype html><iframe srcdoc=\"<iframe src='{w}'></iframe>\"></iframe>"
    ));
    assert!(registers_after(&env, page).await);
});

e2e_test!(a_no_transform_switched_page_registers, rules = [], |env| {
    env.proxy.ctx.set_respect_no_transform(true);
    let page = MockResponse::html("<!doctype html><iframe src=\"/f\"></iframe>")
        .header("cache-control", "no-transform");
    assert!(registers_after(&env, page).await);
});

e2e_test!(
    a_switched_page_in_a_coding_argus_cannot_read_registers,
    rules = [],
    |env| {
        let page = MockResponse::html("<!doctype html><iframe src=\"/f\"></iframe>")
            .header("content-encoding", "x-weird");
        assert!(registers_after(&env, page).await);
    }
);

// N1: a frame of a switched page answers with a redirect that carries `Referrer-Policy:
// no-referrer`: whatever the browser then sends to the next hop (no `Referer`, cross-site), it is
// switched.
e2e_test!(
    a_no_referrer_redirect_from_a_frame_of_a_switched_page_is_followed_by_a_switched_frame,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/f", MockResponse::html(PAGE));
        env.origin.route(
            "/r",
            MockResponse::new(302, "")
                .header("location", &env.origin.https_url("ad2.test", "/f"))
                .header("referrer-policy", "no-referrer"),
        );
        env.origin.route(
            "/t",
            MockResponse::html("<iframe src=\"https://ad.test/r\"></iframe>"),
        );
        flip(&api, "t.test", "no-scripting", true).await;
        let t = env.origin.https_url("t.test", "/t");
        doc(&env, "t.test", "/t").await;
        let hop1 = frame(&env, "ad.test", "/r", Some(&t), "cross-site", &[]).await;
        assert_eq!(hop1.status().as_u16(), 302);
        let hop2 = frame(&env, "ad2.test", "/f", None, "cross-site", &[]).await;
        assert!(nonce_only(&csp(&hop2)), "{:?}", csp(&hop2));
    }
);

// Only a document under `no-scripting` registers: a fonts-only or cosmetic-only page, an
// unswitched page and a subresource do not.
e2e_test!(only_a_scripting_document_registers, rules = [], |env| {
    let api = env.proxy.api().await;
    env.origin.route("/f", MockResponse::html(PAGE));
    env.origin.route("/t", MockResponse::html(PAGE));
    flip(&api, "fonts.test", "no-remote-fonts", true).await;
    flip(&api, "cosm.test", "no-cosmetic-filtering", true).await;
    flip(&api, "t.test", "no-scripting", true).await;
    for h in ["fonts.test", "cosm.test", "free.test"] {
        doc(&env, h, "/t").await;
    }
    let _ = get(&env, "t.test", "/t", "empty", &[]).await;
    let _ = get(&env, "t.test", "/t", "image", &[]).await;
    assert!(
        !referless_frame_is_shaped(&env).await,
        "none of them is a document under no-scripting"
    );
    doc(&env, "t.test", "/t").await;
    assert!(referless_frame_is_shaped(&env).await);
});

// Item 4: uBO's `no-scripting` ignores a static `@@||x^$document` exception (`injectCSP` asks
// `filterScripting`, which looks at the trusted-sites list and the switches only), so a list's
// exception does not lift it; Argus off for the site (uBO's power button) still does.
e2e_test!(
    a_static_document_exception_does_not_lift_no_scripting,
    rules = [
        "@@||doc.test^$document",
        "||adblock.invalid^",
        "@@||adblock.invalid^$domain=off.test"
    ],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/p", MockResponse::html(PAGE));
        env.origin.route("/app.js", js("1"));
        flip(&api, "*", "no-scripting", true).await;
        let r = doc(&env, "doc.test", "/p").await;
        // (the exception keeps Argus's own tags out, so the policy has no nonce)
        assert_eq!(
            csp(&r),
            vec!["script-src 'none'; object-src 'none'".to_string()]
        );
        assert_eq!(header(&r, "cache-control"), "no-store");
        assert!(!text(r).await.contains("<noscript>"));
        assert!(was_blocked(
            &sub(&env, "doc.test", "/app.js", "script", "doc.test").await
        ));
        // Argus off for the site outranks the switch
        let r = doc(&env, "off.test", "/p").await;
        assert!(csp(&r).is_empty(), "{:?}", csp(&r));
        assert!(!was_blocked(
            &sub(&env, "off.test", "/app.js", "script", "off.test").await
        ));
    }
);

// F6: Argus switched off for a site (the per-site switch) or a host forwarded as-is: nothing of the
// switches touches the response (no Cache-Control, no Clear-Site-Data, no 502, no stripped lines,
// no stripped validators, no neutral worker), whatever `no-scripting: *` says.
e2e_test!(
    argus_off_or_a_bypassed_host_is_never_shaped,
    rules = ["||adblock.invalid^", "@@||adblock.invalid^$domain=doc.test"],
    |env| {
        let api = env.proxy.api().await;
        env.proxy.ctx.set_guard_service_workers(false);
        env.proxy
            .ctx
            .bypass()
            .update(|s| {
                s.entries.push(common::bypass::Entry {
                    id: common::bypass::new_id(),
                    pattern: "bank.test".into(),
                    mode: common::bypass::BypassMode::Full,
                    source: "custom".into(),
                    note: None,
                    updated_at: 0,
                });
                Ok(())
            })
            .unwrap();
        env.origin.route_fn("/g", |req| {
            if req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
            {
                let mut r = MockResponse::new(304, "").header("etag", "\"g1\"");
                for (k, v) in ALL_304_HEADERS {
                    r = r.header(k, v);
                }
                r
            } else {
                MockResponse::html(PAGE)
                    .header("etag", "\"g1\"")
                    .header("cache-control", "public, max-age=3600")
                    .header("expires", "Wed, 21 Oct 2037 07:28:00 GMT")
            }
        });
        env.origin.route("/n", MockResponse::new(304, ""));
        env.origin.route("/sw.js", js("self.real=1"));
        flip(&api, "*", "no-scripting", true).await;
        flip(&api, "*", "no-remote-fonts", true).await;
        // control: a host Argus is on for is shaped
        let r = doc(&env, "other.test", "/g").await;
        assert_eq!(header(&r, "cache-control"), "no-store");
        for host in ["doc.test", "bank.test"] {
            let https = host == "doc.test";
            let url = |p: &str| {
                if https {
                    env.origin.https_url(host, p)
                } else {
                    env.origin.http_url(host, p)
                }
            };
            let req = |p: &str, dest: &str| {
                env.client()
                    .request(reqwest::Method::GET, &url(p))
                    .header("sec-fetch-dest", dest)
                    .header("referer", url("/p"))
            };
            for dest in ["document", "iframe", "empty", "image"] {
                let r = req("/g", dest).send().await.unwrap();
                // R1: a decrypted page of a host Argus is off for is never fresh (`Cache-Control`
                // only); a host forwarded as-is is not touched at all
                assert_eq!(
                    header(&r, "cache-control"),
                    if https {
                        "public, no-cache"
                    } else {
                        "public, max-age=3600"
                    },
                    "{host} {dest}"
                );
                assert_eq!(header(&r, "expires"), "Wed, 21 Oct 2037 07:28:00 GMT");
                assert!(!has_header(&r, "clear-site-data"), "{host} {dest}");
                assert!(csp(&r).is_empty(), "{host} {dest}: {:?}", csp(&r));
                // a validator reaches the origin and its `304` reaches the browser whole
                let r = req("/g", dest)
                    .header("if-none-match", "\"g1\"")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status().as_u16(), 304, "{host} {dest}");
                for (k, v) in ALL_304_HEADERS {
                    let v = if https && k == "cache-control" && dest != "image" && dest != "empty" {
                        // R1: a frame's or document's `304` cannot make a stored copy fresh
                        "no-cache"
                    } else {
                        v
                    };
                    assert_eq!(header(&r, k), v, "{host} {dest} {k}");
                }
                // a `304` nobody asked for is the origin's
                let r = req("/n", dest).send().await.unwrap();
                assert_eq!(r.status().as_u16(), 304, "{host} {dest}");
            }
            let r = req("/g", "iframe")
                .header("if-none-match", "\"g1\"")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status().as_u16(), 304);
            // its worker is its own
            let r = worker_request(&env, url("/sw.js"), url("/p"))
                .send()
                .await
                .unwrap();
            assert!(!has_header(&r, "x-adblock-note"), "{host}");
            assert_eq!(r.text().await.unwrap(), "self.real=1");
        }
        assert!(
            asked_with_conditions(&env, "/g")
                .iter()
                .filter(|c| **c)
                .count()
                >= 8,
            "the validators went upstream"
        );
    }
);

// F7: a redirect with no usable `Location` renders its body: it gets the cache rule (never fresh
// elsewhere, never stored on a switched host); one with a `Location` is left alone.
e2e_test!(
    a_redirect_without_a_location_gets_the_cache_rule,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        flip(&api, H, "no-scripting", true).await;
        env.origin.route(
            "/r",
            MockResponse::new(302, "<!doctype html><title>moved</title>")
                .header("content-type", "text/html")
                .header("cache-control", "max-age=600")
                .header("etag", "\"r\""),
        );
        let r = doc(&env, "other.test", "/r").await;
        assert_eq!(r.status().as_u16(), 302);
        assert_eq!(header(&r, "cache-control"), "no-cache");
        let r = doc(&env, H, "/r").await;
        assert_eq!(header(&r, "cache-control"), "no-store");
        assert!(!has_header(&r, "etag"));
        env.origin.route(
            "/rl",
            MockResponse::new(302, "<!doctype html>")
                .header("content-type", "text/html")
                .header("location", "/r")
                .header("cache-control", "max-age=600"),
        );
        let r = doc(&env, "other.test", "/rl").await;
        assert_eq!(header(&r, "cache-control"), "max-age=600");
    }
);

// Item 7: a document of a `no-scripting` host that does not arrive as a frame (Firefox's
// `fetch(event.request)` navigation in a worker is `Sec-Fetch-Dest: empty`) carries the host's own
// policy; a host with only fonts or cosmetics does not, and neither does a non-document.
e2e_test!(
    a_fetched_document_of_a_scripting_host_carries_its_own_policy,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        flip(&api, H, "no-scripting", true).await;
        flip(&api, "fonts.test", "no-remote-fonts", true).await;
        page_with_cache(&env, "/v", None);
        env.origin.route(
            "/j",
            MockResponse::ok("{}").header("content-type", "application/json"),
        );
        let nav_fetch = [
            ("sec-fetch-mode", "same-origin"),
            ("upgrade-insecure-requests", "1"),
        ];
        let r = get(&env, H, "/v", "empty", &nav_fetch).await;
        assert_eq!(
            csp(&r),
            vec!["script-src 'none'; object-src 'none'".to_string()]
        );
        assert!(csp(&get(&env, "fonts.test", "/v", "empty", &nav_fetch).await).is_empty());
        assert!(csp(&get(&env, "other.test", "/v", "empty", &nav_fetch).await).is_empty());
        assert!(csp(&get(&env, H, "/j", "empty", &[]).await).is_empty());
        // a `304` carries none (nothing is merged into a stored entry)
        env.origin
            .route("/c", MockResponse::new(304, "").header("etag", "\"c\""));
        let r = get(&env, H, "/c", "empty", &[("if-none-match", "\"c\"")]).await;
        assert_eq!(r.status().as_u16(), 304);
        assert!(csp(&r).is_empty());
    }
);

// F9: the I1 golden test also covers a worker script and a plain `304`: a profile with no table
// is served as without the feature.
e2e_test!(
    a_profile_without_a_table_leaves_workers_and_plain_304s_alone,
    rules = [],
    |env| {
        let _api = env.proxy.api().await;
        env.proxy.ctx.set_guard_service_workers(false);
        env.origin.route(
            "/sw.js",
            js("self.real=1")
                .header("cache-control", "max-age=86400")
                .header("etag", "\"w\""),
        );
        env.origin.route("/n", MockResponse::new(304, ""));
        let r = worker_request(
            &env,
            env.origin.https_url(H, "/sw.js"),
            env.origin.https_url(H, "/p"),
        )
        .send()
        .await
        .unwrap();
        assert!(!has_header(&r, "x-adblock-note"));
        assert_eq!(header(&r, "cache-control"), "max-age=86400");
        assert_eq!(r.text().await.unwrap(), "self.real=1");
        let r = get(&env, H, "/n", "empty", &[]).await;
        assert_eq!(r.status().as_u16(), 304);
        assert_eq!(walks(&env), 0, "no table: not one lookup");
    }
);

// ---------------------------------------------------------------------------------------------
// R1: while `no-scripting` is on for some site, a frame or document that Argus decrypts but does
// not shape (a pause) is never fresh, so a copy a browser stores meanwhile is revalidated, and
// then shaped, once Argus is back. `Cache-Control` only.
// ---------------------------------------------------------------------------------------------

const TOP: &str = "https://top.test/p";

fn ad_route(env: &TestEnv) {
    env.origin.route_fn("/ad", |req| {
        if req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
        {
            MockResponse::new(304, "")
                .header("etag", "\"a1\"")
                .header("cache-control", "max-age=31536000")
        } else {
            MockResponse::html(PAGE)
                .header("etag", "\"a1\"")
                .header("cache-control", "public, max-age=31536000")
        }
    });
}

/// The third-party frame `ad.test` of a page of `top.test`, with a validator or without.
async fn ad_frame(env: &TestEnv, conditional: bool) -> reqwest::Response {
    let extra: &[(&str, &str)] = if conditional {
        &[("if-none-match", "\"a1\"")]
    } else {
        &[]
    };
    frame(env, "ad.test", "/ad", Some(TOP), "cross-site", extra).await
}

/// Shaped: never stored, with the switch's policy.
async fn assert_frame_shaped(env: &TestEnv) {
    let r = ad_frame(env, false).await;
    assert_eq!(header(&r, "cache-control"), "no-store");
    assert!(!csp(&r).is_empty());
}

/// Paused: the origin's page, never fresh: `Cache-Control` and nothing else changed.
async fn assert_frame_stale_only(env: &TestEnv, policy_expected: bool) {
    let r = ad_frame(env, false).await;
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(header(&r, "cache-control"), "public, no-cache");
    assert!(has_header(&r, "etag"), "validators stay");
    // (a site Argus is off for still gets the inherited policy header: it is set before the
    // per-site check, and a stored copy carries it)
    assert_eq!(!csp(&r).is_empty(), policy_expected, "{:?}", csp(&r));
    assert!(!has_header(&r, "clear-site-data"));
    // its `304` cannot make a stored copy fresh either
    let r = ad_frame(env, true).await;
    assert_eq!(r.status().as_u16(), 304);
    assert_eq!(header(&r, "cache-control"), "no-cache");
    assert_eq!(header(&r, "etag"), "\"a1\"");
}

e2e_test!(
    a_frame_served_while_the_engine_is_off_is_never_fresh_and_shaped_after,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        ad_route(&env);
        flip(&api, "top.test", "no-scripting", true).await;
        assert_frame_shaped(&env).await;
        env.proxy.engine.set_enabled(false);
        assert_frame_stale_only(&env, false).await;
        // a document of the same kind
        let r = doc(&env, "ad.test", "/ad").await;
        assert_eq!(header(&r, "cache-control"), "public, no-cache");
        env.proxy.engine.set_enabled(true);
        assert_frame_shaped(&env).await;
    }
);

e2e_test!(
    a_frame_served_while_argus_is_off_for_its_site_is_never_fresh_and_shaped_after,
    rules = ["||adblock.invalid^"],
    |env| {
        let api = env.proxy.api().await;
        ad_route(&env);
        flip(&api, "top.test", "no-scripting", true).await;
        assert_frame_shaped(&env).await;
        env.proxy
            .install_rules(&["||adblock.invalid^", "@@||adblock.invalid^$domain=ad.test"]);
        assert_frame_stale_only(&env, true).await;
        env.proxy.install_rules(&["||adblock.invalid^"]);
        assert_frame_shaped(&env).await;
    }
);

#[tokio::test]
async fn a_frame_served_by_a_listener_with_blocking_off_is_never_fresh() {
    use e2e::EntryMode;
    let env = TestEnv::start_tweaked(EntryMode::Explicit, &[], &|c| {
        c.proxy.explicit.enable_adblock = Some(false);
    })
    .await;
    let api = env.proxy.api().await;
    ad_route(&env);
    flip(&api, "top.test", "no-scripting", true).await;
    assert_frame_stale_only(&env, false).await;
}

// "Byte-identical": a profile with no table, or no `no-scripting` on, is not touched by R1.
e2e_test!(
    a_pause_changes_nothing_unless_no_scripting_is_on_somewhere,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        ad_route(&env);
        env.proxy.engine.set_enabled(false);
        let cc = |r: reqwest::Response| header(&r, "cache-control");
        assert_eq!(cc(ad_frame(&env, false).await), "public, max-age=31536000");
        for sw in ["no-remote-fonts", "no-cosmetic-filtering", "no-popups"] {
            flip(&api, "top.test", sw, true).await;
            assert_eq!(
                cc(ad_frame(&env, false).await),
                "public, max-age=31536000",
                "{sw}"
            );
            assert_eq!(cc(ad_frame(&env, true).await), "max-age=31536000", "{sw}");
        }
        flip(&api, "elsewhere.test", "no-scripting", true).await;
        assert_eq!(cc(ad_frame(&env, false).await), "public, no-cache");
        // what is not a frame or a document is left alone, and so is a redirect
        env.origin.route(
            "/j",
            MockResponse::ok("{}")
                .header("content-type", "application/json")
                .header("cache-control", "max-age=60"),
        );
        env.origin.route(
            "/r",
            MockResponse::new(301, "")
                .header("location", "/ad")
                .header("cache-control", "max-age=600"),
        );
        assert_eq!(
            cc(get(&env, "ad.test", "/j", "empty", &[]).await),
            "max-age=60"
        );
        assert_eq!(cc(doc(&env, "ad.test", "/r").await), "max-age=600");
    }
);

// F3 (uBO `popupMatch` checks the `no-popups` switch before any static filter): a static
// `@@||x^$document` exception does not lift it, as it does not lift `no-scripting`.
e2e_test!(
    no_popups_ignores_a_static_document_exception,
    rules = ["@@||pop.test^$document"],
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
        let url = env.origin.https_url("pop.test", "/x");
        flip(&api, "page.test", "no-popups", true).await;
        h.on_text(
            s,
            &json!({"t":"popup","url":url,"opener":"https://page.test/","clicked":false})
                .to_string(),
        )
        .await;
        let r = c
            .request(reqwest::Method::GET, &url)
            .header("sec-fetch-dest", "document")
            .header("accept", "text/html")
            .send()
            .await;
        assert!(was_blocked(&r));
    }
);

// F4: a list's untyped exception (`@@*$domain=x`) is not "Argus off for x": `no-scripting` stays.
e2e_test!(
    a_list_exception_scoped_to_a_domain_does_not_turn_argus_off,
    rules = [
        "||adblock.invalid^",
        "@@*$domain=listed.test",
        "@@$domain=off.test"
    ],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/p", MockResponse::html(PAGE));
        flip(&api, "*", "no-scripting", true).await;
        let r = doc(&env, "listed.test", "/p").await;
        assert!(!csp(&r).is_empty(), "no-scripting stays on");
        assert_eq!(header(&r, "cache-control"), "no-store");
        // control: the per-site line itself does turn it off
        let r = doc(&env, "off.test", "/p").await;
        assert!(csp(&r).is_empty(), "{:?}", csp(&r));
    }
);
