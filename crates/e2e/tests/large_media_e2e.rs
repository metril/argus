//! `no-large-media` through the real proxy and the real API: large images and media are held
//! back by their size (`Content-Length`, a `206`'s whole file, or the bytes of a body of unknown
//! length), the extension's click-to-load lets them through, and a profile without the switch is
//! served exactly as before.

use e2e::{e2e_test, HttpVersion, MockResponse, StreamSpec, TestClient, TestEnv};
use proxy_core::ext_bridge::{ExtHub, HubCtx};
use serde_json::json;
use std::sync::Arc;

const H: &str = "rw.test";
const KIB: usize = 1024;

async fn put(api: &e2e::TestApi, path: &str, body: serde_json::Value) {
    let r = api.put(path).json(&body).await;
    assert_eq!(r.status_code(), 200, "{}", r.text());
}

async fn flip(api: &e2e::TestApi, host: &str, switch: &str, on: bool) {
    put(
        api,
        &format!("/my-rules/switches/site/{host}/{switch}"),
        json!({"on": on}),
    )
    .await;
}

async fn threshold(api: &e2e::TestApi, kib: u32) {
    put(api, "/my-rules/settings", json!({"large_media_kib": kib})).await;
}

fn png(n: usize) -> MockResponse {
    MockResponse::ok(vec![7u8; n]).header("content-type", "image/png")
}

fn ref_of(env: &TestEnv, page: &str) -> String {
    env.origin.https_url(page, "/p")
}

async fn load(
    c: &TestClient,
    env: &TestEnv,
    host: &str,
    path: &str,
    dest: &str,
    page: &str,
) -> Result<reqwest::Response, reqwest::Error> {
    c.request(reqwest::Method::GET, &env.origin.https_url(host, path))
        .header("sec-fetch-dest", dest)
        .header("referer", ref_of(env, page))
        .send()
        .await
}

/// The proxy's held-back answer: bodiless, never stored, tagged for the extension.
fn held(r: &Result<reqwest::Response, reqwest::Error>) -> bool {
    r.as_ref().is_ok_and(|r| {
        r.status() == 403
            && r.headers()
                .get("x-adblock")
                .is_some_and(|v| v == "large-media")
            && r.headers()
                .get_all("cache-control")
                .iter()
                .map(|v| v.to_str().unwrap_or(""))
                .eq(["no-store"])
    })
}

/// The response never completes: the request fails, or its body does.
async fn cut(r: Result<reqwest::Response, reqwest::Error>) -> bool {
    match r {
        Err(_) => true,
        Ok(r) => r.bytes().await.is_err(),
    }
}

async fn whole(r: Result<reqwest::Response, reqwest::Error>) -> Option<Vec<u8>> {
    r.ok()?.bytes().await.ok().map(|b| b.to_vec())
}

fn logged(env: &TestEnv, rule: &str) -> Vec<filter_engine::RequestEvent> {
    env.proxy
        .engine
        .recent_requests(100)
        .into_iter()
        .filter(|e| e.rule.as_deref() == Some(rule))
        .collect()
}

/// The `mediaallowed` the hub sent next (other messages, such as `proxy`, are skipped).
fn ack_of(rx: &mut tokio::sync::mpsc::Receiver<api_types::ExtOut>) -> Option<serde_json::Value> {
    while let Ok(m) = rx.try_recv() {
        if let api_types::ExtOut::Text(t) = m {
            let v: serde_json::Value = serde_json::from_str(&t).ok()?;
            if v["t"] == "mediaallowed" {
                return Some(v);
            }
        }
    }
    None
}

fn hub(env: &TestEnv) -> Arc<ExtHub> {
    let h = env.proxy.ctx.internal().gm.ext().clone();
    h.set_ctx(HubCtx {
        manager: env.proxy.userscripts(),
        profiles: None,
        bypass: env.proxy.ctx.bypass().clone(),
    });
    h
}

e2e_test!(
    large_images_and_media_are_held_back_by_size,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/big.png", png(100 * KIB));
        env.origin.route("/small.png", png(10 * KIB));
        env.origin.route("/big.mp4", png(100 * KIB));
        let c = env.client();
        // no switch: both load
        assert_eq!(
            whole(load(&c, &env, H, "/big.png", "image", H).await)
                .await
                .map(|b| b.len()),
            Some(100 * KIB)
        );
        flip(&api, H, "no-large-media", true).await;
        let r = load(&c, &env, H, "/big.png", "image", H).await;
        assert!(held(&r), "{r:?}");
        assert_eq!(
            r.unwrap().bytes().await.unwrap().len(),
            0,
            "no body, so the element fires `error`"
        );
        assert_eq!(
            whole(load(&c, &env, H, "/small.png", "image", H).await)
                .await
                .map(|b| b.len()),
            Some(10 * KIB)
        );
        // video and audio are media too; a third-party host of the page is judged by the page
        for dest in ["video", "audio"] {
            assert!(
                held(&load(&c, &env, "cdn.test", "/big.mp4", dest, H).await),
                "{dest}"
            );
        }
        // other pages, and request types the switch does not cover, are untouched
        assert!(!held(
            &load(&c, &env, H, "/big.png", "image", "other.test").await
        ));
        for dest in ["empty", "font", "script", "style"] {
            let r = load(&c, &env, H, "/big.png", dest, H).await;
            assert!(!held(&r), "{dest}");
        }
        // logged like a switch block, with uBO's line
        let ev = logged(&env, "no-large-media: rw.test true");
        assert!(ev.len() >= 3, "{ev:?}");
        assert!(ev
            .iter()
            .all(|e| e.action == filter_engine::EventAction::Blocked));
        assert!(ev.iter().any(|e| e.request_type == "image"));
        assert!(ev.iter().any(|e| e.request_type == "media"));
        // live on the next request: off, and the image loads again
        flip(&api, H, "no-large-media", false).await;
        assert!(!held(&load(&c, &env, H, "/big.png", "image", H).await));
    }
);

e2e_test!(the_threshold_is_whole_kib_and_settable, rules = [], |env| {
    let api = env.proxy.api().await;
    // 50 KiB by default: 51_199 bytes is 49 KiB, 51_200 is 50 KiB
    env.origin.route("/a.png", png(51_199));
    env.origin.route("/b.png", png(51_200));
    flip(&api, H, "no-large-media", true).await;
    let c = env.client();
    assert!(!held(&load(&c, &env, H, "/a.png", "image", H).await));
    assert!(held(&load(&c, &env, H, "/b.png", "image", H).await));
    threshold(&api, 51).await;
    assert!(!held(&load(&c, &env, H, "/b.png", "image", H).await));
    threshold(&api, 1).await;
    assert!(held(&load(&c, &env, H, "/a.png", "image", H).await));
    // 0 holds back everything, an empty body included
    threshold(&api, 0).await;
    env.origin.route("/z.png", png(0));
    assert!(held(&load(&c, &env, H, "/z.png", "image", H).await));
});

e2e_test!(
    head_and_not_modified_and_errors_are_not_judged,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/big.png", png(100 * KIB));
        env.origin.route(
            "/nm.png",
            MockResponse::new(304, Vec::new()).header("etag", "\"x\""),
        );
        env.origin
            .route("/gone.png", MockResponse::new(404, vec![0u8; 100 * KIB]));
        flip(&api, H, "no-large-media", true).await;
        let c = env.client();
        let head = c
            .request(reqwest::Method::HEAD, &env.origin.https_url(H, "/big.png"))
            .header("sec-fetch-dest", "image")
            .header("referer", ref_of(&env, H))
            .send()
            .await;
        assert!(!held(&head));
        assert_eq!(head.unwrap().status(), 200);
        let nm = load(&c, &env, H, "/nm.png", "image", H).await.unwrap();
        assert_eq!(nm.status(), 304);
        assert!(nm.headers().get("x-adblock").is_none());
        let gone = load(&c, &env, H, "/gone.png", "image", H).await.unwrap();
        assert_eq!(gone.status(), 404);
        assert!(gone.headers().get("x-adblock").is_none());
    }
);

e2e_test!(an_origin_cannot_fake_the_proxys_tags, rules = [], |env| {
    // a small image that claims to be held back (and carries a note): without the switch
    // nothing was held, so the extension must never see the tag
    env.origin.route(
        "/fake.png",
        png(10 * KIB)
            .header("x-adblock", "large-media")
            .header("x-adblock-note", "relayed request refused"),
    );
    let c = env.client();
    let r = load(&c, &env, H, "/fake.png", "image", H).await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers().get("x-adblock").is_none());
    assert!(r.headers().get("x-adblock-note").is_none());
});

e2e_test!(a_206_is_judged_by_the_whole_file, rules = [], |env| {
    let api = env.proxy.api().await;
    let part = |total: &'static str| {
        move |_: &e2e::RecordedRequest| {
            MockResponse::new(206, vec![1u8; 1024])
                .header("content-type", "video/mp4")
                .header("content-range", &format!("bytes 0-1023/{total}"))
        }
    };
    env.origin.route_fn("/big.mp4", part("10485760"));
    env.origin.route_fn("/small.mp4", part("2048"));
    env.origin.route_fn("/unknown.mp4", part("*"));
    flip(&api, H, "no-large-media", true).await;
    let c = env.client();
    let go = |p: &'static str| {
        let (c, env) = (&c, &env);
        async move {
            c.request(reqwest::Method::GET, &env.origin.https_url(H, p))
                .header("sec-fetch-dest", "video")
                .header("referer", ref_of(env, H))
                .header("range", "bytes=0-1023")
                .send()
                .await
        }
    };
    // a 1 KiB part of a 10 MiB file is held back; a small file's whole range passes
    assert!(held(&go("/big.mp4").await));
    let r = go("/small.mp4").await.unwrap();
    assert_eq!(r.status(), 206);
    assert_eq!(r.bytes().await.unwrap().len(), 1024);
    // an unknown total falls back to the part's own length (1 KiB < 50 KiB)
    assert_eq!(go("/unknown.mp4").await.unwrap().status(), 206);
});

async fn unknown_length(v: HttpVersion, env: TestEnv) {
    let api = env.proxy.api().await;
    // no Content-Length: chunked on HTTP/1, none at all on HTTP/2
    let chunk = bytes::Bytes::from(vec![9u8; 4096]);
    let big = StreamSpec::new("", chunk.clone(), 64 * 1024 * KIB);
    let big_sent = big.sent.clone();
    env.origin.route(
        "/big.png",
        MockResponse::streaming(200, big).header("content-type", "image/png"),
    );
    env.origin.route(
        "/small.png",
        MockResponse::streaming(200, StreamSpec::new("", chunk, 10 * KIB))
            .header("content-type", "image/png"),
    );
    flip(&api, H, "no-large-media", true).await;
    let c = env.client_with(v);
    // a small body goes out whole, and is logged as allowed (once it is whole)
    let r = load(&c, &env, H, "/small.png", "image", H).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.bytes().await.unwrap().len(), 10 * KIB);
    // a big one is cut off at the threshold: the connection or stream fails, the body never completes
    assert!(cut(load(&c, &env, H, "/big.png", "image", H).await).await);
    // the origin was not read to the end
    assert!(
        big_sent.load(std::sync::atomic::Ordering::Relaxed) < 8 * 1024 * KIB,
        "the origin's body was not pulled to the end"
    );
    // logged once, as blocked by the switch; the small one as allowed
    let ev = logged(&env, "no-large-media: rw.test true");
    let blocked = ev.iter().filter(|e| e.url.ends_with("/big.png")).count();
    assert_eq!(blocked, 1, "{ev:?}");
    let all = env.proxy.engine.recent_requests(100);
    assert!(
        all.iter().any(|e| e.url.ends_with("/small.png")
            && e.action == filter_engine::EventAction::Allowed
            && e.status == Some(200)),
        "{all:?}"
    );
    assert!(
        !all.iter().any(|e| e.url.ends_with("/big.png")
            && e.action == filter_engine::EventAction::Allowed),
        "a cut body is not also logged as allowed: {all:?}"
    );
    // a threshold of 0 holds it back at the headers
    threshold(&api, 0).await;
    assert!(held(&load(&c, &env, H, "/big.png", "image", H).await));
}

e2e_test!(
    a_body_of_unknown_length_is_cut_off_at_the_threshold_http1,
    rules = [],
    |env| { unknown_length(HttpVersion::Http1, env).await }
);

e2e_test!(
    a_body_of_unknown_length_is_cut_off_at_the_threshold_http2,
    rules = [],
    |env| { unknown_length(HttpVersion::Http2, env).await }
);

e2e_test!(
    the_page_of_a_stylesheet_image_is_judged_not_the_stylesheet_host,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/big.png", png(100 * KIB));
        env.origin.route(
            "/s.css",
            MockResponse::ok("body{}").header("content-type", "text/css"),
        );
        flip(&api, H, "no-large-media", true).await;
        let c = env.client();
        // the page loads a stylesheet from a CDN; the stylesheet's image names the sheet as Referer
        assert!(!held(
            &load(&c, &env, "cdn.test", "/s.css", "style", H).await
        ));
        let sheet = env.origin.https_url("cdn.test", "/s.css");
        let r = c
            .request(
                reqwest::Method::GET,
                &env.origin.https_url("cdn.test", "/big.png"),
            )
            .header("sec-fetch-dest", "image")
            .header("referer", &sheet)
            .send()
            .await;
        assert!(held(&r), "judged by the page the sheet belongs to: {r:?}");
        // a sheet the proxy never saw the page of: the Referer's host (cdn.test) has no switch
        let r = c
            .request(
                reqwest::Method::GET,
                &env.origin.https_url("cdn.test", "/big.png"),
            )
            .header("sec-fetch-dest", "image")
            .header("referer", env.origin.https_url("cdn.test", "/other.css"))
            .send()
            .await;
        assert!(!held(&r));
    }
);

e2e_test!(
    a_profile_without_the_switch_is_served_byte_for_byte_as_before,
    rules = [],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/big.png", png(100 * KIB));
        env.origin.route(
            "/v.mp4",
            MockResponse::ok(vec![3u8; 80 * KIB])
                .header("content-type", "video/mp4")
                .header("accept-ranges", "bytes")
                .header("etag", "\"v1\""),
        );
        let c = env.client();
        let snap = |r: Result<reqwest::Response, reqwest::Error>| async move {
            let r = r.unwrap();
            let status = r.status();
            let mut h: Vec<(String, String)> = r
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("?").to_string()))
                .filter(|(k, _)| k != "date")
                .collect();
            h.sort();
            (status, h, r.bytes().await.unwrap().to_vec())
        };
        // 1. a profile with no switch table
        let base_img = snap(load(&c, &env, H, "/big.png", "image", H).await).await;
        let base_vid = snap(load(&c, &env, H, "/v.mp4", "video", H).await).await;
        assert_eq!(base_img.0, 200);
        assert_eq!(base_img.2.len(), 100 * KIB);
        assert!(base_img.1.iter().all(|(k, _)| k != "x-adblock"));
        let (hits_before, walks_before) = (
            env.origin.requests().len(),
            env.proxy
                .ctx
                .default_profile()
                .load()
                .switches
                .as_ref()
                .map_or(0, |c| c.walks()),
        );
        assert_eq!(walks_before, 0);
        // 2. a profile with a table, with some other switch on: not one table walk for an image
        flip(&api, "elsewhere.test", "no-popups", true).await;
        flip(&api, H, "no-scripting", true).await;
        let with_table_img = snap(load(&c, &env, H, "/big.png", "image", H).await).await;
        let with_table_vid = snap(load(&c, &env, H, "/v.mp4", "video", H).await).await;
        assert_eq!(base_img, with_table_img);
        assert_eq!(base_vid, with_table_vid);
        let walks = env
            .proxy
            .ctx
            .default_profile()
            .load()
            .switches
            .as_ref()
            .expect("a table")
            .walks();
        assert_eq!(
            walks, 0,
            "an image request never walks a table without the switch"
        );
        assert_eq!(env.origin.requests().len(), hits_before + 2);
        // 3. the switch on for another site only: the page's images are left alone as well
        flip(&api, "elsewhere.test", "no-large-media", true).await;
        let other = snap(load(&c, &env, H, "/big.png", "image", H).await).await;
        assert_eq!(base_img, other);
    }
);

e2e_test!(
    argus_off_for_the_site_outranks_the_switch,
    rules = [
        "@@||doc.test^$document",
        "||adblock.invalid^",
        "@@||adblock.invalid^$domain=off.test"
    ],
    |env| {
        let api = env.proxy.api().await;
        env.origin.route("/big.png", png(100 * KIB));
        flip(&api, "*", "no-large-media", true).await;
        let c = env.client();
        // a `$document` exception does not lift it (as for every switch)
        assert!(held(
            &load(&c, &env, "doc.test", "/big.png", "image", "doc.test").await
        ));
        // Argus off for the site does
        assert!(!held(
            &load(&c, &env, "off.test", "/big.png", "image", "off.test").await
        ));
    }
);

e2e_test!(
    click_to_load_lets_a_page_through_for_one_browser_session,
    rules = [],
    explicit_only,
    |env| {
        let api = env.proxy.api().await;
        let h = hub(&env);
        let (s, sid, mut rx) = h.open(api_types::ExtIdent {
            token_id: "t".into(),
            user: "u".into(),
            profiles: None,
        });
        env.origin.route("/big.png", png(100 * KIB));
        env.origin.route("/big.mp4", png(100 * KIB));
        flip(&api, H, "no-large-media", true).await;
        let addr = env.proxy.ext_addr().await;
        let ext = TestClient::via_ext(&env.proxy, addr, &sid, "");
        let plain = env.client();
        let page = env.origin.https_url(H, "/p");
        assert!(held(&load(&ext, &env, H, "/big.png", "image", H).await));
        // one click: the page's large media pass for a moment
        h.on_text(
            s,
            &json!({"t":"allowmedia","id":7,"page":page,"all":false}).to_string(),
        )
        .await;
        let ack = ack_of(&mut rx).expect("the ack");
        assert_eq!(ack["id"], 7);
        assert_eq!(
            ack["bound"], true,
            "the browser's traffic is bound to the session"
        );
        assert!(!held(&load(&ext, &env, H, "/big.png", "image", H).await));
        assert!(!held(&load(&ext, &env, H, "/big.mp4", "video", H).await));
        // another page of the same browser is not let through
        flip(&api, "other.test", "no-large-media", true).await;
        assert!(held(
            &load(&ext, &env, H, "/big.png", "image", "other.test").await
        ));
        // a device the session is not bound to is never let through (scope: the session's device)
        assert!(held(&load(&plain, &env, H, "/big.png", "image", H).await));
        // "Load all on this page", until revoked
        h.on_text(
            s,
            &json!({"t":"allowmedia","id":8,"page":page,"all":true}).to_string(),
        )
        .await;
        assert_eq!(ack_of(&mut rx).expect("the ack")["id"], 8);
        for _ in 0..3 {
            assert!(!held(&load(&ext, &env, H, "/big.png", "image", H).await));
        }
        // the tab left the site
        h.on_text(s, &json!({"t":"revokemedia","page":page}).to_string())
            .await;
        assert!(held(&load(&ext, &env, H, "/big.png", "image", H).await));
        // a media URL allowed in a window can still be fetched later (seeking)
        h.on_text(
            s,
            &json!({"t":"allowmedia","id":9,"page":page,"all":false}).to_string(),
        )
        .await;
        assert!(!held(&load(&ext, &env, H, "/big.mp4", "video", H).await));
        h.on_text(s, &json!({"t":"revokemedia","page":page}).to_string())
            .await;
        assert!(held(&load(&ext, &env, H, "/big.mp4", "video", H).await));
        // junk page values are ignored
        h.on_text(
            s,
            &json!({"t":"allowmedia","id":1,"page":"ftp://x/","all":true}).to_string(),
        )
        .await;
        h.on_text(s, &json!({"t":"allowmedia","id":1,"all":true}).to_string())
            .await;
        assert!(held(&load(&ext, &env, H, "/big.png", "image", H).await));
        // a session that ends takes its allowances with it
        h.on_text(
            s,
            &json!({"t":"allowmedia","id":2,"page":page,"all":true}).to_string(),
        )
        .await;
        assert!(!held(&load(&ext, &env, H, "/big.png", "image", H).await));
        h.close(s);
        let late = load(&ext, &env, H, "/big.png", "image", H).await;
        // the connection of a closed session is dropped; either way nothing large gets through
        assert!(late.is_err() || held(&late), "{late:?}");
    }
);

e2e_test!(
    a_body_of_unknown_length_that_was_allowed_goes_out_whole,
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
        // a fresh generator per request (its counter is not shared)
        env.origin.route_fn("/big.mp4", |_| {
            let big = StreamSpec::new("", bytes::Bytes::from(vec![5u8; 4096]), 200 * KIB);
            MockResponse::streaming(200, big).header("content-type", "video/mp4")
        });
        flip(&api, H, "no-large-media", true).await;
        let ext = TestClient::via_ext(&env.proxy, env.proxy.ext_addr().await, &sid, "");
        let page = env.origin.https_url(H, "/p");
        assert!(cut(load(&ext, &env, H, "/big.mp4", "video", H).await).await);
        h.on_text(
            s,
            &json!({"t":"allowmedia","id":1,"page":page,"all":true}).to_string(),
        )
        .await;
        assert_eq!(
            whole(load(&ext, &env, H, "/big.mp4", "video", H).await)
                .await
                .map(|b| b.len()),
            Some(200 * KIB)
        );
    }
);
