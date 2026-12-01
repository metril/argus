//! Extended rules the proxy enforces end to end: `$redirect` / `$redirect-rule` resources,
//! `$urlskip` navigations, `$ipaddress` on the connected address and `$generichide` over the
//! network engine's own generic hides.

use common::config::BlockResponse;
use e2e::{e2e_test, EntryMode, HttpVersion, MockResponse, TestEnv};
use filter_engine::EventOutcome;

const H: &str = "enf.test";

async fn get(env: &TestEnv, path: &str, dest: &str) -> reqwest::Response {
    let mut rb = env
        .client_with(HttpVersion::Http1)
        .request(reqwest::Method::GET, &env.origin.https_url(H, path))
        .header("sec-fetch-dest", dest);
    if dest == "document" {
        rb = rb
            .header("sec-fetch-mode", "navigate")
            .header("accept", "text/html");
    }
    rb.send().await.expect("request")
}

fn js(body: &str) -> MockResponse {
    MockResponse::ok(body).header("content-type", "application/javascript")
}

fn log_rule_for(env: &TestEnv, path: &str) -> (Option<String>, Option<EventOutcome>) {
    let all = env.proxy.engine.recent_requests(50);
    let e = all
        .iter()
        .find(|e| e.url.contains(path))
        .unwrap_or_else(|| panic!("no event for {path} in {all:?}"));
    (e.rule.clone(), e.outcome)
}

// ---- redirect --------------------------------------------------------------------------------

e2e_test!(
    redirect_with_to_serves_the_resource_and_never_reaches_the_origin,
    rules = ["*$script,redirect=noopjs,to=enf.test"],
    |env| {
        env.origin.route("/a.js", js("real();"));
        let r = get(&env, "/a.js", "script").await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["x-adblock"], "redirected");
        assert!(r.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("javascript"));
        let body = r.text().await.unwrap();
        assert!(!body.contains("real"), "{body}");
        assert!(env.origin.requests_for("/a.js").is_empty());
        let (rule, outcome) = log_rule_for(&env, "/a.js");
        assert_eq!(rule.as_deref(), Some("||enf.test^$script,redirect=noopjs"));
        assert_eq!(outcome, Some(EventOutcome::Redirected));
        // A host the rule does not name is untouched.
        env.origin.route("/b.js", js("real();"));
        let other = env
            .client()
            .request(
                reqwest::Method::GET,
                &env.origin.https_url("other.test", "/b.js"),
            )
            .header("sec-fetch-dest", "script")
            .send()
            .await
            .unwrap();
        assert_eq!(other.text().await.unwrap(), "real();");
    }
);

e2e_test!(
    redirect_rule_redirects_only_what_another_rule_blocks,
    rules = [
        "/ad.js$script",
        "/x.js$script,to=enf.test",
        "*$script,redirect-rule=noopjs,method=get,to=enf.test",
    ],
    |env| {
        for p in ["/ad.js", "/x.js", "/ok.js"] {
            env.origin.route(p, js("real();"));
        }
        // Blocked by the network engine, answered with the resource.
        let r = get(&env, "/ad.js", "script").await;
        assert_eq!(r.headers()["x-adblock"], "redirected");
        assert!(!r.text().await.unwrap().contains("real"));
        // Blocked by an extended rule, answered with the resource.
        let r = get(&env, "/x.js", "script").await;
        assert_eq!(r.headers()["x-adblock"], "redirected");
        // Not blocked by anything: `redirect-rule` never blocks by itself.
        let r = get(&env, "/ok.js", "script").await;
        assert!(r.headers().get("x-adblock").is_none());
        assert_eq!(r.text().await.unwrap(), "real();");
        assert!(env.origin.requests_for("/ad.js").is_empty());
        assert!(env.origin.requests_for("/x.js").is_empty());
        assert_eq!(env.origin.requests_for("/ok.js").len(), 1);
    }
);

e2e_test!(
    an_engine_held_redirect_rule_answers_a_block_only_an_extended_rule_makes,
    rules = [
        // Held by the network engine: it never sees the extended block below.
        "/x.js$script,redirect-rule=noopjs",
        // Held by the extended index (`to=`): blocks, but names no resource.
        "/x.js$script,to=enf.test",
        "/y.js$script,to=enf.test",
    ],
    |env| {
        for p in ["/x.js", "/y.js"] {
            env.origin.route(p, js("real();"));
        }
        let r = get(&env, "/x.js", "script").await;
        assert_eq!(r.headers()["x-adblock"], "redirected");
        assert!(!r.text().await.unwrap().contains("real"));
        assert!(env.origin.requests_for("/x.js").is_empty());
        let (rule, outcome) = log_rule_for(&env, "/x.js");
        assert_eq!(rule.as_deref(), Some("/x.js$script,to=enf.test"));
        assert_eq!(outcome, Some(EventOutcome::Redirected));
        // The engine's redirect-rule does not name this URL: a plain block.
        env.proxy.ctx.set_block_response(BlockResponse::Synthetic);
        let r = get(&env, "/y.js", "script").await;
        assert_eq!(r.headers()["x-adblock"], "blocked");
        assert!(env.origin.requests_for("/y.js").is_empty());
    }
);

e2e_test!(
    redirect_to_an_unknown_resource_is_a_plain_block,
    rules = ["*$script,redirect=no-such-resource,to=enf.test"],
    |env| {
        env.proxy.ctx.set_block_response(BlockResponse::Synthetic);
        env.origin.route("/a.js", js("real();"));
        let r = get(&env, "/a.js", "script").await;
        assert_eq!(r.headers()["x-adblock"], "blocked");
        assert_eq!(r.text().await.unwrap(), "");
        assert!(env.origin.requests_for("/a.js").is_empty());
    }
);

e2e_test!(
    redirect_exceptions_and_badfilter_are_honoured,
    rules = [
        "*$script,redirect=noopjs,to=enf.test",
        "@@*$script,redirect=noopjs,to=enf.test",
        "*$image,redirect=1x1.gif,to=enf.test",
        "*$image,redirect=1x1.gif,to=enf.test,badfilter",
    ],
    |env| {
        env.origin.route("/a.js", js("real();"));
        env.origin.route("/i.gif", MockResponse::ok("gifbytes"));
        assert_eq!(
            get(&env, "/a.js", "script").await.text().await.unwrap(),
            "real();"
        );
        assert_eq!(
            get(&env, "/i.gif", "image").await.text().await.unwrap(),
            "gifbytes"
        );
    }
);

// ---- urlskip ---------------------------------------------------------------------------------

const GO: &str = "/go?url=https%3A%2F%2Fdest.example%2Fp%3Fq%3D1";

e2e_test!(
    urlskip_sends_a_navigation_straight_to_the_destination,
    rules = ["/go?url=$doc,urlskip=?url"],
    |env| {
        env.origin.route("/go", MockResponse::html("tracking hop"));
        let r = get(&env, GO, "document").await;
        assert_eq!(r.status(), 307);
        assert_eq!(r.headers()["location"], "https://dest.example/p?q=1");
        assert_eq!(r.headers()["x-adblock"], "skipped");
        assert!(env.origin.requests_for("/go").is_empty());
        let (rule, _) = log_rule_for(&env, "/go");
        let rule = rule.unwrap();
        assert!(rule.starts_with("skipped to dest.example: "), "{rule}");
        // Only top-level navigations are skipped.
        let sub = get(&env, GO, "script").await;
        assert_eq!(sub.status(), 200);
        // A URL the steps cannot extract from is loaded as it is.
        let plain = get(&env, "/go?other=1", "document").await;
        assert_eq!(plain.status(), 200);
        assert_eq!(plain.text().await.unwrap(), "tracking hop");
    }
);

e2e_test!(
    urlskip_from_an_untrusted_list_does_nothing,
    rules = ["!untrusted", "/go?url=$doc,urlskip=?url"],
    |env| {
        env.origin.route("/go", MockResponse::html("tracking hop"));
        let r = get(&env, GO, "document").await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.text().await.unwrap(), "tracking hop");
    }
);

e2e_test!(
    urlskip_on_a_blocked_navigation_needs_the_blocked_step,
    rules = [
        "/blk$doc",
        "/blk?url=$doc,urlskip=?url -blocked",
        "/nb$doc",
        "/nb?url=$doc,urlskip=?url",
    ],
    |env| {
        let r = get(&env, "/blk?url=https%3A%2F%2Fdest.example%2F", "document").await;
        assert_eq!(r.status(), 307);
        assert_eq!(r.headers()["location"], "https://dest.example/");
        let r = get(&env, "/nb?url=https%3A%2F%2Fdest.example%2F", "document").await;
        assert_eq!(
            r.status(),
            403,
            "blocked without -blocked: the block stands"
        );
    }
);

e2e_test!(
    urlskip_never_leaves_http_and_https,
    rules = ["/go?url=$doc,urlskip=?url"],
    |env| {
        env.origin.route("/go", MockResponse::html("tracking hop"));
        for bad in ["javascript%3Aalert(1)", "file%3A%2F%2F%2Fetc%2Fpasswd", "x"] {
            let r = get(&env, &format!("/go?url={bad}"), "document").await;
            assert_eq!(r.status(), 200, "{bad}");
        }
    }
);

// ---- ipaddress -------------------------------------------------------------------------------

e2e_test!(
    ipaddress_blocks_on_the_connected_address_before_anything_is_sent,
    rules = ["/b.js$script,ipaddress=loopback"],
    |env| {
        env.proxy.ctx.set_block_response(BlockResponse::Synthetic);
        env.origin.route("/a.js", js("a();"));
        env.origin.route("/b.js", js("b();"));
        for v in [HttpVersion::Http1, HttpVersion::Http2] {
            env.origin.clear_requests();
            let c = env.client_with(v);
            let fetch = |p: &'static str| {
                c.request(reqwest::Method::GET, &env.origin.https_url(H, p))
                    .header("sec-fetch-dest", "script")
                    .send()
            };
            // The first request opens (and pools) the connection; the second reuses it and is
            // judged on that connection's address.
            assert_eq!(fetch("/a.js").await.unwrap().text().await.unwrap(), "a();");
            let b = fetch("/b.js").await.unwrap();
            assert_eq!(b.headers()["x-adblock"], "blocked", "{v:?}");
            assert!(env.origin.requests_for("/b.js").is_empty(), "{v:?}: sent");
            assert_eq!(env.origin.requests_for("/a.js").len(), 1, "{v:?}");
        }
        let (rule, outcome) = log_rule_for(&env, "/b.js");
        assert_eq!(rule.as_deref(), Some("/b.js$script,ipaddress=loopback"));
        assert_eq!(outcome, Some(EventOutcome::Synthetic));
    }
);

e2e_test!(
    ipaddress_block_fails_the_request_like_a_network_error_under_fail,
    rules = ["/b.js$script,ipaddress=127.0.0.1"],
    |env| {
        env.proxy.ctx.set_block_response(BlockResponse::Fail);
        env.origin.route("/b.js", js("b();"));
        let sent = env
            .client()
            .request(reqwest::Method::GET, &env.origin.https_url(H, "/b.js"))
            .header("sec-fetch-dest", "script")
            .send()
            .await;
        assert!(sent.is_err());
        assert!(env.origin.requests_for("/b.js").is_empty());
    }
);

e2e_test!(
    ipaddress_rules_that_do_not_match_the_address_or_are_excepted_let_it_through,
    rules = [
        "/a.js$script,ipaddress=8.8.8.8",
        "/b.js$script,ipaddress=lan",
        "/c.js$script,ipaddress=loopback",
        "@@/c.js$script,ipaddress=loopback",
    ],
    |env| {
        for p in ["/a.js", "/b.js", "/c.js"] {
            env.origin.route(p, js("real();"));
            assert_eq!(
                get(&env, p, "script").await.text().await.unwrap(),
                "real();",
                "{p}"
            );
        }
    }
);

// ---- generichide -----------------------------------------------------------------------------

e2e_test!(
    generichide_exception_switches_off_the_engines_generic_hides,
    rules = [
        "##a[href*=\"adsrv-generic\"]",
        "enf.test##.own-ad",
        "@@||enf.test^$generichide,genericblock",
    ],
    |env| {
        env.origin.route(
            "/p",
            MockResponse::html("<!DOCTYPE html><html><head></head><body><p>hi</p></body></html>"),
        );
        let on_site = get(&env, "/p", "document").await.text().await.unwrap();
        assert!(!on_site.contains("adsrv-generic"), "{on_site}");
        assert!(
            on_site.contains("own-ad"),
            "page-specific hides stay: {on_site}"
        );
        let other = env
            .client()
            .request(
                reqwest::Method::GET,
                &env.origin.https_url("other.test", "/p"),
            )
            .header("sec-fetch-dest", "document")
            .header("sec-fetch-mode", "navigate")
            .header("accept", "text/html")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(other.contains("adsrv-generic"), "{other}");
    }
);

// ---- urlskip: where it must not apply -----------------------------------------------------------

e2e_test!(
    urlskip_does_nothing_where_filtering_is_off_for_the_site,
    rules = [
        "/go?url=$doc,urlskip=?url",
        "||adblock.invalid^",
        "@@||adblock.invalid^$domain=enf.test",
    ],
    |env| {
        env.origin.route("/go", MockResponse::html("tracking hop"));
        // The per-site switch is off for enf.test: the navigation is loaded as it is.
        let r = get(&env, GO, "document").await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.text().await.unwrap(), "tracking hop");
        assert_eq!(env.origin.requests_for("/go").len(), 1);
        // Another site is still skipped.
        let other = env
            .client()
            .request(
                reqwest::Method::GET,
                &env.origin.https_url("other.test", GO),
            )
            .header("sec-fetch-dest", "document")
            .header("sec-fetch-mode", "navigate")
            .header("accept", "text/html")
            .send()
            .await
            .unwrap();
        assert_eq!(other.status(), 307);
    }
);

e2e_test!(
    urlskip_does_nothing_on_a_page_with_a_document_exception,
    rules = ["/go?url=$doc,urlskip=?url", "@@||enf.test^$document"],
    |env| {
        env.origin.route("/go", MockResponse::html("tracking hop"));
        let r = get(&env, GO, "document").await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.text().await.unwrap(), "tracking hop");
        let other = env
            .client()
            .request(
                reqwest::Method::GET,
                &env.origin.https_url("other.test", GO),
            )
            .header("sec-fetch-dest", "document")
            .header("sec-fetch-mode", "navigate")
            .header("accept", "text/html")
            .send()
            .await
            .unwrap();
        assert_eq!(other.status(), 307);
    }
);

e2e_test!(
    urlskip_does_nothing_on_a_blocked_page_with_the_site_switch_off,
    rules = [
        "/blk$doc",
        "/blk?url=$doc,urlskip=?url -blocked",
        "||adblock.invalid^",
        "@@||adblock.invalid^$domain=enf.test",
        "@@||enf.test^$document",
    ],
    |env| {
        env.origin.route("/blk", MockResponse::html("page"));
        let r = get(&env, "/blk?url=https%3A%2F%2Fdest.example%2F", "document").await;
        assert_eq!(r.status(), 200, "no block, no skip");
    }
);

e2e_test!(
    urlskip_only_skips_requests_that_are_provably_top_level,
    rules = ["/go?url=$doc,urlskip=?url"],
    |env| {
        env.origin.route("/go", MockResponse::html("tracking hop"));
        let send = |hdrs: &[(&str, &str)]| {
            let mut rb = env
                .client_with(HttpVersion::Http1)
                .request(reqwest::Method::GET, &env.origin.https_url(H, GO));
            for (k, v) in hdrs {
                rb = rb.header(*k, *v);
            }
            rb.send()
        };
        // A client without Fetch Metadata sends `Upgrade-Insecure-Requests` for frames too: it
        // cannot be shown to be top-level, so nothing is skipped.
        let r = send(&[("accept", "text/html"), ("upgrade-insecure-requests", "1")])
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        // A frame that does announce itself is a subdocument.
        let r = send(&[
            ("sec-fetch-dest", "iframe"),
            ("sec-fetch-mode", "navigate"),
            ("accept", "text/html"),
        ])
        .await
        .unwrap();
        assert_eq!(r.status(), 200);
        // A top-level navigation is.
        let r = send(&[
            ("sec-fetch-dest", "document"),
            ("sec-fetch-mode", "navigate"),
            ("accept", "text/html"),
        ])
        .await
        .unwrap();
        assert_eq!(r.status(), 307);
    }
);

// ---- WebSocket handshakes and `$ipaddress` -------------------------------------------------------

e2e_test!(
    ipaddress_blocks_a_websocket_handshake_before_a_byte_is_sent,
    rules = [
        "||ws-ip.test^$websocket,ipaddress=loopback",
        "||ws-ok.test^$websocket,ipaddress=8.8.8.8",
    ],
    |env| {
        use tokio_tungstenite::tungstenite::Error as WsError;
        let url = |h: &str| format!("ws://{h}:{}/ws", env.origin.http_port());
        let dial = || async {
            tokio::net::TcpStream::connect(env.proxy.entry_addr())
                .await
                .unwrap()
        };
        // `fail`: the handshake fails like a network error, no response.
        let err = tokio_tungstenite::client_async(url("ws-ip.test"), dial().await)
            .await
            .unwrap_err();
        assert!(!matches!(err, WsError::Http(_)), "{err:?}");
        // `synthetic`: an explicit 403.
        env.proxy.ctx.set_block_response(BlockResponse::Synthetic);
        let err = tokio_tungstenite::client_async(url("ws-ip.test"), dial().await)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, WsError::Http(r) if r.status() == 403),
            "{err:?}"
        );
        assert!(env.origin.requests_for("/ws").is_empty(), "handshake sent");
        let (rule, _) = log_rule_for(&env, "ws-ip.test");
        assert_eq!(
            rule.as_deref(),
            Some("||ws-ip.test^$websocket,ipaddress=loopback")
        );
        // A rule for another address lets the handshake through.
        let (mut ws, resp) = tokio_tungstenite::client_async(url("ws-ok.test"), dial().await)
            .await
            .unwrap();
        assert_eq!(resp.status(), 101);
        let _ = ws.close(None).await;
    }
);

e2e_test!(
    ipaddress_blocks_a_secure_websocket_handshake_too,
    rules = ["||wss-ip.test^$websocket,ipaddress=loopback"],
    explicit_only,
    |env| {
        use tokio_tungstenite::tungstenite::Error as WsError;
        env.proxy.ctx.set_block_response(BlockResponse::Synthetic);
        let tls = e2e::tls_via_proxy(
            &env.proxy,
            "wss-ip.test",
            env.origin.https_port(),
            &[b"http/1.1"],
        )
        .await;
        let err = tokio_tungstenite::client_async(
            format!("wss://wss-ip.test:{}/ws", env.origin.https_port()),
            tls,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, WsError::Http(r) if r.status() == 403),
            "{err:?}"
        );
        assert!(env.origin.requests_for("/ws").is_empty());
    }
);

// ---- upstream proxy ----------------------------------------------------------------------------

/// A CONNECT-only HTTP proxy that tunnels to the same port on loopback and counts its tunnels.
async fn connect_proxy() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let tunnels = std::sync::Arc::new(AtomicUsize::new(0));
    let n = tunnels.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = l.accept().await else {
                return;
            };
            let n = n.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if c.read(&mut b).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                }
                let text = String::from_utf8_lossy(&head).to_string();
                let Some(port) = text
                    .split_whitespace()
                    .nth(1)
                    .and_then(|a| a.rsplit(':').next())
                    .and_then(|p| p.parse::<u16>().ok())
                else {
                    return;
                };
                let Ok(mut up) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
                    return;
                };
                n.fetch_add(1, Ordering::SeqCst);
                let _ = c
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            });
        }
    });
    (port, tunnels)
}

#[tokio::test]
async fn ipaddress_is_not_judged_on_an_upstream_proxys_address() {
    use std::sync::atomic::Ordering;
    let (port, tunnels) = connect_proxy().await;
    let env = TestEnv::start_tweaked(
        EntryMode::Explicit,
        // The proxy and the origin are both on loopback: were the proxy's address judged, these
        // rules would block every request.
        &["/b.js$script,ipaddress=loopback", "127.0.0.1$network"],
        &|c| {
            c.proxy.upstream.proxy = common::config::UpstreamProxy {
                enabled: true,
                host: "127.0.0.1".into(),
                port,
                ..Default::default()
            };
            c.proxy.allowed_destinations = vec!["127.0.0.0/8".into()];
        },
    )
    .await;
    env.origin.route("/b.js", js("b();"));
    env.origin.route("/c.js", js("c();"));
    for p in ["/b.js", "/c.js", "/b.js"] {
        let r = get(&env, p, "script").await;
        assert!(
            r.headers().get("x-adblock").is_none(),
            "{p}: judged on the proxy"
        );
        assert_eq!(r.status(), 200, "{p}");
    }
    assert_eq!(env.origin.requests_for("/b.js").len(), 2);
    assert!(
        tunnels.load(Ordering::SeqCst) >= 1,
        "went through the proxy"
    );
    // The rule says so: not enforced while a proxy is set, with the reason.
    let gen = env.proxy.engine.generation();
    let idx = gen.aux::<ext_rules::ExtIndex>().expect("ext index");
    assert!(
        matches!(idx.state_of(0), Some(ext_rules::RuleState::NotEnforced(w)) if w == ext_rules::IP_BLIND_WHY),
        "{:?}",
        idx.state_of(0)
    );
    assert!(
        matches!(idx.state_of(1), Some(ext_rules::RuleState::NotEnforced(w)) if w == ext_rules::NETWORK_BLIND_WHY),
        "{:?}",
        idx.state_of(1)
    );
}
