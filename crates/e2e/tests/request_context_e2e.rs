//! Request context through the real proxy, in both entry modes: uBO `top=` (the tab's top page,
//! through frames inside frames), uBO `requestheader=` (judged before the request goes upstream)
//! and AdGuard `$network` (block and "bypass data", by the connection's real address and port).

use e2e::{e2e_test, EntryMode, HttpVersion, MockResponse, TestClient, TestEnv};
use filter_engine::{EventAction, EventMode};

fn js(env: &TestEnv, paths: &[&str]) {
    for p in paths {
        env.origin.route(
            p,
            MockResponse::ok("real();").header("content-type", "application/javascript"),
        );
    }
}

/// `host` with the port the mock origin serves it on (what a browser's `Referer` carries).
fn authority(env: &TestEnv, host: &str) -> String {
    let u = env.origin.https_url(host, "/");
    u.trim_start_matches("https://")
        .trim_end_matches('/')
        .to_string()
}

fn origin_port(env: &TestEnv) -> u16 {
    authority(env, "p.test")
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

async fn fetch(
    env: &TestEnv,
    c: &TestClient,
    host: &str,
    path: &str,
    page: Option<&str>,
    dest: &str,
) -> Result<reqwest::Response, reqwest::Error> {
    let mut rb = c
        .request(reqwest::Method::GET, &env.origin.https_url(host, path))
        .header("sec-fetch-dest", dest);
    if dest == "document" {
        rb = rb
            .header("sec-fetch-mode", "navigate")
            .header("accept", "text/html");
    }
    if let Some(p) = page {
        rb = rb.header("referer", format!("https://{p}/"));
    }
    rb.send().await
}

/// Did the proxy refuse the request (a block response, or an aborted stream)?
async fn blocked(
    env: &TestEnv,
    c: &TestClient,
    host: &str,
    path: &str,
    page: Option<&str>,
    dest: &str,
) -> bool {
    match fetch(env, c, host, path, page, dest).await {
        Ok(r) => r.headers().get("x-adblock").is_some_and(|v| v == "blocked"),
        Err(e) if !e.is_timeout() => true,
        Err(e) => panic!("request: {e:?}"),
    }
}

// ---- top= ------------------------------------------------------------------------------------

e2e_test!(
    top_is_the_tabs_top_page_through_frames_inside_frames,
    rules = [
        "/t.js$script,top=top.test",
        "/n.js$script,top=~top.test",
        "/fr.html$subdocument,top=top.test",
    ],
    |env| {
        js(&env, &["/t.js", "/n.js"]);
        env.origin.route(
            "/fr.html",
            MockResponse::html("<html><body>f</body></html>"),
        );
        env.origin
            .route("/f.html", MockResponse::html("<html><body>f</body></html>"));
        let c = env.client();
        let (a, b, z) = (
            authority(&env, "a.test"),
            authority(&env, "b.test"),
            authority(&env, "z.test"),
        );
        let top = authority(&env, "top.test");
        // unknown top (a request that names no page): positive entries miss, `~` passes
        assert!(!blocked(&env, &c, "t.example", "/t.js", None, "script").await);
        assert!(blocked(&env, &c, "t.example", "/n.js", None, "script").await);
        // the top page itself
        assert!(blocked(&env, &c, "t.example", "/t.js", Some(&top), "script").await);
        assert!(!blocked(&env, &c, "t.example", "/n.js", Some(&top), "script").await);
        // top > a > b: the scripts in b are the top page's
        let _ = fetch(&env, &c, "a.test", "/f.html", Some(&top), "iframe").await;
        let _ = fetch(&env, &c, "b.test", "/f.html", Some(&a), "iframe").await;
        assert!(blocked(&env, &c, "t.example", "/t.js", Some(&b), "script").await);
        assert!(!blocked(&env, &c, "t.example", "/n.js", Some(&b), "script").await);
        // a frame navigation is judged by its top page too: a frame inside frame a
        assert!(blocked(&env, &c, "t.example", "/fr.html", Some(&a), "iframe").await);
        // a page the proxy never saw framed is its own top page
        assert!(!blocked(&env, &c, "t.example", "/t.js", Some(&z), "script").await);
        assert!(blocked(&env, &c, "t.example", "/n.js", Some(&z), "script").await);
        // a Referer-less navigation of b drops the earlier claim
        let _ = c
            .request(
                reqwest::Method::GET,
                &env.origin.https_url("b.test", "/f.html"),
            )
            .header("sec-fetch-dest", "iframe")
            .header("sec-fetch-site", "cross-site")
            .send()
            .await;
        assert!(!blocked(&env, &c, "t.example", "/t.js", Some(&b), "script").await);
        // the frame's origin opened as a page of its own is a top page
        let _ = fetch(&env, &c, "a.test", "/f.html", None, "document").await;
        assert!(!blocked(&env, &c, "t.example", "/t.js", Some(&a), "script").await);
    }
);

e2e_test!(
    a_navigation_is_its_own_top_page,
    rules = ["/nav.html$document,top=navtop.test"],
    |env| {
        env.origin.route(
            "/nav.html",
            MockResponse::html("<html><body>x</body></html>"),
        );
        let c = env.client();
        assert!(blocked(&env, &c, "navtop.test", "/nav.html", None, "document").await);
        assert!(!blocked(&env, &c, "other.test", "/nav.html", None, "document").await);
    }
);

// ---- requestheader= --------------------------------------------------------------------------

e2e_test!(
    requestheader_blocks_before_the_origin_sees_the_request,
    rules = ["/rh.js$script,requestheader=x-flag:*BAD?thing*"],
    |env| {
        js(&env, &["/rh.js", "/ok.js"]);
        let c = env.client_with(HttpVersion::Http1);
        let send = |v: Option<&'static str>| {
            let mut rb = c
                .request(
                    reqwest::Method::GET,
                    &env.origin.https_url("rh.test", "/rh.js"),
                )
                .header("sec-fetch-dest", "script");
            if let Some(v) = v {
                rb = rb.header("x-flag", v);
            }
            rb.send()
        };
        for v in ["a bad-thing here", "BAD_THING", "xbadzthingx"] {
            let refused = match send(Some(v)).await {
                Ok(r) => r.headers().get("x-adblock").is_some_and(|h| h == "blocked"),
                Err(_) => true,
            };
            assert!(refused, "{v}");
        }
        assert!(
            env.origin.requests_for("/rh.js").is_empty(),
            "the origin never saw a blocked request"
        );
        // a header that does not match, and none at all, pass
        for v in [Some("good"), Some("bad--thing"), None] {
            let r = send(v).await.unwrap();
            assert_eq!(r.text().await.unwrap(), "real();", "{v:?}");
        }
        assert_eq!(env.origin.requests_for("/rh.js").len(), 3);
        // the log names the rule
        let events = env.proxy.engine.recent_requests(50);
        assert!(events.iter().any(|e| e.action == EventAction::Blocked
            && e.rule.as_deref() == Some("/rh.js$script,requestheader=x-flag:*BAD?thing*")));
    }
);

e2e_test!(
    requestheader_exceptions_and_important_follow_ubos_order,
    rules = [
        "/a.js$script,requestheader=x-a",
        "@@/a.js$script,requestheader=x-a",
        "/b.js$script,requestheader=x-a,important",
        "@@/b.js$script,requestheader=x-a",
        "/c.js$script,requestheader=x-a",
        "@@/c.js$script,method=get",
    ],
    |env| {
        js(&env, &["/a.js", "/b.js", "/c.js"]);
        let c = env.client_with(HttpVersion::Http1);
        let go = |p: &'static str| {
            let c = &c;
            let env = &env;
            async move {
                match c
                    .request(reqwest::Method::GET, &env.origin.https_url("rhx.test", p))
                    .header("sec-fetch-dest", "script")
                    .header("x-a", "1")
                    .send()
                    .await
                {
                    Ok(r) => r.headers().get("x-adblock").is_some_and(|h| h == "blocked"),
                    Err(_) => true,
                }
            }
        };
        assert!(!go("/a.js").await, "the exception cancels the block");
        assert!(
            go("/b.js").await,
            "an `$important` block beats the exception"
        );
        assert!(
            !go("/c.js").await,
            "an extended exception without a value cancels it too"
        );
    }
);

// ---- $network --------------------------------------------------------------------------------

fn origin_only_client(env: &TestEnv) -> TestClient {
    // Trusts only the origin's CA: succeeds only when the proxy did not intercept.
    TestClient::trusting(
        &env.proxy,
        HttpVersion::Http1,
        &[env.origin.ca_pem().as_bytes()],
    )
}

fn expected_mode(env: &TestEnv) -> EventMode {
    match env.mode {
        EntryMode::Explicit => EventMode::Explicit,
        EntryMode::Transparent => EventMode::Transparent,
    }
}

/// Replace the proxy's rules with `text` (one rule per line).
fn rules_now(env: &TestEnv, text: &str) {
    e2e::install_rules_text(&env.proxy.engine, format!("{text}\n"), true);
}

/// The address the proxy sees the connection go to: the resolved name in explicit mode, the
/// original destination the harness reports in transparent mode.
fn endpoint_ip(env: &TestEnv) -> &'static str {
    match env.mode {
        EntryMode::Explicit => "127.0.0.1",
        EntryMode::Transparent => "203.0.113.7",
    }
}

/// A subject covering the address a connection is judged on and the one it is dialled to. They
/// are one in production; the harness dials every name to the local origin, so a transparent
/// connection (judged on its original destination) differs and the rule names both.
fn endpoint_both(env: &TestEnv) -> &'static str {
    match env.mode {
        EntryMode::Explicit => "127.0.0.1",
        EntryMode::Transparent => r"/^(203\.0\.113\.7|127\.0\.0\.1):\d+$/",
    }
}

e2e_test!(
    network_blocks_the_connection_to_an_address,
    rules = Vec::<&str>::new(),
    |env| {
        let rule = format!("{}$network", endpoint_ip(&env));
        rules_now(&env, &rule);
        env.origin.route("/p", MockResponse::ok("hi"));
        let c = env.client();
        let r = fetch(&env, &c, "net.test", "/p", None, "document").await;
        assert!(r.is_err(), "the connection is refused: {r:?}");
        assert!(env.origin.requests_for("/p").is_empty());
        let events = env.proxy.engine.recent_requests(20);
        let ev = events
            .iter()
            .find(|e| e.action == EventAction::Blocked && e.rule.as_deref() == Some(rule.as_str()))
            .unwrap_or_else(|| panic!("no block event in {events:?}"));
        assert_eq!(ev.mode, expected_mode(&env));
    }
);

/// Does a fresh client reach the origin through the proxy?
async fn reaches(env: &TestEnv) -> bool {
    let c = env.client();
    match fetch(env, &c, "net.test", "/p", None, "document").await {
        Ok(r) => {
            assert_eq!(r.text().await.unwrap(), "hi");
            true
        }
        Err(_) => false,
    }
}

e2e_test!(
    network_follows_the_port,
    rules = Vec::<&str>::new(),
    |env| {
        let ip = endpoint_ip(&env);
        env.origin.route("/p", MockResponse::ok("hi"));
        let port = origin_port(&env);
        // other ports, and a regex that does not describe the endpoint
        rules_now(
            &env,
            &format!(
                "{ip}:{}$network\n{ip}:1$network\n/^{}:1\\d$/$network",
                port + 1,
                ip.replace('.', "\\.")
            ),
        );
        assert!(reaches(&env).await, "a neighbouring port is not it");
        rules_now(&env, &format!("{ip}:{port}$network"));
        assert!(!reaches(&env).await, "the exact endpoint");
        // `^` after the port is the same endpoint
        rules_now(&env, &format!("{ip}:{port}^$network"));
        assert!(!reaches(&env).await);
        // a regex reads `IP:port`
        rules_now(
            &env,
            &format!("/^{}:{port}$/$network", ip.replace('.', "\\.")),
        );
        assert!(!reaches(&env).await);
    }
);

e2e_test!(
    a_network_exception_tunnels_the_endpoint_without_decrypting_it,
    rules = Vec::<&str>::new(),
    |env| {
        rules_now(
            &env,
            &format!("||secret.test^\n@@{}$network", endpoint_both(&env)),
        );
        env.origin.route("/p", MockResponse::ok("direct"));
        let resp = origin_only_client(&env)
            .get(&env.origin.https_url("secret.test", "/p?token=SECRET"))
            .await;
        // The host's blocking rule did not apply and the proxy's CA was never presented.
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "direct");
        assert_eq!(env.proxy.mitm.as_ref().unwrap().generation_count(), 0);
        let events = env.proxy.engine.recent_requests(20);
        let ev = events
            .iter()
            .find(|e| e.action == EventAction::Passthrough && e.url.contains("secret.test"))
            .or_else(|| events.iter().find(|e| e.action == EventAction::Passthrough))
            .unwrap_or_else(|| panic!("no passthrough event in {events:?}"));
        assert_eq!(ev.rule.as_deref(), Some("network"));
        assert!(!ev.url.contains("SECRET"), "{}", ev.url);
    }
);

e2e_test!(
    only_a_trusted_list_may_turn_decryption_off_with_a_network_exception,
    rules = Vec::<&str>::new(),
    |env| {
        env.origin.route("/p", MockResponse::ok("direct"));
        let text = "||secret.test^\n@@/.*/$network\n";
        // An untrusted list: the exception is dropped, the host is still decrypted and blocked.
        e2e::install_rules_text(&env.proxy.engine, text.into(), false);
        let c = env.client();
        assert!(blocked(&env, &c, "secret.test", "/p", None, "document").await);
        assert!(env.proxy.mitm.as_ref().unwrap().generation_count() > 0);
        // The same list, trusted: the endpoint is tunnelled undecrypted.
        e2e::install_rules_text(&env.proxy.engine, text.into(), true);
        let r = origin_only_client(&env)
            .get(&env.origin.https_url("secret.test", "/p"))
            .await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.text().await.unwrap(), "direct");
    }
);

e2e_test!(
    a_network_exception_beats_a_block_unless_the_block_is_important,
    rules = Vec::<&str>::new(),
    |env| {
        let ip = endpoint_both(&env);
        env.origin.route("/p", MockResponse::ok("direct"));
        rules_now(&env, &format!("{ip}$network\n@@{ip}$network"));
        let r = origin_only_client(&env)
            .get(&env.origin.https_url("x.test", "/p"))
            .await;
        assert_eq!(r.status(), 200, "the exception wins");
        rules_now(&env, &format!("{ip}$network,important\n@@{ip}$network"));
        let c = env.client();
        assert!(fetch(&env, &c, "x.test", "/p", None, "document")
            .await
            .is_err());
    }
);

e2e_test!(
    a_bypass_is_judged_on_the_address_dialled_not_the_one_resolved_before,
    rules = Vec::<&str>::new(),
    |env| {
        env.origin.route("/p", MockResponse::ok("direct"));
        // The exception covers the address the connection was judged on at the entry, not the
        // one dialled (the harness dials the local origin): the tunnel must not stay up
        // undecrypted, and nothing may reach the origin.
        rules_now(&env, "@@203.0.113.7$network");
        let host = match env.mode {
            EntryMode::Explicit => "203.0.113.7",
            EntryMode::Transparent => "x.test",
        };
        let r = origin_only_client(&env)
            .try_get(&env.origin.https_url(host, "/p"))
            .await;
        assert!(r.is_err(), "refused, not tunnelled");
        assert!(env.origin.requests_for("/p").is_empty());
        let events = env.proxy.engine.recent_requests(20);
        assert!(
            !events.iter().any(|e| e.action == EventAction::Passthrough),
            "{events:?}"
        );
    }
);

e2e_test!(
    network_judges_plain_http_on_the_connect_gate_and_honours_the_exception,
    rules = Vec::<&str>::new(),
    |env| {
        let ip = endpoint_ip(&env);
        env.origin.route("/p", MockResponse::ok("plain"));
        let c = env.client();
        let get = |host: &'static str| {
            let (env, c) = (&env, &c);
            async move {
                c.request(reqwest::Method::GET, &env.origin.http_url(host, "/p"))
                    .send()
                    .await
            }
        };
        // No rule for the address: the host rule blocks the plain request.
        rules_now(&env, "||plain.test^");
        let refused = match get("plain.test").await {
            Ok(r) => r.headers().get("x-adblock").is_some_and(|h| h == "blocked"),
            Err(_) => true,
        };
        assert!(refused);
        // A `$network` block: nothing reaches the origin (the connect gate, no CONNECT here).
        rules_now(&env, &format!("{ip}$network"));
        assert!(get("other.test").await.is_err());
        assert!(env.origin.requests_for("/p").is_empty());
        // The exception forwards it unfiltered, whatever the host rule says.
        rules_now(
            &env,
            &format!("||plain.test^\n@@{}$network", endpoint_both(&env)),
        );
        let r = get("plain.test").await.unwrap();
        assert_eq!(r.text().await.unwrap(), "plain");
    }
);

e2e_test!(
    a_network_rule_for_another_address_changes_nothing,
    rules = [
        "8.8.8.8$network",
        "/^10\\./$network",
        "@@9.9.9.9$network",
        "||blk.test^"
    ],
    |env| {
        env.origin.route("/p", MockResponse::ok("hi"));
        let c = env.client();
        let ok = fetch(&env, &c, "x.test", "/p", None, "document")
            .await
            .unwrap();
        assert_eq!(ok.text().await.unwrap(), "hi");
        // filtering still happens (decrypted, so the host rule applies)
        assert!(blocked(&env, &c, "blk.test", "/p", None, "document").await);
    }
);

// ---- WebSocket handshakes ----------------------------------------------------------------------

/// A WebSocket handshake to `host` through the proxy, with extra request headers. `Ok` carries the
/// status the origin answered (101); `Err` a refused one (the proxy blocked it).
async fn ws_handshake(env: &TestEnv, host: &str, headers: &[(&str, &str)]) -> Result<u16, String> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let tcp = tokio::net::TcpStream::connect(env.proxy.entry_addr())
        .await
        .unwrap();
    let mut req = format!("ws://{host}:{}/ws", env.origin.http_port())
        .into_client_request()
        .unwrap();
    for (n, v) in headers {
        req.headers_mut().insert(
            hyper::header::HeaderName::from_bytes(n.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    match tokio_tungstenite::client_async(req, tcp).await {
        Ok((mut ws, r)) => {
            let _ = ws.close(None).await;
            Ok(r.status().as_u16())
        }
        Err(e) => Err(format!("{e:?}")),
    }
}

e2e_test!(
    top_and_requestheader_judge_a_websocket_handshake,
    rules = [
        "||wst.test^$websocket,top=top.test",
        "||wsh.test^$websocket,requestheader=x-flag:yes",
    ],
    |env| {
        // `top=`: the page that opened the socket (its Origin) is the top page here.
        assert!(
            ws_handshake(&env, "wst.test", &[("origin", "http://top.test")])
                .await
                .is_err()
        );
        assert!(
            ws_handshake(&env, "wst.test", &[("origin", "http://other.test")])
                .await
                .is_ok()
        );
        // `requestheader=`: the handshake's own headers.
        assert!(ws_handshake(&env, "wsh.test", &[("x-flag", "Yes please")])
            .await
            .is_err());
        assert!(ws_handshake(&env, "wsh.test", &[("x-flag", "no")])
            .await
            .is_ok());
        assert!(ws_handshake(&env, "wsh.test", &[]).await.is_ok());
        // refused handshakes were counted and logged with the extended rule
        let events = env.proxy.engine.recent_requests(20);
        assert!(
            events.iter().any(|e| e.action == EventAction::Blocked
                && e.rule.as_deref() == Some("||wsh.test^$websocket,requestheader=x-flag:yes")),
            "{events:?}"
        );
    }
);
