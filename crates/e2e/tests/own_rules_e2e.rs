//! A non-default profile's own rules apply every request-side extended rule kind, exactly as the
//! lists' rules do for the default profile, and override the lists where the two disagree: an own
//! exception beats a list rule (even `$important`), a list exception never cancels an own rule,
//! and an own `$badfilter` switches off the list rule it names.
//!
//! Each test gives one device a profile whose own rules hold the rule under test, and compares it
//! with a device on the default profile (which does not have the rule).

use e2e::{e2e_test, ClientOpts, EntryMode, MockResponse, TestClient, TestEnv};

const DEV: &str = "127.0.0.31";

/// A device on a non-default profile whose own rules are `rules` and whose lists hold `base` (the
/// profile's engine is its own, so the rules of `e2e_test!` belong to the default profile only).
async fn own_over(env: &TestEnv, base: &[&str], rules: &str) -> TestClient {
    let text = |r: &[&str]| r.iter().map(|l| format!("{l}\n")).collect::<String>();
    let h = env.proxy.profiles();
    let p = h.profile("own", rules);
    h.device("own-dev", p, &[DEV]);
    h.sync().await;
    if !base.is_empty() {
        let live = env
            .proxy
            .ctx
            .profiles()
            .table()
            .slot(p)
            .unwrap()
            .load_full();
        e2e::install_rules_text(&live.engine, text(base), true);
    }
    env.client_as(&ClientOpts::source(DEV))
}

async fn own(env: &TestEnv, rules: &str) -> TestClient {
    own_over(env, &[], rules).await
}

async fn send(
    env: &TestEnv,
    c: &TestClient,
    host: &str,
    path: &str,
    dest: &str,
    headers: &[(&str, &str)],
    page: Option<&str>,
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
    for (n, v) in headers {
        rb = rb.header(*n, *v);
    }
    rb.send().await
}

/// Did the proxy refuse the request (a block response, or an aborted stream)?
fn refused(r: &Result<reqwest::Response, reqwest::Error>) -> bool {
    match r {
        Ok(r) => r.headers().get("x-adblock").is_some_and(|v| v == "blocked"),
        Err(e) if !e.is_timeout() => true,
        Err(e) => panic!("request: {e:?}"),
    }
}

async fn blocked(env: &TestEnv, c: &TestClient, host: &str, path: &str) -> bool {
    refused(&send(env, c, host, path, "script", &[], None).await)
}

fn js(env: &TestEnv, path: &str) {
    env.origin.route(
        path,
        MockResponse::ok("real();").header("content-type", "application/javascript"),
    );
}

fn authority(env: &TestEnv, host: &str) -> String {
    env.origin
        .https_url(host, "/")
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_string()
}

// ---- request-side kinds ------------------------------------------------------------------------

e2e_test!(
    own_extended_redirect_serves_the_resource,
    rules = [],
    |env| {
        js(&env, "/a.js");
        let c = own(&env, "||own.test^$script,method=get,redirect=noopjs").await;
        let r = send(&env, &c, "own.test", "/a.js", "script", &[], None)
            .await
            .unwrap();
        assert_eq!(r.headers()["x-adblock"], "redirected");
        assert!(!r.text().await.unwrap().contains("real"));
        assert!(env.origin.requests_for("/a.js").is_empty());
        // The default profile does not have the rule.
        let d = send(
            &env,
            &env.client(),
            "own.test",
            "/a.js",
            "script",
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(d.text().await.unwrap(), "real();");
    }
);

e2e_test!(
    own_extended_removeparam_cleans_the_upstream_url,
    rules = [],
    |env| {
        env.origin.route("/p", MockResponse::ok("body"));
        let c = own(&env, "||rp.test^$removeparam=utm,method=get").await;
        let r = send(&env, &c, "rp.test", "/p?utm=1&k=2", "empty", &[], None)
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(
            env.origin.requests_for("/p").pop().unwrap().path_and_query,
            "/p?k=2"
        );
        send(
            &env,
            &env.client(),
            "rp.test",
            "/p?utm=1&k=2",
            "empty",
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            env.origin.requests_for("/p").pop().unwrap().path_and_query,
            "/p?utm=1&k=2"
        );
    }
);

e2e_test!(
    own_urltransform_rewrites_the_upstream_url,
    rules = [],
    |env| {
        env.origin.route("/x2", MockResponse::ok("rewritten"));
        let c = own(&env, "ut1^$urltransform=/ut1/x2/").await;
        let r = send(&env, &c, "ut.test", "/ut1", "empty", &[], None)
            .await
            .unwrap();
        assert_eq!(r.text().await.unwrap(), "rewritten");
        assert!(env.origin.requests_for("/ut1").is_empty());
    }
);

e2e_test!(
    own_removeheader_strips_a_request_header,
    rules = [],
    |env| {
        env.origin.route("/h", MockResponse::ok("ok"));
        let c = own(&env, "||rh.test^$removeheader=request:x-track,method=get").await;
        let h = [("x-track", "1"), ("x-keep", "2")];
        send(&env, &c, "rh.test", "/h", "empty", &h, None)
            .await
            .unwrap();
        let seen = env.origin.requests_for("/h").pop().unwrap();
        let has = |n: &str| seen.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
        assert!(!has("x-track") && has("x-keep"), "{:?}", seen.headers);
        send(&env, &env.client(), "rh.test", "/h", "empty", &h, None)
            .await
            .unwrap();
        let seen = env.origin.requests_for("/h").pop().unwrap();
        assert!(seen
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-track")));
    }
);

e2e_test!(
    own_requestheader_blocks_by_the_request_headers,
    rules = [],
    |env| {
        js(&env, "/r.js");
        let c = own(&env, "||rq.test^$script,requestheader=x-ad").await;
        let r = send(
            &env,
            &c,
            "rq.test",
            "/r.js",
            "script",
            &[("x-ad", "1")],
            None,
        )
        .await;
        assert!(refused(&r));
        let r = send(&env, &c, "rq.test", "/r.js", "script", &[], None).await;
        assert!(!refused(&r));
        let r = send(
            &env,
            &env.client(),
            "rq.test",
            "/r.js",
            "script",
            &[("x-ad", "1")],
            None,
        )
        .await;
        assert!(!refused(&r), "the default profile has no such rule");
    }
);

e2e_test!(own_top_rules_judge_the_tabs_top_page, rules = [], |env| {
    js(&env, "/t.js");
    let c = own(&env, "/t.js$script,top=top.test").await;
    let (top, other) = (authority(&env, "top.test"), authority(&env, "other.test"));
    let r = send(&env, &c, "tp.test", "/t.js", "script", &[], Some(&top)).await;
    assert!(refused(&r));
    let r = send(&env, &c, "tp.test", "/t.js", "script", &[], Some(&other)).await;
    assert!(!refused(&r));
    let r = send(
        &env,
        &env.client(),
        "tp.test",
        "/t.js",
        "script",
        &[],
        Some(&top),
    )
    .await;
    assert!(!refused(&r));
});

/// The address the connection is judged on: the resolved name in explicit mode, the original
/// destination the harness reports in transparent mode (the rule names both).
fn endpoint_both(env: &TestEnv) -> &'static str {
    match env.mode {
        EntryMode::Explicit => "127.0.0.1",
        EntryMode::Transparent => r"/^(203\.0\.113\.7|127\.0\.0\.1):\d+$/",
    }
}

e2e_test!(own_network_rules_refuse_the_connection, rules = [], |env| {
    env.origin.route("/n", MockResponse::ok("hi"));
    let c = own(&env, &format!("{}$network", endpoint_both(&env))).await;
    let r = send(&env, &c, "net.test", "/n", "document", &[], None).await;
    assert!(r.is_err(), "the connection is refused: {r:?}");
    assert!(env.origin.requests_for("/n").is_empty());
    let r = send(&env, &env.client(), "net.test", "/n", "document", &[], None)
        .await
        .unwrap();
    assert_eq!(r.text().await.unwrap(), "hi");
});

// ---- layers --------------------------------------------------------------------------------------

e2e_test!(
    an_own_badfilter_switches_off_the_lists_rule,
    rules = ["||bf.test^$script,method=get"],
    |env| {
        js(&env, "/b.js");
        let c = own_over(
            &env,
            &["||bf.test^$script,method=get"],
            "||bf.test^$script,method=get,badfilter",
        )
        .await;
        assert!(!blocked(&env, &c, "bf.test", "/b.js").await);
        assert!(blocked(&env, &env.client(), "bf.test", "/b.js").await);
    }
);

e2e_test!(
    an_own_exception_beats_a_list_important_rule,
    rules = ["||imp.test^$script,method=get,important"],
    |env| {
        js(&env, "/i.js");
        let c = own_over(
            &env,
            &["||imp.test^$script,method=get,important"],
            "@@||imp.test^$script,method=get",
        )
        .await;
        assert!(!blocked(&env, &c, "imp.test", "/i.js").await);
        assert!(blocked(&env, &env.client(), "imp.test", "/i.js").await);
    }
);

e2e_test!(
    a_list_exception_never_cancels_an_own_rule,
    rules = ["@@||ex.test^$script,method=get"],
    |env| {
        js(&env, "/e.js");
        let c = own_over(
            &env,
            &["@@||ex.test^$script,method=get"],
            "||ex.test^$script,method=get",
        )
        .await;
        assert!(blocked(&env, &c, "ex.test", "/e.js").await);
        // Neither profile blocks it on the list's rules alone.
        assert!(!blocked(&env, &env.client(), "ex.test", "/e.js").await);
    }
);

e2e_test!(
    own_and_list_rules_merge_in_one_decision,
    rules = ["||mg.test^$removeparam=a,method=get"],
    |env| {
        env.origin.route("/p", MockResponse::ok("body"));
        let c = own_over(
            &env,
            &["||mg.test^$removeparam=a,method=get"],
            "||mg.test^$removeparam=b,method=get",
        )
        .await;
        send(&env, &c, "mg.test", "/p?a=1&b=2&c=3", "empty", &[], None)
            .await
            .unwrap();
        assert_eq!(
            env.origin.requests_for("/p").pop().unwrap().path_and_query,
            "/p?c=3"
        );
    }
);

e2e_test!(
    own_network_rules_judge_plain_http_on_the_connect_gate,
    rules = [],
    |env| {
        // Plain HTTP with no `$network` bypass is not pinned to an address: the connect-time gate
        // judges whatever address is dialled, including a rebound one.
        env.origin.route("/p", MockResponse::ok("plain"));
        let c = own(&env, &format!("{}$network", endpoint_both(&env))).await;
        let r = c
            .request(
                reqwest::Method::GET,
                &env.origin.http_url("plain.test", "/p"),
            )
            .send()
            .await;
        assert!(r.is_err(), "{r:?}");
        assert!(env.origin.requests_for("/p").is_empty());
        let d = env
            .client()
            .request(
                reqwest::Method::GET,
                &env.origin.http_url("plain.test", "/p"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(d.text().await.unwrap(), "plain");
    }
);

e2e_test!(
    an_own_badfilter_switches_off_a_list_network_rule,
    rules = [],
    |env| {
        env.origin.route("/n", MockResponse::ok("hi"));
        let ep = endpoint_both(&env);
        let rule = format!("{ep}$network");
        let c = own_over(&env, &[&rule], &format!("{rule},badfilter")).await;
        let r = send(&env, &c, "net.test", "/n", "document", &[], None)
            .await
            .unwrap();
        assert_eq!(r.text().await.unwrap(), "hi");
        // Without the `$badfilter` the same list rule drops the connection.
        let h = env.proxy.profiles();
        let p2 = h.profile("plain-own", "||nothing.test^");
        h.device("d2", p2, &["127.0.0.32"]);
        h.sync().await;
        let live = env
            .proxy
            .ctx
            .profiles()
            .table()
            .slot(p2)
            .unwrap()
            .load_full();
        e2e::install_rules_text(&live.engine, format!("{rule}\n"), true);
        let c2 = env.client_as(&ClientOpts::source("127.0.0.32"));
        assert!(send(&env, &c2, "net.test", "/n", "document", &[], None)
            .await
            .is_err());
    }
);

/// A WebSocket handshake to `host` from the device at `DEV`.
async fn ws_as_device(env: &TestEnv, host: &str, headers: &[(&str, &str)]) -> Result<u16, String> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind(format!("{DEV}:0").parse().unwrap()).unwrap();
    let tcp = sock.connect(env.proxy.entry_addr()).await.unwrap();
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
    an_own_engine_exception_lifts_a_list_extended_block_on_a_websocket,
    rules = [],
    |env| {
        // (The engine reports an exception only next to a block it overrides, so the lists block
        // the host too.)
        let list = "||wsx.test^\n||wsx.test^$websocket,top=top.test";
        let origin = [("origin", "http://top.test")];
        // The list's extended block applies to the device's handshake ...
        let c = own_over(&env, &list.lines().collect::<Vec<_>>(), "||nothing.test^").await;
        let _ = c;
        assert!(ws_as_device(&env, "wsx.test", &origin).await.is_err());
        // ... until the profile's own engine excepts the host (an own exception outranks it).
        let h = env.proxy.profiles();
        let p = h.profile("own-exc", "@@||wsx.test^");
        h.device("d3", p, &["127.0.0.33"]);
        h.sync().await;
        let live = env
            .proxy
            .ctx
            .profiles()
            .table()
            .slot(p)
            .unwrap()
            .load_full();
        e2e::install_rules_text(&live.engine, format!("{list}\n"), true);
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.33:0".parse().unwrap()).unwrap();
        let tcp = sock.connect(env.proxy.entry_addr()).await.unwrap();
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut req = format!("ws://wsx.test:{}/ws", env.origin.http_port())
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert("origin", "http://top.test".parse().unwrap());
        let ok = tokio_tungstenite::client_async(req, tcp).await;
        assert!(ok.is_ok(), "{:?}", ok.err());
    }
);
