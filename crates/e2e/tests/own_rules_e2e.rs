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
    own_nth(env, 0, base, rules).await
}

/// [`own_over`] for the `n`-th profile of a test (each has its own device address).
async fn own_nth(env: &TestEnv, n: u8, base: &[&str], rules: &str) -> TestClient {
    let text = |r: &[&str]| r.iter().map(|l| format!("{l}\n")).collect::<String>();
    let (name, ip) = if n == 0 {
        ("own".to_string(), DEV.to_string())
    } else {
        (format!("own{n}"), format!("127.0.0.{}", 100 + n))
    };
    let h = env.proxy.profiles();
    let p = h.profile(&name, rules);
    h.device(&format!("{name}-dev"), p, &[&ip]);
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
    env.client_as(&ClientOpts::source(&ip))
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

// ---- response-side kinds ----------------------------------------------------------------------
//
// The same rules written in the profile's own text change what the profile's devices get back, and
// the default profile's devices get the page untouched.

/// A script a `$header=x-ad:yes` rule blocks.
fn ad_script() -> MockResponse {
    MockResponse::ok("real();")
        .header("content-type", "application/javascript")
        .header("x-ad", "yes")
}

fn script_with(env: &TestEnv, path: &str, body: &str) {
    env.origin.route(
        path,
        MockResponse::ok(body).header("content-type", "application/javascript"),
    );
}

async fn text_of(r: Result<reqwest::Response, reqwest::Error>) -> String {
    r.unwrap().text().await.unwrap()
}

async fn script_text(env: &TestEnv, c: &TestClient, host: &str, path: &str) -> String {
    text_of(send(env, c, host, path, "script", &[], None).await).await
}

e2e_test!(
    an_own_header_rule_blocks_a_response_with_a_matching_header,
    rules = [],
    |env| {
        env.proxy
            .ctx
            .set_block_response(proxy_core::config::BlockResponse::Synthetic);
        env.origin.route("/hb.js", ad_script());
        let c = own(&env, "/hb.js^$header=x-ad:yes").await;
        assert!(refused(
            &send(&env, &c, "hb.test", "/hb.js", "script", &[], None).await
        ));
        let d = send(
            &env,
            &env.client(),
            "hb.test",
            "/hb.js",
            "script",
            &[],
            None,
        )
        .await;
        assert!(!refused(&d), "the default profile has no such rule");
    }
);

e2e_test!(
    an_own_exception_lifts_a_list_header_block,
    rules = ["/hx.js^$header=x-ad:yes"],
    |env| {
        env.proxy
            .ctx
            .set_block_response(proxy_core::config::BlockResponse::Synthetic);
        env.origin.route("/hx.js", ad_script());
        env.origin.route("/hy.js", ad_script());
        let c = own_over(
            &env,
            &["/hx.js^$header=x-ad:yes"],
            "@@/hx.js^$header=x-ad:yes",
        )
        .await;
        assert!(!refused(
            &send(&env, &c, "hx.test", "/hx.js", "script", &[], None).await
        ));
        let d = send(
            &env,
            &env.client(),
            "hx.test",
            "/hx.js",
            "script",
            &[],
            None,
        )
        .await;
        assert!(
            refused(&d),
            "the list's block stays for the default profile"
        );
        // The list's exception, the other way round, never cancels an own block.
        let c = own_nth(
            &env,
            1,
            &["@@/hy.js^$header=x-ad:yes"],
            "/hy.js^$header=x-ad:yes",
        )
        .await;
        assert!(refused(
            &send(&env, &c, "hy.test", "/hy.js", "script", &[], None).await
        ));
    }
);

e2e_test!(
    an_own_removeheader_strips_a_response_header,
    rules = [],
    |env| {
        env.origin.route(
            "/h",
            MockResponse::ok("x")
                .header("x-secret", "1")
                .header("x-keep", "2"),
        );
        let c = own(&env, "||rr.test^$removeheader=x-secret").await;
        let r = send(&env, &c, "rr.test", "/h", "empty", &[], None)
            .await
            .unwrap();
        assert!(r.headers().get("x-secret").is_none());
        assert_eq!(r.headers()["x-keep"], "2");
        let d = send(&env, &env.client(), "rr.test", "/h", "empty", &[], None)
            .await
            .unwrap();
        assert_eq!(d.headers()["x-secret"], "1");
    }
);

fn csp_lines(r: &reqwest::Response) -> Vec<String> {
    r.headers()
        .get_all("content-security-policy")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

const PAGE: &str = "<!DOCTYPE html><html><head></head><body><p>hi</p></body></html>";

e2e_test!(
    own_csp_rules_add_a_policy_and_meet_the_lists_by_layer,
    rules = [
        "||cs-list.test^$csp=img-src 'none'",
        "||cs-both.test^$csp=font-src 'none',important",
    ],
    |env| {
        for p in ["/a", "/b", "/c", "/d"] {
            env.origin.route(p, MockResponse::html(PAGE));
        }
        let lists = [
            "||cs-list.test^$csp=img-src 'none'",
            "||cs-both.test^$csp=font-src 'none',important",
            "@@||cs-own.test^$csp",
        ];
        let own_text = "||cs-own.test^$csp=media-src 'none'\n@@||cs-list.test^$csp\n\
            @@||cs-both.test^$csp\n||cs-new.test^$csp=object-src 'none'";
        let c = own_over(&env, &lists, own_text).await;
        let get = |host: &'static str, p: &'static str| {
            let (env, c) = (&env, &c);
            async move { send(env, c, host, p, "document", &[], None).await.unwrap() }
        };
        // An own policy is added; a list's `@@$csp` does not cancel it.
        let r = get("cs-own.test", "/a").await;
        assert!(
            csp_lines(&r).iter().any(|l| l.contains("media-src 'none'")),
            "{:?}",
            csp_lines(&r)
        );
        // An own exception cancels the list's policy, `$important` or not.
        assert!(csp_lines(&get("cs-list.test", "/b").await).is_empty());
        assert!(csp_lines(&get("cs-both.test", "/c").await).is_empty());
        let r = get("cs-new.test", "/d").await;
        assert!(csp_lines(&r)
            .iter()
            .any(|l| l.contains("object-src 'none'")));
        // The default profile gets the list's policy and none of the own ones.
        let d = send(
            &env,
            &env.client(),
            "cs-list.test",
            "/b",
            "document",
            &[],
            None,
        )
        .await
        .unwrap();
        assert!(csp_lines(&d).iter().any(|l| l.contains("img-src 'none'")));
        let d = send(
            &env,
            &env.client(),
            "cs-new.test",
            "/d",
            "document",
            &[],
            None,
        )
        .await
        .unwrap();
        assert!(csp_lines(&d).is_empty());
    }
);

e2e_test!(
    an_own_urlblock_exception_cancels_the_lists_policies_of_the_page,
    rules = [],
    |env| {
        env.origin.route("/p", MockResponse::html(PAGE));
        let rule = "||ub.test^$csp=img-src 'none'";
        let c = own_over(&env, &[rule], "@@||ub.test^$urlblock").await;
        let r = send(&env, &c, "ub.test", "/p", "document", &[], None)
            .await
            .unwrap();
        assert!(csp_lines(&r).is_empty(), "{:?}", csp_lines(&r));
        // Without the exception the same list rule applies.
        let c2 = own_nth(&env, 1, &[rule], "||nothing.test^").await;
        let r = send(&env, &c2, "ub.test", "/p", "document", &[], None)
            .await
            .unwrap();
        assert!(!csp_lines(&r).is_empty());
    }
);

e2e_test!(
    an_own_cookie_rule_strips_set_cookie_lines_and_request_cookies,
    rules = [],
    |env| {
        env.origin.route(
            "/c",
            MockResponse::ok("x")
                .header("set-cookie", "track=1; Path=/")
                .header("set-cookie", "keep=2; Path=/"),
        );
        let c = own(&env, "||ck.test^$cookie=track").await;
        let r = send(
            &env,
            &c,
            "ck.test",
            "/c",
            "empty",
            &[("cookie", "track=9; keep=8")],
            None,
        )
        .await
        .unwrap();
        let set: Vec<_> = r.headers().get_all("set-cookie").iter().collect();
        assert_eq!(set.len(), 1, "{set:?}");
        assert!(set[0].to_str().unwrap().starts_with("keep=2"));
        let seen = env.origin.requests_for("/c").pop().unwrap();
        let cookie = seen
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        assert_eq!(cookie, "keep=8");
        // The default profile keeps both lines.
        let d = send(&env, &env.client(), "ck.test", "/c", "empty", &[], None)
            .await
            .unwrap();
        assert_eq!(d.headers().get_all("set-cookie").iter().count(), 2);
    }
);

e2e_test!(
    an_own_replace_rewrites_a_body_and_meets_the_lists_by_layer,
    rules = ["||ctl.test^$replace=/adsbygoogle/listed/"],
    |env| {
        for p in ["/own.js", "/lex.js", "/bad.js", "/ct.js"] {
            script_with(&env, p, "var x='adsbygoogle';");
        }
        const RAW: &str = "var x='adsbygoogle';";
        // Own rule alone.
        let c = own(&env, "||rep.test^$replace=/adsbygoogle/noads/").await;
        assert_eq!(
            script_text(&env, &c, "rep.test", "/own.js").await,
            "var x='noads';"
        );
        assert_eq!(
            script_text(&env, &env.client(), "rep.test", "/own.js").await,
            RAW,
            "the default profile has no such rule"
        );
        // A list's exception never cancels an own `$replace`.
        let c = own_nth(
            &env,
            1,
            &["@@||lex.test^$replace"],
            "||lex.test^$replace=/adsbygoogle/noads/",
        )
        .await;
        assert_eq!(
            script_text(&env, &c, "lex.test", "/lex.js").await,
            "var x='noads';"
        );
        // An own `$badfilter` switches off the list's `$replace` of the same text.
        let rule = "||bad.test^$replace=/adsbygoogle/listed/";
        let c = own_nth(&env, 2, &[rule], &format!("{rule},badfilter")).await;
        assert_eq!(script_text(&env, &c, "bad.test", "/bad.js").await, RAW);
        // An own `@@$content` beats the list's `$replace`.
        let c = own_nth(
            &env,
            3,
            &["||ct.test^$replace=/adsbygoogle/listed/"],
            "@@||ct.test^$content",
        )
        .await;
        assert_eq!(script_text(&env, &c, "ct.test", "/ct.js").await, RAW);
        // Control: the list's `$replace` applies where nothing cancels it (the default profile
        // holds it as a list rule).
        assert_eq!(
            script_text(&env, &env.client(), "ctl.test", "/ct.js").await,
            "var x='listed';"
        );
    }
);

e2e_test!(
    an_own_jsonprune_removes_a_key_from_an_api_response,
    rules = [],
    |env| {
        env.origin.route(
            "/api",
            MockResponse::ok(r#"{"ads":[1,2],"keep":{"a":1}}"#)
                .header("content-type", "application/json"),
        );
        let c = own(&env, "/api^$jsonprune=\\$.ads").await;
        let r = send(&env, &c, "jp.test", "/api", "empty", &[], None).await;
        let j: serde_json::Value = serde_json::from_str(&text_of(r).await).unwrap();
        assert_eq!(j, serde_json::json!({"keep": {"a": 1}}));
        let r = send(&env, &env.client(), "jp.test", "/api", "empty", &[], None).await;
        let j: serde_json::Value = serde_json::from_str(&text_of(r).await).unwrap();
        assert!(j.get("ads").is_some());
    }
);

e2e_test!(
    own_html_filters_remove_elements_streamed_and_parsed,
    rules = [],
    |env| {
        env.origin.route(
            "/s",
            MockResponse::html("<!DOCTYPE html><html><head><script>detect_adblock()</script><script>keep_me()</script></head><body>b</body></html>"),
        );
        env.origin.route(
            "/d",
            MockResponse::html("<!DOCTYPE html><html><head></head><body><div><span class=\"ad\">x</span></div><div><i>keep_this</i></div></body></html>"),
        );
        let c = own(
            &env,
            "hf.test##^script:has-text(detect_adblock)\nhf.test##^div:has(span.ad)",
        )
        .await;
        let s = text_of(send(&env, &c, "hf.test", "/s", "document", &[], None).await).await;
        assert!(
            !s.contains("detect_adblock") && s.contains("keep_me()"),
            "{s}"
        );
        let d = text_of(send(&env, &c, "hf.test", "/d", "document", &[], None).await).await;
        assert!(
            !d.contains("class=\"ad\"") && d.contains("keep_this"),
            "{d}"
        );
        let s =
            text_of(send(&env, &env.client(), "hf.test", "/s", "document", &[], None).await).await;
        assert!(s.contains("detect_adblock"));
    }
);

// ---- page-level exceptions across the layers ----------------------------------------------------
//
// A list's exception never cancels an own rule; an own exception cancels both layers' rules.

const DOC: &str = "<html><head></head><body>x</body></html>";

async fn page(env: &TestEnv, c: &TestClient, host: &str) -> String {
    text_of(send(env, c, host, "/p", "document", &[], None).await).await
}

/// The text of the inline bundles (`/__adblock__/s/..js`) a page references.
async fn bundles_of(env: &TestEnv, c: &TestClient, host: &str, html: &str) -> String {
    let mut all = String::new();
    let mut rest = html;
    while let Some(i) = rest.find("src=\"/__adblock__/s/") {
        let r = &rest[i + 5..];
        let path = &r[..r.find('"').unwrap()];
        let b = c
            .request(reqwest::Method::GET, &env.origin.https_url(host, path))
            .send()
            .await
            .unwrap();
        all.push_str(&b.text().await.unwrap());
        rest = &r[1..];
    }
    all
}

/// `html` plus its bundles, to look for what a page runs.
async fn page_and_bundles(env: &TestEnv, c: &TestClient, host: &str) -> String {
    let html = page(env, c, host).await;
    let b = bundles_of(env, c, host, &html).await;
    format!("{html}\n{b}")
}

e2e_test!(
    a_list_elemhide_exception_keeps_an_own_hide_and_an_own_one_clears_both,
    rules = [],
    |env| {
        env.origin.route("/p", MockResponse::html(DOC));
        let list = ["pl.test##.list-ad", "@@||pl.test^$elemhide"];
        let c = own_over(&env, &list, "pl.test##.own-ad").await;
        let h = page(&env, &c, "pl.test").await;
        assert!(h.contains(".own-ad") && !h.contains(".list-ad"), "{h}");
        // The other way round: an own exception switches off both layers' hides.
        let list = ["po.test##.list-ad"];
        let c = own_nth(&env, 1, &list, "po.test##.own-ad\n@@||po.test^$elemhide").await;
        let h = page(&env, &c, "po.test").await;
        assert!(!h.contains(".own-ad") && !h.contains(".list-ad"), "{h}");
    }
);

e2e_test!(
    a_list_jsinject_exception_keeps_an_own_script_and_scriptlet_and_an_own_one_clears_both,
    rules = [],
    |env| {
        env.origin.route("/p", MockResponse::html(DOC));
        let own_rules = "pj.test#%#window.__own=1;\n\
            pj.test#%#//scriptlet('prevent-element-src-loading', 'script', 'own.example')";
        let list = [
            "pj.test#%#window.__lst=1;",
            "pj.test#%#//scriptlet('prevent-element-src-loading', 'script', 'lst.example')",
            "@@||pj.test^$jsinject",
        ];
        let c = own_over(&env, &list, own_rules).await;
        let h = page_and_bundles(&env, &c, "pj.test").await;
        assert!(
            h.contains("window.__own=1;") && h.contains("own.example"),
            "{h}"
        );
        assert!(
            !h.contains("window.__lst=1;") && !h.contains("lst.example"),
            "{h}"
        );
        // An own exception switches both layers off.
        let list = ["po2.test#%#window.__lst=1;"];
        let rules = format!(
            "{}\n@@||po2.test^$jsinject",
            own_rules.replace("pj.", "po2.")
        );
        let c = own_nth(&env, 1, &list, &rules).await;
        let h = page_and_bundles(&env, &c, "po2.test").await;
        assert!(
            !h.contains("window.__own=1;") && !h.contains("window.__lst=1;"),
            "{h}"
        );
    }
);

e2e_test!(
    a_list_generichide_exception_keeps_an_own_generic_hide_and_an_own_one_clears_both,
    rules = [],
    |env| {
        env.origin.route("/p", MockResponse::html(DOC));
        let list = ["##div[data-list-gen]", "@@||pg.test^$generichide"];
        let c = own_over(&env, &list, "##div[data-own-gen]").await;
        let h = page(&env, &c, "pg.test").await;
        assert!(
            h.contains("data-own-gen") && !h.contains("data-list-gen"),
            "{h}"
        );
        let c = own_nth(
            &env,
            1,
            &["##div[data-list-gen]"],
            "##div[data-own-gen]\n@@||pg2.test^$generichide",
        )
        .await;
        let h = page(&env, &c, "pg2.test").await;
        assert!(
            !h.contains("data-own-gen") && !h.contains("data-list-gen"),
            "{h}"
        );
    }
);

e2e_test!(
    a_list_document_exception_keeps_an_own_procedural_rule_script_and_referrer_policy,
    rules = [],
    |env| {
        env.origin.route("/p", MockResponse::html(DOC));
        let own_rules = "[$path=/p]pd.test#?#.own-proc:has-text(Ad)\n\
            pd.test#%#window.__own=1;\n\
            ||pd.test^$referrerpolicy=origin";
        let list = [
            "[$path=/p]pd.test#?#.list-proc:has-text(Ad)",
            "pd.test#%#window.__lst=1;",
            "@@||pd.test^$document",
        ];
        let c = own_over(&env, &list, own_rules).await;
        let r = send(&env, &c, "pd.test", "/p", "document", &[], None)
            .await
            .unwrap();
        assert_eq!(r.headers()["referrer-policy"], "origin");
        let html = r.text().await.unwrap();
        let h = format!("{html}\n{}", bundles_of(&env, &c, "pd.test", &html).await);
        assert!(
            h.contains(".own-proc") && h.contains("window.__own=1;"),
            "{h}"
        );
        assert!(
            !h.contains(".list-proc") && !h.contains("window.__lst=1;"),
            "{h}"
        );
        // An own `@@$document` switches off both layers.
        let rules = "[$path=/p]pd2.test#?#.own-proc:has-text(Ad)\npd2.test#%#window.__own=1;\n\
            @@||pd2.test^$document";
        let list = [
            "[$path=/p]pd2.test#?#.list-proc:has-text(Ad)",
            "pd2.test#%#window.__lst=1;",
        ];
        let c = own_nth(&env, 1, &list, rules).await;
        let html = page(&env, &c, "pd2.test").await;
        let h = format!("{html}\n{}", bundles_of(&env, &c, "pd2.test", &html).await);
        assert!(!h.contains(".own-proc") && !h.contains(".list-proc"), "{h}");
        assert!(
            !h.contains("window.__own=1;") && !h.contains("window.__lst=1;"),
            "{h}"
        );
    }
);

e2e_test!(
    own_hls_xmlprune_permissions_and_referrerpolicy_apply,
    rules = [],
    |env| {
        let pl = "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\nhttps://cdn.ow.test/c1.ts\n#EXTINF:4,\nhttps://ads.ow.test/ad1.ts\n#EXT-X-ENDLIST\n";
        env.origin.route(
            "/v.m3u8",
            MockResponse::ok(pl).header("content-type", "application/vnd.apple.mpegurl"),
        );
        env.origin.route(
            "/vast",
            MockResponse::ok("<VAST><Ad sequence=\"1\"/><Ad sequence=\"2\"/></VAST>")
                .header("content-type", "text/xml"),
        );
        env.origin.route("/p", MockResponse::html(DOC));
        let c = own(
            &env,
            ".m3u8$hls=/ads\\.ow\\.test/\n/vast^$xmlprune=//Ad[@sequence='1']\n\
             ||ow.test^$permissions=geolocation=()\n||ow.test^$referrerpolicy=origin",
        )
        .await;
        let out = text_of(send(&env, &c, "ow.test", "/v.m3u8", "empty", &[], None).await).await;
        assert!(!out.contains("ad1.ts") && out.contains("c1.ts"), "{out}");
        let out = text_of(send(&env, &c, "ow.test", "/vast", "empty", &[], None).await).await;
        assert!(
            !out.contains("sequence=\"1\"") && out.contains("sequence=\"2\""),
            "{out}"
        );
        let r = send(&env, &c, "ow.test", "/p", "document", &[], None)
            .await
            .unwrap();
        assert_eq!(r.headers()["permissions-policy"], "geolocation=()");
        assert_eq!(r.headers()["referrer-policy"], "origin");
        // The default profile has none of them.
        let d = send(&env, &env.client(), "ow.test", "/p", "document", &[], None)
            .await
            .unwrap();
        assert!(d.headers().get("permissions-policy").is_none());
        assert!(d.headers().get("referrer-policy").is_none());
    }
);

e2e_test!(
    the_same_csp_policy_from_both_layers_is_one_header,
    rules = [],
    |env| {
        env.origin.route("/p", MockResponse::html(PAGE));
        let rule = "||cd.test^$csp=img-src 'none'";
        let c = own_over(&env, &[rule], rule).await;
        let r = send(&env, &c, "cd.test", "/p", "document", &[], None)
            .await
            .unwrap();
        let n = csp_lines(&r)
            .iter()
            .filter(|l| l.contains("img-src 'none'"))
            .count();
        assert_eq!(n, 1, "{:?}", csp_lines(&r));
    }
);
