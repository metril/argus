//! `$urlblock` / `$document` page-level exceptions through the real proxy: on a page one covers,
//! the requests the page makes are not blocked, redirected or rewritten, and the same requests
//! from any other page are.

use e2e::{e2e_test, ClientOpts, MockResponse, TestClient, TestEnv};
use filter_engine::EventAction;

/// A request for `https://host/path` made by the page `page` (its `Referer`), as `dest`.
async fn fetch(
    env: &TestEnv,
    c: &TestClient,
    host: &str,
    path: &str,
    page: Option<&str>,
    dest: &str,
) -> Out {
    fetch_h(env, c, host, path, page, dest, &[]).await
}

/// [`fetch`] with more request headers.
async fn fetch_h(
    env: &TestEnv,
    c: &TestClient,
    host: &str,
    path: &str,
    page: Option<&str>,
    dest: &str,
    more: &[(&str, &str)],
) -> Out {
    match send(env, c, host, path, page, dest, more).await {
        Ok(r) => out(&r),
        // `block_response = fail` aborts the stream: a transport error, never a timeout.
        Err(e) if !e.is_timeout() => Out::Blocked,
        Err(e) => panic!("request: {e:?}"),
    }
}

async fn send(
    env: &TestEnv,
    c: &TestClient,
    host: &str,
    path: &str,
    page: Option<&str>,
    dest: &str,
    more: &[(&str, &str)],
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
    for (k, v) in more {
        rb = rb.header(*k, *v);
    }
    rb.send().await
}

#[derive(Debug, PartialEq, Eq)]
enum Out {
    Passed,
    Blocked,
    Redirected,
}

fn out(r: &reqwest::Response) -> Out {
    match r.headers().get("x-adblock").and_then(|v| v.to_str().ok()) {
        Some("blocked") => Out::Blocked,
        Some("redirected") => Out::Redirected,
        _ => Out::Passed,
    }
}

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

fn rules_text(rules: &[&str]) -> String {
    rules.iter().map(|r| format!("{r}\n")).collect()
}

/// A device whose profile has `overlay` as its own rules and `base` as its list rules (installed
/// straight into the profile's list engine, as the list service would).
async fn device(env: &TestEnv, base: &[&str], overlay: &str, ip: &str) -> TestClient {
    let h = env.proxy.profiles();
    let p = h.profile("ub", overlay);
    h.device("d", p, &[ip]);
    h.sync().await;
    let live = env
        .proxy
        .ctx
        .profiles()
        .table()
        .slot(p)
        .unwrap()
        .load_full();
    e2e::install_rules_text(&live.engine, rules_text(base), true);
    env.client_as(&ClientOpts::source(ip))
}

const RULES: [&str; 8] = [
    // An engine block, an engine `$important` block, an extended `$denyallow` block.
    "||ads.test^",
    "||imp.test^$important",
    "||ext.test^$denyallow=cdn.test",
    // The page-level exceptions: the extended `$urlblock`, and the engine-held `$document`.
    "@@||p.test^$urlblock",
    "@@||doc.test^$document",
    // A block only that page's exception names (to see another page's stays blocked).
    "||other.test^",
    "/r.js$script,redirect=noopjs",
    "||rm.test^$removeparam=utm",
];

const PAGES: [&str; 2] = ["p.test", "doc.test"];

e2e_test!(
    a_page_level_exception_lifts_the_blocks_of_the_requests_that_page_makes,
    rules = RULES,
    |env| {
        js(
            &env,
            &["/a.js", "/i.js", "/e.js", "/o.js", "/r.js", "/m.js"],
        );
        let c = env.client();
        let hosts = [
            ("ads.test", "/a.js"),
            ("imp.test", "/i.js"),
            ("ext.test", "/e.js"),
            ("other.test", "/o.js"),
        ];
        for page in PAGES {
            for (h, p) in hosts {
                let r = fetch(&env, &c, h, p, Some(page), "script").await;
                assert_eq!(r, Out::Passed, "{h}{p} from {page}");
            }
            // Every kind of request the page makes, not only scripts.
            let r = fetch(&env, &c, "ads.test", "/a.js", Some(page), "empty").await;
            assert_eq!(r, Out::Passed, "xhr from {page}");
            let r = fetch(&env, &c, "ads.test", "/a.js", Some(page), "image").await;
            assert_eq!(r, Out::Passed, "image from {page}");
        }
        // The same requests from any other page are blocked, `$important` and extended included.
        for (h, p) in hosts {
            let r = fetch(&env, &c, h, p, Some("elsewhere.test"), "script").await;
            assert_eq!(r, Out::Blocked, "{h}{p} from elsewhere.test");
        }
        // Without a page (no `Referer`) nothing says which page asks: the blocks stand.
        let r = fetch(&env, &c, "ads.test", "/a.js", None, "script").await;
        assert_eq!(r, Out::Blocked);
    }
);

e2e_test!(
    a_redirect_and_a_removeparam_are_not_applied_on_the_covered_page,
    rules = RULES,
    |env| {
        js(&env, &["/r.js"]);
        env.origin.route("/m.js", MockResponse::ok("body"));
        let c = env.client();
        for page in PAGES {
            // `$redirect`: the real script passes instead of the stub.
            let r = fetch(&env, &c, "red.test", "/r.js", Some(page), "script").await;
            assert_eq!(r, Out::Passed, "{page}");
        }
        let r = fetch(
            &env,
            &c,
            "red.test",
            "/r.js",
            Some("elsewhere.test"),
            "script",
        )
        .await;
        assert_eq!(r, Out::Redirected);
        // `$removeparam`: the origin sees the whole query from the covered pages, the cleaned
        // one from the others.
        for page in PAGES {
            fetch(&env, &c, "rm.test", "/m.js?a=1&utm=2", Some(page), "empty").await;
        }
        fetch(
            &env,
            &c,
            "rm.test",
            "/m.js?a=1&utm=2",
            Some("elsewhere.test"),
            "empty",
        )
        .await;
        let seen: Vec<String> = env
            .origin
            .requests_for("/m.js")
            .into_iter()
            .map(|r| r.path_and_query)
            .collect();
        assert_eq!(
            seen,
            ["/m.js?a=1&utm=2", "/m.js?a=1&utm=2", "/m.js?a=1"],
            "{seen:?}"
        );
    }
);

e2e_test!(
    a_frames_request_is_covered_by_the_top_page_that_framed_it,
    rules = ["||ads.test^", "@@||p.test^$urlblock"],
    |env| {
        js(&env, &["/a.js"]);
        env.origin
            .route("/f.html", MockResponse::html("<html><body>f</body></html>"));
        let c = env.client();
        let frame = authority(&env, "frame.test");
        let from = |page: &str| {
            let (env, c, page) = (&env, &c, page.to_string());
            async move { fetch(env, c, "ads.test", "/a.js", Some(&page), "script").await }
        };
        let navigate = |parent: Option<&str>, dest: &'static str| {
            let (env, c, parent) = (&env, &c, parent.map(str::to_string));
            async move { fetch(env, c, "frame.test", "/f.html", parent.as_deref(), dest).await }
        };
        // The top page is not known: the frame's own address decides.
        assert_eq!(from(&frame).await, Out::Blocked);
        // The covered page frames frame.test: what the frame requests is the covered page's.
        navigate(Some("p.test"), "iframe").await;
        assert_eq!(from(&frame).await, Out::Passed);
        // A page that is not covered frames it: blocked again.
        navigate(Some("other.test"), "iframe").await;
        assert_eq!(from(&frame).await, Out::Blocked);
        // The covered page frames it again, but another page framed it meanwhile: the proxy
        // cannot tell which tab asks, so it stays unknown (never the covered page's).
        navigate(Some("p.test"), "iframe").await;
        assert_eq!(from(&frame).await, Out::Blocked);
        // Opened as a page of its own the origin starts afresh.
        navigate(None, "document").await;
        navigate(Some("p.test"), "iframe").await;
        assert_eq!(from(&frame).await, Out::Passed);
        // The frame's own request for the frame document is the page's too.
        let r = fetch(&env, &c, "ads.test", "/f.html", Some("p.test"), "iframe").await;
        assert_eq!(r, Out::Passed);
        let r = fetch(
            &env,
            &c,
            "ads.test",
            "/f.html",
            Some("other.test"),
            "iframe",
        )
        .await;
        assert_eq!(r, Out::Blocked);
    }
);

e2e_test!(
    a_header_block_of_the_response_is_lifted_too,
    rules = ["/hdr.js^$header=x-ad:yes", "@@||p.test^$urlblock"],
    |env| {
        env.origin.route(
            "/hdr.js",
            MockResponse::ok("real();")
                .header("content-type", "application/javascript")
                .header("x-ad", "yes"),
        );
        let c = env.client();
        let r = fetch(&env, &c, "h.test", "/hdr.js", Some("p.test"), "script").await;
        assert_eq!(r, Out::Passed);
        let r = fetch(
            &env,
            &c,
            "h.test",
            "/hdr.js",
            Some("elsewhere.test"),
            "script",
        )
        .await;
        assert_eq!(r, Out::Blocked);
    }
);

// ---- the profile's own rules and the lists ----------------------------------------------------

e2e_test!(
    an_own_exception_lifts_a_list_block_and_a_list_exception_never_lifts_an_own_one,
    rules = [],
    |env| {
        js(
            &env,
            &["/list.js", "/imp.js", "/own.js", "/own-ext.js", "/red.js"],
        );
        // The lists block (one `$important`), redirect, and carry an exception for `listpage`;
        // the profile's own rules block too, and carry one for `ownpage`.
        let c = device(
            &env,
            &[
                "||l.test^",
                "||li.test^$important",
                "/r.js$script,redirect=noopjs",
                "@@||listpage.test^$urlblock",
            ],
            &rules_text(&[
                "||o.test^",
                "||oe.test^$denyallow=cdn.test",
                "@@||ownpage.test^$urlblock",
            ]),
            "127.0.0.72",
        )
        .await;
        let one = |host: &'static str, path: &'static str, page: &'static str| {
            let (env, c) = (&env, &c);
            async move { fetch(env, c, host, path, Some(page), "script").await }
        };
        // Own exception: lifts the lists' blocks (also `$important`) and its own.
        assert_eq!(one("l.test", "/list.js", "ownpage.test").await, Out::Passed);
        assert_eq!(one("li.test", "/imp.js", "ownpage.test").await, Out::Passed);
        assert_eq!(one("red.test", "/r.js", "ownpage.test").await, Out::Passed);
        assert_eq!(one("o.test", "/own.js", "ownpage.test").await, Out::Passed);
        assert_eq!(
            one("oe.test", "/own-ext.js", "ownpage.test").await,
            Out::Passed
        );
        // List exception: lifts the lists' blocks, never an own block (engine or extended).
        assert_eq!(
            one("l.test", "/list.js", "listpage.test").await,
            Out::Passed
        );
        assert_eq!(
            one("li.test", "/imp.js", "listpage.test").await,
            Out::Passed
        );
        assert_eq!(one("red.test", "/r.js", "listpage.test").await, Out::Passed);
        assert_eq!(
            one("o.test", "/own.js", "listpage.test").await,
            Out::Blocked
        );
        assert_eq!(
            one("oe.test", "/own-ext.js", "listpage.test").await,
            Out::Blocked
        );
        // Elsewhere everything blocks.
        assert_eq!(one("l.test", "/list.js", "else.test").await, Out::Blocked);
        assert_eq!(one("li.test", "/imp.js", "else.test").await, Out::Blocked);
        assert_eq!(one("o.test", "/own.js", "else.test").await, Out::Blocked);
    }
);

e2e_test!(
    a_document_exception_of_the_lists_or_of_the_profile_works_the_same_way,
    rules = [],
    |env| {
        js(&env, &["/l.js", "/o.js"]);
        // Engine-held `@@$document` on both sides.
        let c = device(
            &env,
            &["||l.test^", "@@||listdoc.test^$document"],
            &rules_text(&["||o.test^", "@@||owndoc.test^$document"]),
            "127.0.0.73",
        )
        .await;
        let one = |host: &'static str, path: &'static str, page: &'static str| {
            let (env, c) = (&env, &c);
            async move { fetch(env, c, host, path, Some(page), "script").await }
        };
        assert_eq!(one("l.test", "/l.js", "listdoc.test").await, Out::Passed);
        assert_eq!(one("o.test", "/o.js", "listdoc.test").await, Out::Blocked);
        assert_eq!(one("l.test", "/l.js", "owndoc.test").await, Out::Passed);
        assert_eq!(one("o.test", "/o.js", "owndoc.test").await, Out::Passed);
        assert_eq!(one("l.test", "/l.js", "else.test").await, Out::Blocked);
        assert_eq!(one("o.test", "/o.js", "else.test").await, Out::Blocked);
    }
);

// ---- what stays -------------------------------------------------------------------------------

e2e_test!(
    a_navigation_is_judged_as_the_page_it_opens_not_by_the_page_that_linked_it,
    rules = ["||nav.test^$document", "@@||p.test^$urlblock"],
    |env| {
        env.origin
            .route("/x.html", MockResponse::html("<html><body>x</body></html>"));
        let c = env.client();
        // A top-level navigation is judged as the page it opens, whatever the `Referer` says.
        let r = fetch(&env, &c, "nav.test", "/x.html", Some("p.test"), "document").await;
        assert_eq!(r, Out::Blocked);
        // The covered page's own document stays reachable.
        let r = fetch(&env, &c, "p.test", "/x.html", None, "document").await;
        assert_eq!(r, Out::Passed);
    }
);

// ---- the request log: one row, naming the exception ------------------------------------------

e2e_test!(
    a_lifted_request_is_one_log_row_that_names_the_exception,
    rules = [
        "||ads.test^",
        "||ext.test^$denyallow=cdn.test",
        "/h.js^$header=x-ad:yes",
        "@@||p.test^$urlblock",
        "@@||doc.test^$document",
    ],
    |env| {
        js(&env, &["/a.js", "/e.js", "/ok.js", "/a2.js"]);
        env.origin.route(
            "/h.js",
            MockResponse::ok("real();")
                .header("content-type", "application/javascript")
                .header("x-ad", "yes"),
        );
        let c = env.client();
        let cases = [
            ("ads.test", "/a.js", "p.test", "@@||p.test^$urlblock"),
            ("ext.test", "/e.js", "p.test", "@@||p.test^$urlblock"),
            ("h.test", "/h.js", "p.test", "@@||p.test^$urlblock"),
            ("ads.test", "/a2.js", "doc.test", "@@||doc.test^$document"),
            ("ok.test", "/ok.js", "p.test", ""),
        ];
        for (h, p, page, _) in cases {
            let r = fetch(&env, &c, h, p, Some(page), "script").await;
            assert_eq!(r, Out::Passed, "{h}{p}");
        }
        let events = env.proxy.engine.recent_requests(200);
        for (_, p, _, rule) in cases {
            let rows: Vec<_> = events.iter().filter(|e| e.url.ends_with(p)).collect();
            assert_eq!(rows.len(), 1, "{p}: {rows:?}");
            assert_eq!(rows[0].action, EventAction::Allowed, "{p}");
            assert_eq!(rows[0].rule.as_deref().unwrap_or(""), rule, "{p}");
        }
    }
);

// ---- no page information, origin-only referers ------------------------------------------------

e2e_test!(
    a_request_that_names_no_page_never_lifts_its_own_block,
    rules = [
        "/blk.js$script",
        "@@||x.test^$urlblock",
        "@@||y.test^$document"
    ],
    |env| {
        js(&env, &["/blk.js"]);
        let c = env.client();
        let same = [("sec-fetch-site", "same-origin")];
        for host in ["x.test", "y.test"] {
            // No `Referer`, no `Origin`: nothing says which page asks.
            let r = fetch_h(&env, &c, host, "/blk.js", None, "script", &same).await;
            assert_eq!(r, Out::Blocked, "{host}");
            let r = fetch_h(&env, &c, host, "/blk.js", None, "script", &[]).await;
            assert_eq!(r, Out::Blocked, "{host} without fetch metadata");
            // The page named: lifted.
            let r = fetch_h(&env, &c, host, "/blk.js", Some(host), "script", &same).await;
            assert_eq!(r, Out::Passed, "{host} from itself");
        }
    }
);

e2e_test!(
    a_cross_origin_referer_carries_the_origin_and_only_a_host_wide_exception_covers_it,
    rules = [],
    |env| {
        js(&env, &["/a.js"]);
        env.origin
            .route("/", MockResponse::html("<html><body>x</body></html>"));
        env.origin
            .route("/other", MockResponse::html("<html><body>y</body></html>"));
        let (front, wide) = (authority(&env, "front.test"), authority(&env, "wide.test"));
        let c = device(
            &env,
            &[
                "||ads.test^",
                &format!("@@|https://{front}/|$document"),
                "@@||wide.test^$document",
            ],
            "",
            "127.0.0.74",
        )
        .await;
        let ask = |page: &str| {
            let (env, c, page) = (&env, &c, page.to_string());
            async move { fetch(env, c, "ads.test", "/a.js", Some(&page), "script").await }
        };
        // Only the origin of the page is known, and the exception names the front page alone.
        assert_eq!(ask(&front).await, Out::Blocked);
        // A host-wide exception covers the origin.
        assert_eq!(ask(&wide).await, Out::Passed);
        // The proxy saw the front page load: the origin shows that page, which the exception covers.
        fetch(&env, &c, "front.test", "/", None, "document").await;
        assert_eq!(ask(&front).await, Out::Passed);
        // Another page of the origin loaded (maybe in another tab): the proxy cannot say which
        // page asks, so the front-page exception covers nothing.
        fetch(&env, &c, "front.test", "/other", None, "document").await;
        assert_eq!(ask(&front).await, Out::Blocked);
    }
);

// ---- the response side ------------------------------------------------------------------------

/// A response of `host/path` requested by `page`: its `x-secret` header, `Set-Cookie` and body.
async fn response_of(
    env: &TestEnv,
    c: &TestClient,
    host: &str,
    path: &str,
    page: &str,
) -> (bool, bool, String) {
    let r = send(env, c, host, path, Some(page), "empty", &[])
        .await
        .unwrap();
    let secret = r.headers().contains_key("x-secret");
    let cookie = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .any(|v| v.to_str().is_ok_and(|v| v.starts_with("sid=")));
    (secret, cookie, r.text().await.unwrap())
}

e2e_test!(
    page_exceptions_switch_off_cookie_header_and_body_rules_as_adguards_kb_says,
    rules = [
        "||rs.test^$replace=/adsbygoogle/noads/",
        "||rs.test^$removeheader=x-secret",
        "||rs.test^$cookie=sid",
        "/api.json^$jsonprune=\\$.ads",
        "@@||urlpage.test^$urlblock",
        "@@||contentpage.test^$content",
        "@@||docpage.test^$document",
    ],
    |env| {
        env.origin.route(
            "/r.txt",
            MockResponse::ok("adsbygoogle")
                .header("content-type", "text/plain")
                .header("x-secret", "1")
                .header("set-cookie", "sid=1; Path=/"),
        );
        env.origin.route(
            "/api.json",
            MockResponse::ok(r#"{"ads":[1],"keep":2}"#).header("content-type", "application/json"),
        );
        let c = env.client();
        let r = |page: &'static str| {
            let (env, c) = (&env, &c);
            async move { response_of(env, c, "rs.test", "/r.txt", page).await }
        };
        let j = |page: &'static str| {
            let (env, c) = (&env, &c);
            async move { response_of(env, c, "j.test", "/api.json", page).await.2 }
        };
        // Elsewhere every rule applies.
        assert_eq!(r("else.test").await, (false, false, "noads".to_string()));
        assert_eq!(j("else.test").await, r#"{"keep":2}"#);
        // `$urlblock`: cookie and header rules are off (AdGuard KB), the body rewrites are not.
        assert_eq!(r("urlpage.test").await, (true, true, "noads".to_string()));
        assert_eq!(j("urlpage.test").await, r#"{"keep":2}"#);
        // `$content`: body rewrites are off, cookie and header rules are not.
        assert_eq!(
            r("contentpage.test").await,
            (false, false, "adsbygoogle".to_string())
        );
        assert_eq!(j("contentpage.test").await, r#"{"ads":[1],"keep":2}"#);
        // `$document` is both.
        assert_eq!(
            r("docpage.test").await,
            (true, true, "adsbygoogle".to_string())
        );
        assert_eq!(j("docpage.test").await, r#"{"ads":[1],"keep":2}"#);
    }
);

e2e_test!(
    a_list_document_exception_leaves_an_own_rule_on_the_response_side_and_an_own_one_lifts_both,
    rules = [],
    |env| {
        env.origin.route(
            "/r.txt",
            MockResponse::ok("adsbygoogle")
                .header("content-type", "text/plain")
                .header("x-secret", "1")
                .header("set-cookie", "sid=1; Path=/"),
        );
        let c = device(
            &env,
            &[
                "||rs.test^$replace=/adsbygoogle/noads/",
                "@@||listpage.test^$document",
            ],
            &rules_text(&[
                "||rs.test^$removeheader=x-secret",
                "@@||ownpage.test^$document",
            ]),
            "127.0.0.75",
        )
        .await;
        let r = |page: &'static str| {
            let (env, c) = (&env, &c);
            async move { response_of(env, c, "rs.test", "/r.txt", page).await }
        };
        // Elsewhere both layers' rules apply.
        assert_eq!(r("else.test").await, (false, true, "noads".to_string()));
        // A list's `$document` lifts the lists' `$replace` and leaves the own `$removeheader`.
        assert_eq!(
            r("listpage.test").await,
            (false, true, "adsbygoogle".to_string())
        );
        // The own one lifts both.
        assert_eq!(
            r("ownpage.test").await,
            (true, true, "adsbygoogle".to_string())
        );
    }
);

// ---- a frame shared by tabs the proxy cannot tell apart ---------------------------------------

e2e_test!(
    a_shared_frame_is_judged_under_each_top_page_it_may_belong_to,
    rules = [
        "/tb.js$script,top=p1.test",
        "/tn.js$script,top=~p1.test",
        "||ads.test^",
        "@@||e1.test^$urlblock",
        "@@||e2.test^$urlblock",
    ],
    |env| {
        js(&env, &["/tb.js", "/tn.js", "/a.js"]);
        env.origin
            .route("/f.html", MockResponse::html("<html><body>f</body></html>"));
        let c = env.client();
        let frame_in = |frame: &'static str, parent: &'static str| {
            let (env, c) = (&env, &c);
            async move {
                fetch(env, c, frame, "/f.html", Some(parent), "iframe").await;
            }
        };
        let ask = |frame: &'static str, host: &'static str, path: &'static str| {
            let (env, c) = (&env, &c);
            let page = authority(env, frame);
            async move { fetch(env, c, host, path, Some(&page), "script").await }
        };
        // One top (q): as ever. `top=p1.test` does not match, `top=~p1.test` does.
        frame_in("shared.test", "q.test").await;
        assert_eq!(ask("shared.test", "x.test", "/tb.js").await, Out::Passed);
        assert_eq!(ask("shared.test", "x.test", "/tn.js").await, Out::Blocked);
        // A second tab (p1) frames the same origin: the request may belong to either. A block
        // rule that either top satisfies applies: `top=p1.test` for the p1 tab, `top=~p1.test`
        // for the q tab.
        frame_in("shared.test", "p1.test").await;
        assert_eq!(ask("shared.test", "x.test", "/tb.js").await, Out::Blocked);
        assert_eq!(ask("shared.test", "x.test", "/tn.js").await, Out::Blocked);
        // One top (p1) alone: `top=p1.test` blocks, `top=~p1.test` does not.
        frame_in("solo.test", "p1.test").await;
        assert_eq!(ask("solo.test", "x.test", "/tb.js").await, Out::Blocked);
        assert_eq!(ask("solo.test", "x.test", "/tn.js").await, Out::Passed);

        // A page exception lifts a shared frame's request only when every top is excepted.
        frame_in("ex.test", "e1.test").await;
        assert_eq!(ask("ex.test", "ads.test", "/a.js").await, Out::Passed);
        frame_in("ex.test", "e2.test").await;
        assert_eq!(ask("ex.test", "ads.test", "/a.js").await, Out::Passed);
        frame_in("ex.test", "p3.test").await;
        assert_eq!(ask("ex.test", "ads.test", "/a.js").await, Out::Blocked);
    }
);
