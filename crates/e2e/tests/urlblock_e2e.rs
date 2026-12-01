//! `$urlblock` / `$document` page-level exceptions through the real proxy: on a page one covers,
//! the requests the page makes are not blocked, redirected or rewritten, and the same requests
//! from any other page are.

use e2e::{e2e_test, ClientOpts, MockResponse, TestClient, TestEnv};

/// A request for `https://host/path` made by the page `page` (its `Referer`), as `dest`.
async fn fetch(
    env: &TestEnv,
    c: &TestClient,
    host: &str,
    path: &str,
    page: Option<&str>,
    dest: &str,
) -> Out {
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
    match rb.send().await {
        Ok(r) => out(&r),
        // `block_response = fail` aborts the stream: a transport error, never a timeout.
        Err(e) if !e.is_timeout() => Out::Blocked,
        Err(e) => panic!("request: {e:?}"),
    }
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
