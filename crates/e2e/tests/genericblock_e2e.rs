//! `$genericblock` through the real proxy: on a page a `$genericblock` exception covers, generic
//! blocking rules (engine and extended alike) do not apply, and everything else does.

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

const PATHS: &[&str] = &[
    "/gen.js",
    "/spec.js",
    "/imp.js",
    "/red.js",
    "/ext.js",
    "/extspec.js",
    "/neg.js",
    "/negext.js",
    "/ok.js",
];

async fn outcomes(env: &TestEnv, c: &TestClient, page: &str) -> Vec<(&'static str, Out)> {
    let mut v = Vec::new();
    for p in PATHS {
        v.push((*p, fetch(env, c, "gb.test", p, Some(page), "script").await));
    }
    v
}

fn want(page_gb: bool) -> Vec<(&'static str, Out)> {
    use Out::*;
    // (gen: engine generic, spec: `domain=gb.test`, imp: generic `$important`, red: generic
    // `$redirect`, ext / extspec / negext: the same two kinds as extended `$denyallow` rules,
    // neg: engine `~domain` only.)
    if page_gb {
        vec![
            ("/gen.js", Passed),
            ("/spec.js", Blocked),
            ("/imp.js", Blocked),
            ("/red.js", Redirected),
            ("/ext.js", Passed),
            ("/extspec.js", Blocked),
            ("/neg.js", Passed),
            ("/negext.js", Passed),
            ("/ok.js", Passed),
        ]
    } else {
        vec![
            ("/gen.js", Blocked),
            ("/spec.js", Passed),
            ("/imp.js", Blocked),
            ("/red.js", Redirected),
            ("/ext.js", Blocked),
            ("/extspec.js", Passed),
            ("/neg.js", Blocked),
            ("/negext.js", Blocked),
            ("/ok.js", Passed),
        ]
    }
}

const RULES: [&str; 10] = [
    "/gen.js$script",
    "/spec.js$script,domain=gbpage.test",
    "/imp.js$script,important",
    "/red.js$script,redirect=noopjs",
    "/ext.js$script,denyallow=cdn.test",
    "/extspec.js$script,denyallow=cdn.test,domain=gbpage.test",
    "/neg.js$script,domain=~safe.test",
    "/negext.js$script,denyallow=cdn.test,domain=~safe.test",
    "@@||gbpage.test^$genericblock",
    "@@||gbdom.test^$generichide,genericblock,domain=gbdom.test",
];

e2e_test!(
    generic_blocking_rules_are_off_on_a_genericblock_page_and_the_rest_stay,
    rules = RULES,
    |env| {
        js(&env, PATHS);
        let c = env.client();
        assert_eq!(outcomes(&env, &c, "gbpage.test").await, want(true));
        // The `domain=` form of the exception covers the page it names.
        let r = fetch(&env, &c, "gb.test", "/gen.js", Some("gbdom.test"), "script").await;
        assert_eq!(r, Out::Passed);
        // Any other page is judged as before.
        let other = outcomes(&env, &c, "other.test").await;
        assert_eq!(other, want(false));
        // A frame of another site inside the covered page asks as that site.
        let r = fetch(&env, &c, "gb.test", "/gen.js", Some("frame.test"), "script").await;
        assert_eq!(r, Out::Blocked);
    }
);

e2e_test!(
    a_navigation_is_judged_as_the_page_it_opens,
    rules = [
        "/pg.html$document",
        "/dom.html$document,domain=gbpage.test",
        "@@||gbpage.test^$genericblock",
    ],
    |env| {
        let c = env.client();
        for p in ["/pg.html", "/dom.html"] {
            env.origin
                .route(p, MockResponse::html("<html><body>x</body></html>"));
        }
        let r = fetch(&env, &c, "gbpage.test", "/pg.html", None, "document").await;
        assert_eq!(
            r,
            Out::Passed,
            "generic document rule off on the page itself"
        );
        let r = fetch(&env, &c, "other.test", "/pg.html", None, "document").await;
        assert_eq!(r, Out::Blocked);
        // A rule with a permitted domain still applies (the page is its own source here).
        let r = fetch(&env, &c, "gbpage.test", "/dom.html", None, "document").await;
        assert_eq!(r, Out::Blocked);
    }
);

e2e_test!(
    an_exception_cancels_a_specific_rule_and_other_modifiers_still_apply,
    rules = [
        "/a.js$script,domain=gbpage.test",
        "@@/a.js$script,domain=gbpage.test",
        "/b.js$script",
        "/c.js$script,important,domain=gbpage.test",
        "@@||gbpage.test^$genericblock",
    ],
    |env| {
        js(&env, &["/a.js", "/b.js", "/c.js"]);
        let c = env.client();
        let get = |p: &'static str| {
            let (env, c) = (&env, &c);
            async move { fetch(env, c, "x.test", p, Some("gbpage.test"), "script").await }
        };
        assert_eq!(
            get("/a.js").await,
            Out::Passed,
            "the exception still cancels"
        );
        assert_eq!(get("/b.js").await, Out::Passed);
        assert_eq!(get("/c.js").await, Out::Blocked);
    }
);

// ---- the profile's own rules and the lists ---------------------------------------------------

fn rules_text(rules: &[&str]) -> String {
    rules.iter().map(|r| format!("{r}\n")).collect()
}

/// A device whose profile has `overlay` as its own rules and `base` as its list rules (installed
/// straight into the profile's list engine, as the list service would).
async fn device(env: &TestEnv, base: &[&str], overlay: &str, ip: &str) -> TestClient {
    let h = env.proxy.profiles();
    let p = h.profile("gb", overlay);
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

e2e_test!(
    the_profiles_own_rules_and_the_lists_switch_each_other_off,
    rules = [],
    |env| {
        js(
            &env,
            &[
                "/list-gen.js",
                "/own-gen.js",
                "/own-spec.js",
                "/list-spec.js",
            ],
        );
        // An exception in the profile's own rules covers the lists' generic rules and its own;
        // one in the lists covers the profile's own generic rules.
        let c = device(
            &env,
            &[
                "/list-gen.js$script",
                "/list-spec.js$script,domain=ovpage.test",
                "@@||listpage.test^$genericblock",
            ],
            &rules_text(&[
                "/own-gen.js$script",
                "/own-spec.js$script,domain=ovpage.test|listpage.test",
                "@@||ovpage.test^$genericblock",
            ]),
            "127.0.0.71",
        )
        .await;
        let one = |p: &'static str, page: &'static str| {
            let (env, c) = (&env, &c);
            async move { fetch(env, c, "x.test", p, Some(page), "script").await }
        };
        // Exception from the profile's own rules.
        assert_eq!(one("/list-gen.js", "ovpage.test").await, Out::Passed);
        assert_eq!(one("/own-gen.js", "ovpage.test").await, Out::Passed);
        assert_eq!(one("/list-spec.js", "ovpage.test").await, Out::Blocked);
        assert_eq!(one("/own-spec.js", "ovpage.test").await, Out::Blocked);
        // Exception from the lists.
        assert_eq!(one("/list-gen.js", "listpage.test").await, Out::Passed);
        assert_eq!(one("/own-gen.js", "listpage.test").await, Out::Passed);
        assert_eq!(one("/own-spec.js", "listpage.test").await, Out::Blocked);
        // Elsewhere both generic rules block.
        assert_eq!(one("/list-gen.js", "else.test").await, Out::Blocked);
        assert_eq!(one("/own-gen.js", "else.test").await, Out::Blocked);
    }
);

// ---- reach of an `$important` exception, and the page of a frame ------------------------------

e2e_test!(
    an_important_exception_also_switches_off_generic_important_blocks,
    rules = [
        "/imp.js$script,important",
        "/impspec.js$script,important,domain=gbimp.test",
        "/extimp.js$script,denyallow=cdn.test,important",
        "/gen.js$script",
        "@@||gbimp.test^$genericblock,important",
        "@@||gbplain.test^$genericblock",
    ],
    |env| {
        js(&env, &["/imp.js", "/impspec.js", "/extimp.js", "/gen.js"]);
        let c = env.client();
        let one = |p: &'static str, page: &'static str| {
            let (env, c) = (&env, &c);
            async move { fetch(env, c, "x.test", p, Some(page), "script").await }
        };
        // A plain exception leaves generic `$important` blocks (engine and extended) in force.
        assert_eq!(one("/gen.js", "gbplain.test").await, Out::Passed);
        assert_eq!(one("/imp.js", "gbplain.test").await, Out::Blocked);
        assert_eq!(one("/extimp.js", "gbplain.test").await, Out::Blocked);
        // An `$important` one takes them too, and still leaves a specific `$important` block.
        assert_eq!(one("/gen.js", "gbimp.test").await, Out::Passed);
        assert_eq!(one("/imp.js", "gbimp.test").await, Out::Passed);
        assert_eq!(one("/extimp.js", "gbimp.test").await, Out::Passed);
        assert_eq!(one("/impspec.js", "gbimp.test").await, Out::Blocked);
        // Elsewhere everything blocks.
        assert_eq!(one("/imp.js", "else.test").await, Out::Blocked);
    }
);

/// `host` with the port the mock origin serves it on (what a browser's `Referer` carries).
fn authority(env: &TestEnv, host: &str) -> String {
    let u = env.origin.https_url(host, "/");
    u.trim_start_matches("https://")
        .trim_end_matches('/')
        .to_string()
}

e2e_test!(
    a_request_in_a_third_party_frame_is_judged_by_the_top_page_when_it_is_known,
    rules = ["/gen.js$script", "@@||gbpage.test^$genericblock"],
    |env| {
        js(&env, &["/gen.js"]);
        env.origin
            .route("/f.html", MockResponse::html("<html><body>f</body></html>"));
        let c = env.client();
        let (frame, deep) = (authority(&env, "frame.test"), authority(&env, "deep.test"));
        let from = |page: &str| {
            let (env, c, page) = (&env, &c, page.to_string());
            async move { fetch(env, c, "x.test", "/gen.js", Some(&page), "script").await }
        };
        let navigate = |host: &'static str, parent: Option<&str>, dest: &'static str| {
            let (env, c, parent) = (&env, &c, parent.map(str::to_string));
            async move { fetch(env, c, host, "/f.html", parent.as_deref(), dest).await }
        };
        // The top page is not known: the frame's own address decides, as before.
        assert_eq!(from(&frame).await, Out::Blocked);
        // The covered page frames frame.test: its requests are the covered page's.
        navigate("frame.test", Some("gbpage.test"), "iframe").await;
        assert_eq!(from(&frame).await, Out::Passed);
        // A frame within that frame is too.
        navigate("deep.test", Some(&frame), "iframe").await;
        assert_eq!(from(&deep).await, Out::Passed);
        // A page that is not covered frames it too: the proxy cannot tell which tab a request
        // belongs to, so the frame has no known top page and is judged by its own address.
        navigate("frame.test", Some("other.test"), "iframe").await;
        assert_eq!(from(&frame).await, Out::Blocked);
        navigate("frame.test", Some("gbpage.test"), "iframe").await;
        assert_eq!(from(&frame).await, Out::Blocked, "still two pages frame it");
        // The frame's origin opened as a page of its own is a top page again, and what the covered
        // page frames afterwards is the covered page's.
        navigate("frame.test", None, "document").await;
        assert_eq!(from(&frame).await, Out::Blocked);
        navigate("frame.test", Some("gbpage.test"), "iframe").await;
        assert_eq!(from(&frame).await, Out::Passed);
    }
);
