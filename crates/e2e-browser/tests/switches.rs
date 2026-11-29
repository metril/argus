//! Per-site switches in real Chromium (behind the in-process proxy, no extension): `no-scripting`
//! runs no script of the page and shows its `<noscript>` content, `no-cosmetic-filtering` hides
//! nothing. The same `<noscript>` scenario also runs in both browsers with the extension, in
//! `extension_{chromium,firefox}.rs` (`popfix::noscript_content_revealed`).

use common::switches::Switch;
use e2e_browser::{MockResponse, Session};
use std::time::Duration;

const PAGE: &str = "<!doctype html><html><head><title>plain</title></head><body>\
<div class=ad>ad</div><noscript><p id=ns>NSMARK</p></noscript>\
<script>document.title = 'ran'; window.__ran = 1;</script></body></html>";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn noscript_content_revealed() {
    let Some(s) = Session::start(&["page.test##.ad"]).await else {
        return;
    };
    let store = s.proxy.profiles().store;
    s.origin.route("/p", MockResponse::html(PAGE));
    let url = s.url("page.test", "/p");

    // control: the script runs, the noscript content is not rendered
    s.goto(&url).await;
    assert_eq!(s.eval("document.title").await, "ran");
    assert_eq!(s.display("#ns").await, "missing", "{}", s.dump());
    assert_eq!(s.display(".ad").await, "none");

    // no-scripting: no script of the page runs, the noscript content is on the page
    store
        .switches()
        .set_site(0, "page.test", Switch::Scripting, Some(true))
        .unwrap();
    s.goto(&url).await;
    assert_eq!(s.eval("document.title").await, "plain", "{}", s.dump());
    assert_eq!(s.eval("typeof window.__ran").await, "undefined");
    assert_eq!(
        s.eval("document.querySelector('noscript') === null").await,
        true
    );
    assert_eq!(s.display("#ns").await, "block", "{}", s.dump());
    // the policy is the browser's own: the violation of the inline script was reported
    let v = s.violations().await;
    assert!(
        v.iter().any(|x| x["eff"]
            .as_str()
            .is_some_and(|d| d.starts_with("script-src"))),
        "{v:?}"
    );
    // element hiding is a separate switch
    assert_eq!(s.display(".ad").await, "none");

    // no-cosmetic-filtering: the same page, nothing hidden (and scripts allowed again)
    store
        .switches()
        .set_site(0, "page.test", Switch::Scripting, None)
        .unwrap();
    store
        .switches()
        .set_site(0, "page.test", Switch::Cosmetic, Some(true))
        .unwrap();
    s.goto(&url).await;
    assert_eq!(s.eval("document.title").await, "ran");
    assert_eq!(s.display(".ad").await, "block", "{}", s.dump());
    s.finish().await;
}

fn beacons(s: &Session, k: &str) -> usize {
    s.origin
        .requests_for("/beacon")
        .iter()
        .filter(|r| r.path_and_query.contains(&format!("k={k}")))
        .count()
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

/// A document the origin revalidates with a 304 (carrying other policy lines) keeps what the
/// browser stored with it under `no-scripting`: Argus's own script still runs on the reload, the
/// page's does not, and the stored `frame-ancestors` still refuses a foreign frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_scripting_survives_a_304() {
    let Some(s) = Session::start(&["page.test#%#new Image().src = '/beacon?k=sl';"]).await else {
        return;
    };
    s.enable_cache().await;
    s.origin.route(
        "/beacon",
        MockResponse::ok("").header("content-type", "image/gif"),
    );
    s.origin.route_fn("/rv", |req| {
        if req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
        {
            MockResponse::new(304, "")
                .header("etag", "\"rv1\"")
                .header("content-security-policy", "default-src *")
        } else {
            MockResponse::html(
                "<!doctype html><title>plain</title><body><script>new Image().src = '/beacon?k=inline';</script></body>",
            )
            .header("etag", "\"rv1\"")
            .header("content-security-policy", "frame-ancestors 'self'; report-uri /beacon?k=fa")
        }
    });
    let url = s.url("page.test", "/rv");
    let framed = url.clone();
    s.origin.route_fn("/frame", move |_| {
        MockResponse::html(format!(
            "<!doctype html><title>f</title><iframe id=f src=\"{framed}\"></iframe>"
        ))
    });
    s.proxy
        .profiles()
        .store
        .switches()
        .set_site(0, "page.test", Switch::Scripting, Some(true))
        .unwrap();
    s.goto(&url).await;
    until("Argus's script on the first load", || {
        beacons(&s, "sl") == 1
    })
    .await;
    // the reload revalidates and gets a 304
    s.goto(&url).await;
    until("Argus's script after the 304", || beacons(&s, "sl") == 2).await;
    let conditional = s
        .origin
        .requests_for("/rv")
        .iter()
        .filter(|r| {
            r.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
        })
        .count();
    assert!(
        conditional >= 1,
        "the reload must be conditional: {}",
        s.dump()
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        beacons(&s, "inline"),
        0,
        "the page's script ran: {}",
        s.dump()
    );
    // the stored policy still keeps the page out of a foreign frame (the frame load itself
    // revalidates and is answered 304)
    s.goto(&s.url("evil.test", "/frame")).await;
    until("the framing to be reported", || beacons(&s, "fa") >= 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(beacons(&s, "sl"), 2, "the framed page loaded: {}", s.dump());
    s.finish().await;
}
