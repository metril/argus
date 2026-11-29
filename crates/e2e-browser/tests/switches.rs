//! Per-site switches in real Chromium (behind the in-process proxy, no extension): `no-scripting`
//! runs no script of the page and shows its `<noscript>` content, `no-cosmetic-filtering` hides
//! nothing. The same `<noscript>` scenario also runs in both browsers with the extension, in
//! `extension_{chromium,firefox}.rs` (`popfix::noscript_content_revealed`).

use common::switches::Switch;
use e2e_browser::{run_known, EntryMode, FfSession, MockResponse, Resources, Session};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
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

/// The same body in Chromium and Firefox (`$s` is a `Session` or an `FfSession`); each test is
/// skipped without its browser.
macro_rules! dual_test {
    ($name:ident, |$s:ident| $body:block) => {
        mod $name {
            use super::*;
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn chromium() {
                let Some($s) = Session::start_full(EntryMode::Explicit, &[], Resources::Minimal).await
                else {
                    return;
                };
                $s.enable_cache().await;
                run_known(stringify!($name), async move {
                    $body
                    $s.finish().await;
                })
                .await;
            }
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn firefox() {
                let Some($s) = FfSession::start_full(&[], Resources::Minimal).await else {
                    return;
                };
                run_known(stringify!($name), async move {
                    $body
                    $s.finish().await;
                })
                .await;
            }
        }
    };
}

const HOSTILE_PAGE: &str = "<!doctype html><title>plain</title><body>\
<script>new Image().src = '/beacon?k=evil';</script></body>";

fn evil_beacons(origin: &e2e_browser::TestOrigin) -> usize {
    origin
        .requests_for("/beacon")
        .iter()
        .filter(|r| r.path_and_query.contains("k=evil"))
        .count()
}

fn conditional(r: &e2e::RecordedRequest) -> bool {
    r.headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
}

// N1: the page was stored while no switch was on. The user turns `no-scripting` on. Argus can no
// longer vouch for the stored copy, so it asks the origin for the page without validators; this
// origin answers 304 to that request anyway, hoping the browser keeps its unshaped copy.
dual_test!(a_hostile_304_cannot_keep_a_copy_made_before_a_switch, |s| {
    s.origin.route(
        "/beacon",
        MockResponse::ok("").header("content-type", "image/gif"),
    );
    let seen = Arc::new(AtomicUsize::new(0));
    let n = seen.clone();
    s.origin.route_fn("/h", move |req| {
        let k = n.fetch_add(1, Ordering::SeqCst);
        // the second request it ever sees is the unconditional one Argus makes after the flip
        if k == 1 || conditional(req) {
            MockResponse::new(304, "").header("etag", "\"h1\"")
        } else {
            MockResponse::html(HOSTILE_PAGE)
                .header("etag", "\"h1\"")
                .header("cache-control", "no-cache")
        }
    });
    let url = s.url("evil.test", "/h");
    s.goto(&url).await;
    assert_eq!(
        evil_beacons(&s.origin),
        1,
        "{} origin requests",
        s.origin.requests().len()
    );
    s.proxy
        .profiles()
        .store
        .switches()
        .set_site(
            0,
            "evil.test",
            common::switches::Switch::Scripting,
            Some(true),
        )
        .unwrap();
    s.goto(&url).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        evil_beacons(&s.origin),
        1,
        "the stored, unshaped copy ran its script: {}",
        s.origin.requests().len()
    );
    assert!(
        seen.load(Ordering::SeqCst) >= 3,
        "the page was never refetched"
    );
});

// N2: the origin sends an entity tag that looks like one of Argus's marks, on a copy made while
// no switch is on. Once `no-scripting` is on, that tag must not pass as proof that the copy was
// shaped: the origin would answer 304 to it and the browser would keep the unshaped copy. (A page
// cannot read the mark of its own shaped copy to replay it: the stored response varies on the fetch
// destination, so a `fetch` misses it; the replay itself is covered by the proxy-level test.)
dual_test!(
    an_origin_cannot_forge_a_mark_to_keep_an_unshaped_copy,
    |s| {
        s.origin.route(
            "/beacon",
            MockResponse::ok("").header("content-type", "image/gif"),
        );
        let forged = "\"p1~argus32.0123456789abcdef\"";
        s.origin.route_fn("/h", move |req| {
            if conditional(req) {
                MockResponse::new(304, "").header("etag", forged)
            } else {
                MockResponse::html(HOSTILE_PAGE)
                    .header("etag", forged)
                    .header("cache-control", "no-cache")
            }
        });
        let url = s.url("evil.test", "/h");
        s.goto(&url).await;
        assert_eq!(evil_beacons(&s.origin), 1);
        s.proxy
            .profiles()
            .store
            .switches()
            .set_site(
                0,
                "evil.test",
                common::switches::Switch::Scripting,
                Some(true),
            )
            .unwrap();
        s.goto(&url).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            evil_beacons(&s.origin),
            1,
            "the unshaped copy ran its script ({} origin requests)",
            s.origin.requests().len()
        );
    }
);
