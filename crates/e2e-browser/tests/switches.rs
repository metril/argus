//! Per-site switches in real Chromium (behind the in-process proxy, no extension): `no-scripting`
//! runs no script of the page and shows its `<noscript>` content, `no-cosmetic-filtering` hides
//! nothing. The same `<noscript>` scenario also runs in both browsers with the extension, in
//! `extension_{chromium,firefox}.rs` (`popfix::noscript_content_revealed`).

use common::switches::Switch;
use e2e_browser::{MockResponse, Session};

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
