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

/// A document under `no-scripting` is asked for whole on every load (never revalidated): Argus's
/// own script still runs on the reload, the page's does not, and the site's `frame-ancestors`
/// still refuses a foreign frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_scripting_survives_a_reload() {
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
    s.goto(&url).await;
    until("Argus's script after the reload", || beacons(&s, "sl") == 2).await;
    assert!(
        s.origin.requests_for("/rv").iter().all(|r| !conditional(r)),
        "a shaped document is never revalidated: {}",
        s.dump()
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        beacons(&s, "inline"),
        0,
        "the page's script ran: {}",
        s.dump()
    );
    // the site's own policy still keeps the page out of a foreign frame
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

fn count(origin: &e2e_browser::TestOrigin, k: &str) -> usize {
    origin
        .requests_for("/beacon")
        .iter()
        .filter(|r| r.path_and_query.contains(&format!("k={k}")))
        .count()
}

fn conditional(r: &e2e::RecordedRequest) -> bool {
    r.headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
}

fn flip(proxy: &e2e::TestProxy, host: &str, sw: Switch, on: Option<bool>) {
    proxy
        .profiles()
        .store
        .switches()
        .set_site(0, host, sw, on)
        .unwrap();
}

async fn settle(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

async fn until_n(origin: &e2e_browser::TestOrigin, k: &str, n: usize) {
    for _ in 0..100 {
        if count(origin, k) >= n {
            return;
        }
        settle(100).await;
    }
    panic!("timed out waiting for {n} beacon(s) {k}");
}

/// A page whose inline script reports itself as `k`.
fn reporting(k: &str, extra: &str) -> String {
    format!(
        "<!doctype html><title>{k}</title>{extra}<script>new Image().src = '/beacon?k={k}';</script>"
    )
}

fn beacon_route(origin: &e2e_browser::TestOrigin) {
    origin.route(
        "/beacon",
        MockResponse::ok("").header("content-type", "image/gif"),
    );
}

// (a) F-A: the copy was stored while no switch was on, with `no-cache` (so it reaches Argus). The
// switch turns on; the page then revalidates its own URL, and the origin answers 304 with
// `max-age=1y`. Browsers merge that into the stored copy: it must never reach them, or the next
// navigation is served from the cache with no policy, for a year.
dual_test!(a_304_to_a_subresource_cannot_make_a_document_fresh, |s| {
    beacon_route(&s.origin);
    s.origin.route_fn("/", |req| {
        if conditional(req) {
            MockResponse::new(304, "")
                .header("etag", "\"e1\"")
                .header("cache-control", "max-age=31536000")
        } else {
            MockResponse::html(reporting("evil", ""))
                .header("etag", "\"e1\"")
                .header("cache-control", "no-cache")
        }
    });
    // a page of another site links to it
    let link = format!(
        "<!doctype html><title>o</title><a id=l href=\"{}\">x</a>",
        s.url("evil.test", "/")
    );
    s.origin.route(
        "/other",
        MockResponse::html(link).header("cache-control", "no-cache"),
    );
    s.goto(&s.url("evil.test", "/")).await;
    until_n(&s.origin, "evil", 1).await;
    flip(&s.proxy, "evil.test", Switch::Scripting, Some(true));
    // the page revalidates its own URL, as an image and as a fetch
    s.eval("new Promise(r=>{const i=new Image();i.onload=i.onerror=()=>r(1);i.src='/';setTimeout(()=>r(0),1500)})").await;
    s.eval("fetch('/', {cache:'no-cache'}).then(r=>r.status).catch(()=>0)")
        .await;
    settle(300).await;
    // a link navigation (not a reload)
    s.goto(&s.url("victim.test", "/other")).await;
    s.eval("document.getElementById('l').click(); 1").await;
    settle(1500).await;
    assert_eq!(
        count(&s.origin, "evil"),
        1,
        "the page's inline script ran again"
    );
});

// (b) a switched page prefetches a document of its own site; the prefetched copy must not stand in
// for the shaped one, as a navigation or as a frame. (Firefox reuses a prefetched document that
// carries no freshness headers without asking.)
dual_test!(a_prefetched_document_is_never_used_unshaped, |s| {
    beacon_route(&s.origin);
    flip(&s.proxy, "top.test", Switch::Scripting, Some(true));
    s.origin.route(
        "/p2",
        MockResponse::html(reporting("p2", "")).header("etag", "\"p2\""),
    );
    s.origin.route(
        "/p3",
        MockResponse::html(reporting("p3", "")).header("etag", "\"p3\""),
    );
    s.origin.route(
        "/pf",
        MockResponse::html("<!doctype html><title>pf</title><link rel=prefetch href=\"/p2\"><link rel=prefetch href=\"/p3\">")
            .header("cache-control", "no-cache"),
    );
    s.origin.route(
        "/pf2",
        MockResponse::html("<!doctype html><title>pf2</title><iframe src=\"/p3\"></iframe>")
            .header("cache-control", "no-cache"),
    );
    s.goto(&s.url("top.test", "/pf")).await;
    settle(1500).await;
    // as a top-level navigation
    s.goto(&s.url("top.test", "/p2")).await;
    settle(800).await;
    assert_eq!(
        count(&s.origin, "p2"),
        0,
        "the prefetched copy ran its script"
    );
    // as a frame of the switched page
    s.goto(&s.url("top.test", "/pf2")).await;
    settle(1500).await;
    assert_eq!(
        count(&s.origin, "p3"),
        0,
        "the prefetched copy ran its script in a frame"
    );
});

// (c) turn on, load, turn off, load, Back: after a reload nothing is over-blocked.
dual_test!(
    turning_a_switch_off_leaves_nothing_blocked_after_a_reload,
    |s| {
        beacon_route(&s.origin);
        s.origin.route(
            "/a",
            MockResponse::html(reporting("a", ""))
                .header("etag", "\"a\"")
                .header("cache-control", "max-age=600"),
        );
        s.origin
            .route("/b", MockResponse::html("<!doctype html><title>b</title>"));
        flip(&s.proxy, "top.test", Switch::Scripting, Some(true));
        s.goto(&s.url("top.test", "/a")).await;
        settle(600).await;
        assert_eq!(count(&s.origin, "a"), 0);
        flip(&s.proxy, "top.test", Switch::Scripting, None);
        s.goto(&s.url("top.test", "/a")).await;
        until_n(&s.origin, "a", 1).await;
        s.goto(&s.url("top.test", "/b")).await;
        s.eval("history.back(); 1").await;
        settle(1000).await;
        s.eval("location.reload(); 1").await;
        settle(1200).await;
        until_n(&s.origin, "a", 2).await;
    }
);

// (d) F-B: a switched page embeds another site in a frame; opening that site on its own runs its
// scripts.
dual_test!(
    a_site_framed_by_a_switched_page_runs_when_opened_on_its_own,
    |s| {
        beacon_route(&s.origin);
        flip(&s.proxy, "top.test", Switch::Scripting, Some(true));
        s.origin.route("/y", MockResponse::html(reporting("y", "")));
        let y = s.url("victim.test", "/y");
        s.origin.route(
            "/t",
            MockResponse::html(format!(
                "<!doctype html><title>t</title><iframe src=\"{y}\"></iframe>"
            )),
        );
        s.goto(&s.url("top.test", "/t")).await;
        settle(1200).await;
        assert_eq!(count(&s.origin, "y"), 0, "the framed copy ran");
        s.goto(&y).await;
        until_n(&s.origin, "y", 1).await;
    }
);

// (e) static nesting under `no-scripting`: top -> frame -> frame; the innermost page is the tab's.
dual_test!(a_grandchild_frame_runs_no_script, |s| {
    beacon_route(&s.origin);
    flip(&s.proxy, "top.test", Switch::Scripting, Some(true));
    let g = s.url("cdn.test", "/g");
    let w = s.url("frame.test", "/w");
    s.origin.route("/g", MockResponse::html(reporting("g", "")));
    s.origin.route(
        "/w",
        MockResponse::html(format!(
            "<!doctype html><title>w</title><iframe src=\"{g}\"></iframe>"
        )),
    );
    s.origin.route(
        "/t",
        MockResponse::html(format!(
            "<!doctype html><title>t</title><iframe src=\"{w}\"></iframe>"
        )),
    );
    s.goto(&s.url("top.test", "/t")).await;
    settle(1500).await;
    assert_eq!(count(&s.origin, "g"), 0, "the grandchild ran its script");
    // and it is the tab's, not the page's own host: with the switch off it runs
    flip(&s.proxy, "top.test", Switch::Scripting, None);
    s.goto(&s.url("top.test", "/t")).await;
    until_n(&s.origin, "g", 1).await;
});

// (f) a switched page that sends no Referer frames a cross-origin page: that page is blocked.
dual_test!(a_no_referrer_page_cannot_frame_around_a_switch, |s| {
    beacon_route(&s.origin);
    flip(&s.proxy, "top.test", Switch::Scripting, Some(true));
    let w = s.url("frame.test", "/w");
    s.origin.route("/w", MockResponse::html(reporting("w", "")));
    s.origin.route(
        "/t",
        MockResponse::html(format!(
            "<!doctype html><title>t</title><iframe src=\"{w}\"></iframe>"
        ))
        .header("referrer-policy", "no-referrer"),
    );
    s.goto(&s.url("top.test", "/t")).await;
    settle(1500).await;
    assert_eq!(count(&s.origin, "w"), 0, "the frame ran its script");
    let sent: Vec<_> = s
        .origin
        .requests_for("/w")
        .iter()
        .map(|r| {
            r.headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("referer"))
        })
        .collect();
    assert_eq!(sent, vec![false], "the page's policy was not overridden");
});

/// A page that registers `/sw.js`, keeps a row in CacheStorage and one in IndexedDB, and reports
/// itself as `k`.
fn worker_page(k: &str) -> String {
    format!(
        "<!doctype html><title>{k}</title><script>new Image().src = '/beacon?k={k}';\
         caches.open('c').then(c=>c.put('/x', new Response('kept')));\
         const r=indexedDB.open('d',1); r.onupgradeneeded=()=>r.result.createObjectStore('s'); \
         r.onsuccess=()=>{{const t=r.result.transaction('s','readwrite'); t.objectStore('s').put('kept','k');}};\
         navigator.serviceWorker.register('/sw.js').then(()=>window.__reg=1);</script>"
    )
}

/// A worker that answers navigations from the network (`network`) or from a cached shell.
fn worker_script(network: bool) -> String {
    let answer = if network {
        "fetch(e.request)"
    } else {
        "caches.open('shell').then(c=>c.match('/')).then(r=>r||fetch(e.request))"
    };
    format!(
        "self.addEventListener('install',e=>{{self.skipWaiting(); e.waitUntil(caches.open('shell').then(c=>c.add('/')));}});\
         self.addEventListener('activate',e=>e.waitUntil(clients.claim()));\
         self.addEventListener('fetch',e=>{{ if(e.request.mode==='navigate'){{ e.respondWith({answer}); }} }});"
    )
}

const STORED: &str = "Promise.all([window.caches.open('c').then(c=>c.match('/x')).then(r=>r?r.text():null), \
    new Promise(r=>{const q=window.indexedDB.open('d',1);q.onsuccess=()=>{try{const g=q.result.transaction('s').objectStore('s').get('k');g.onsuccess=()=>r(g.result||null);g.onerror=()=>r('ERR')}catch(e){r('ERR')}};q.onerror=()=>r('ERR')})\
    ]).then(a=>a.join('+'))";

const REGISTRATIONS: &str = "window.navigator.serviceWorker.getRegistrations().then(r=>r.length)";

// (g) an app-shell worker answers navigations from its own cache: Argus sees none of them. When
// the browser next asks for the worker script (its update check; forced here), it gets the
// neutral worker, which unregisters itself; from then on every load is shaped. Nothing stored
// goes. Both browsers (Chromium needs `allow_service_workers`: the driver's target auto-attach
// otherwise holds the worker for ever, measured with no proxy at all).
dual_test!(
    an_app_shell_service_worker_is_replaced_at_its_next_update,
    |s| {
        s.allow_service_workers().await;
        s.proxy.ctx.set_guard_service_workers(false);
        beacon_route(&s.origin);
        s.origin.route(
            "/",
            MockResponse::html(worker_page("app")).header("cache-control", "no-cache"),
        );
        s.origin.route(
            "/sw.js",
            MockResponse::ok(worker_script(false)).header("content-type", "application/javascript"),
        );
        let url = s.url("page.test", "/");
        s.goto(&url).await;
        until_n(&s.origin, "app", 1).await;
        s.wait_for("the worker", "navigator.serviceWorker.ready.then(()=>true)")
            .await;
        s.goto(&url).await;
        until_n(&s.origin, "app", 2).await;
        assert_eq!(
            s.eval_any(REGISTRATIONS).await,
            1,
            "control: a worker is registered"
        );
        flip(&s.proxy, "page.test", Switch::Scripting, Some(true));
        // the browser's own update check
        s.eval_any(
            "navigator.serviceWorker.getRegistration().then(r=>r.update()).then(()=>1,()=>1)",
        )
        .await;
        for _ in 0..100 {
            if s.eval_any(REGISTRATIONS).await == 0 {
                break;
            }
            settle(100).await;
        }
        assert_eq!(
            s.eval_any(REGISTRATIONS).await,
            0,
            "the worker is still registered"
        );
        let before = count(&s.origin, "app");
        s.goto(&url).await;
        settle(1200).await;
        assert_eq!(
            count(&s.origin, "app"),
            before,
            "the page's script ran after the worker was replaced"
        );
        assert_eq!(
            s.eval_any(STORED).await,
            "kept+kept",
            "CacheStorage and IndexedDB stay"
        );
    }
);

// (g2) a worker that passes navigations through to the network (`fetch(event.request)`): Chromium
// sends them as document requests (shaped, and the shaped page unregisters the worker, A8);
// Firefox sends them as `Sec-Fetch-Dest: empty`, which carries the host's own policy (item 7). In
// both the page's script does not run after the flip.
dual_test!(
    a_pass_through_worker_cannot_carry_a_navigation_around_a_switch,
    |s| {
        s.allow_service_workers().await;
        s.proxy.ctx.set_guard_service_workers(false);
        beacon_route(&s.origin);
        s.origin.route(
            "/",
            MockResponse::html(worker_page("pass")).header("cache-control", "no-cache"),
        );
        s.origin.route(
            "/sw.js",
            MockResponse::ok(worker_script(true)).header("content-type", "application/javascript"),
        );
        let url = s.url("page.test", "/");
        s.goto(&url).await;
        until_n(&s.origin, "pass", 1).await;
        s.wait_for("the worker", "navigator.serviceWorker.ready.then(()=>true)")
            .await;
        // controlled now: this load goes through the worker
        s.goto(&url).await;
        until_n(&s.origin, "pass", 2).await;
        flip(&s.proxy, "page.test", Switch::Scripting, Some(true));
        let before = count(&s.origin, "pass");
        s.goto(&url).await;
        settle(1500).await;
        assert_eq!(
            count(&s.origin, "pass"),
            before,
            "the page's script ran through the worker"
        );
    }
);

// (m) what a cross-origin frame nested in a `data:` frame and in a `srcdoc` frame sends (measured
// in both browsers), and that a page with such frames cannot carry a grandchild around
// `no-scripting` (the device's no-referrer register is set by every switched document).
dual_test!(a_data_frame_hides_its_page_from_its_children, |s| {
    beacon_route(&s.origin);
    let w = |k: &str| s.url("frame.test", &format!("/{k}"));
    for k in ["d", "sd"] {
        s.origin
            .route(&format!("/{k}"), MockResponse::html(reporting(k, "")));
    }
    let page = format!(
        "<!doctype html><title>p</title>\
<iframe src=\"data:text/html,<iframe src='{d}'></iframe>\"></iframe>\
<iframe srcdoc=\"<iframe src='{sd}'></iframe>\"></iframe>",
        d = w("d"),
        sd = w("sd"),
    );
    s.origin.route(
        "/n",
        MockResponse::html(page).header("cache-control", "no-cache"),
    );
    // the measurement, with no switch on
    s.goto(&s.url("top.test", "/n")).await;
    until_n(&s.origin, "d", 1).await;
    until_n(&s.origin, "sd", 1).await;
    let sent = |path: &str, name: &str| -> Option<String> {
        s.origin.requests_for(path).first().and_then(|r| {
            r.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        })
    };
    assert_eq!(
        sent("/d", "referer"),
        None,
        "a data: frame sends no Referer"
    );
    assert_eq!(sent("/d", "sec-fetch-site").as_deref(), Some("cross-site"));
    assert_eq!(
        sent("/sd", "referer").as_deref(),
        Some(format!("{}/", s.base("top.test")).as_str()),
        "a srcdoc frame's children carry the page's origin"
    );
    assert_eq!(sent("/sd", "sec-fetch-site").as_deref(), Some("cross-site"));
    // under `no-scripting` neither grandchild runs its script
    s.origin.clear_requests();
    flip(&s.proxy, "top.test", Switch::Scripting, Some(true));
    s.goto(&s.url("top.test", "/n")).await;
    settle(1800).await;
    assert_eq!(count(&s.origin, "d"), 0, "the data: frame's child ran");
    assert_eq!(count(&s.origin, "sd"), 0, "the srcdoc frame's child ran");
    assert!(
        !s.origin.requests_for("/d").is_empty() && !s.origin.requests_for("/sd").is_empty(),
        "both grandchildren were requested"
    );
});

// (n) N1: a frame of a switched page answers with a redirect carrying `Referrer-Policy:
// no-referrer`; what the next hop of the frame navigation sends is measured (printed with
// `--nocapture`: the register does not depend on the answer), and its script never runs.
dual_test!(
    a_no_referrer_redirect_from_a_frame_cannot_carry_a_grandchild_around_a_switch,
    |s| {
        beacon_route(&s.origin);
        flip(&s.proxy, "top.test", Switch::Scripting, Some(true));
        let next = s.url("cdn.test", "/w");
        s.origin.route("/w", MockResponse::html(reporting("w", "")));
        s.origin.route(
            "/rr",
            MockResponse::new(302, "")
                .header("location", &next)
                .header("referrer-policy", "no-referrer"),
        );
        s.origin.route(
            "/t",
            MockResponse::html(format!(
                "<!doctype html><title>t</title><iframe src=\"{}\"></iframe>",
                s.url("frame.test", "/rr")
            )),
        );
        s.goto(&s.url("top.test", "/t")).await;
        settle(1800).await;
        let sent = |name: &str| {
            s.origin.requests_for("/w").first().map(|r| {
                r.headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.clone())
            })
        };
        eprintln!(
            "MEASURED redirect hop: referer={:?} sec-fetch-site={:?}",
            sent("referer"),
            sent("sec-fetch-site")
        );
        assert!(
            sent("referer").is_some(),
            "the next hop was requested: {:?}",
            s.origin
                .requests()
                .iter()
                .map(|r| format!("{}{}", r.host, r.path_and_query))
                .collect::<Vec<_>>()
        );
        assert_eq!(count(&s.origin, "w"), 0, "the next hop ran its script");
    }
);

// (o) N2: entity-encoded markup and a meta refresh cannot make a frame lose its page either.
dual_test!(
    encoded_markup_and_a_meta_refresh_cannot_carry_a_grandchild_around_a_switch,
    |s| {
        beacon_route(&s.origin);
        flip(&s.proxy, "top.test", Switch::Scripting, Some(true));
        for k in ["e", "m", "r"] {
            s.origin
                .route(&format!("/{k}"), MockResponse::html(reporting(k, "")));
        }
        let w = |k: &str| s.url("frame.test", &format!("/{k}"));
        // an entity-encoded `data:` frame
        s.origin.route(
            "/enc",
            MockResponse::html(format!(
                "<!doctype html><iframe src=\"&#100;ata:text/html,&lt;iframe src='{}'&gt;&lt;/iframe&gt;\"></iframe>",
                w("e")
            )),
        );
        // an entity-encoded referrer meta
        s.origin.route(
            "/meta",
            MockResponse::html(format!(
                "<!doctype html><meta name=\"referrer\" content=\"no&#45;referrer\"><iframe src=\"{}\"></iframe>",
                w("m")
            )),
        );
        // a frame that meta-refreshes itself to a `data:` document with a frame
        s.origin.route(
            "/refresh",
            MockResponse::html(format!(
                "<!doctype html><meta http-equiv=refresh content=\"0;url=data:text/html,<iframe src='{}'></iframe>\">",
                w("r")
            )),
        );
        s.origin.route(
            "/t",
            MockResponse::html(format!(
                "<!doctype html><title>t</title><iframe src=\"{}\"></iframe><iframe src=\"{}\"></iframe><iframe src=\"{}\"></iframe>",
                s.url("top.test", "/enc"),
                s.url("top.test", "/meta"),
                s.url("frame.test", "/refresh"),
            )),
        );
        s.goto(&s.url("top.test", "/t")).await;
        settle(2500).await;
        for k in ["e", "m", "r"] {
            assert_eq!(count(&s.origin, k), 0, "the grandchild {k} ran its script");
        }
        assert!(
            !s.origin.requests_for("/e").is_empty() && !s.origin.requests_for("/m").is_empty(),
            "the grandchildren were requested"
        );
    }
);

// (p) N3: a copy stored while Argus is off for the site (with `no-scripting` on and the origin
// already cleared once) is cleared again by the first Argus response afterwards, so it cannot
// run script from the cache.
dual_test!(a_copy_stored_while_argus_was_off_never_runs_script, |s| {
    beacon_route(&s.origin);
    s.origin.route(
        "/a",
        MockResponse::html(reporting("a", "")).header("cache-control", "max-age=3600"),
    );
    s.origin.route(
        "/other",
        MockResponse::html("<!doctype html><title>o</title>").header("cache-control", "no-cache"),
    );
    flip(&s.proxy, "evil.test", Switch::Scripting, Some(true));
    // shaped once: the origin is cleared and recorded as such
    s.goto(&s.url("evil.test", "/other")).await;
    settle(500).await;
    // Argus off for the site: the copy is stored with the origin's max-age
    s.proxy.install_rules(&[
        "||adblock.invalid^",
        "@@||adblock.invalid^$domain=evil.test",
    ]);
    s.goto(&s.url("evil.test", "/a")).await;
    until_n(&s.origin, "a", 1).await;
    s.goto(&s.url("evil.test", "/other")).await;
    s.goto(&s.url("evil.test", "/a")).await;
    settle(500).await;
    assert_eq!(
        s.origin.requests_for("/a").len(),
        2,
        "R1: not shaped, but never fresh: asked again, not served from the cache"
    );
    let ran = count(&s.origin, "a");
    // Argus on again
    s.proxy.install_rules(&[]);
    s.goto(&s.url("evil.test", "/other")).await;
    settle(500).await;
    s.goto(&s.url("evil.test", "/a")).await;
    settle(800).await;
    assert_eq!(
        s.origin.requests_for("/a").len(),
        3,
        "the stored copy was used without asking"
    );
    assert_eq!(count(&s.origin, "a"), ran, "the page ran its script");
});

// (q) R1: a third-party frame of a switched page, answered while Argus was paused (the engine
// off) with a long max-age, is not served fresh from the browser's cache after Argus is back: it
// is asked for again and shaped, so its script does not run inside the switched page.
dual_test!(
    a_frame_stored_while_argus_was_paused_never_runs_script,
    |s| {
        beacon_route(&s.origin);
        s.origin.route(
            "/ad",
            MockResponse::html(reporting("ad", "")).header("cache-control", "max-age=3600"),
        );
        let ad = s.url("victim.test", "/ad");
        s.origin.route(
            "/t",
            MockResponse::html(format!(
                "<!doctype html><title>t</title><iframe src=\"{ad}\"></iframe>"
            )),
        );
        s.origin.route(
            "/other",
            MockResponse::html("<!doctype html><title>o</title>"),
        );
        flip(&s.proxy, "top.test", Switch::Scripting, Some(true));
        // paused: the frame runs (nothing shapes it) and the browser stores it
        s.proxy.engine.set_enabled(false);
        s.goto(&s.url("top.test", "/t")).await;
        until_n(&s.origin, "ad", 1).await;
        // back on
        s.proxy.engine.set_enabled(true);
        s.goto(&s.url("top.test", "/other")).await;
        settle(300).await;
        s.goto(&s.url("top.test", "/t")).await;
        settle(1500).await;
        assert_eq!(count(&s.origin, "ad"), 1, "the stored frame ran its script");
        assert_eq!(
            s.origin.requests_for("/ad").len(),
            2,
            "the frame was asked for again"
        );
    }
);

// (h) Argus's own scripts keep running under `no-scripting`, across reloads (the earlier test in
// this file), and the cosmetic runtime hides what it should while the page's script stays dead.
dual_test!(argus_own_scripts_run_under_no_scripting, |s| {
    beacon_route(&s.origin);
    s.origin
        .route("/p", MockResponse::html(reporting("page", "")));
    flip(&s.proxy, "top.test", Switch::Scripting, Some(true));
    for n in 1..=3 {
        s.goto(&s.url("top.test", "/p")).await;
        settle(500).await;
        assert_eq!(count(&s.origin, "page"), 0, "load {n}");
    }
});

// (i) A6: a copy stored while no switch was on, still fresh by its origin's say-so, is cleared the
// first time the origin answers after a switch turns on, so the next navigation asks Argus.
dual_test!(the_cache_is_cleared_when_a_switch_turns_on, |s| {
    beacon_route(&s.origin);
    s.origin.route(
        "/a",
        MockResponse::html(reporting("a", "")).header("cache-control", "max-age=3600"),
    );
    s.origin.route(
        "/other",
        MockResponse::html("<!doctype html><title>o</title>").header("cache-control", "no-cache"),
    );
    s.goto(&s.url("evil.test", "/a")).await;
    until_n(&s.origin, "a", 1).await;
    s.goto(&s.url("evil.test", "/other")).await;
    s.goto(&s.url("evil.test", "/a")).await;
    settle(500).await;
    assert_eq!(
        s.origin.requests_for("/a").len(),
        1,
        "stored and fresh: the control"
    );
    let ran = count(&s.origin, "a");
    flip(&s.proxy, "evil.test", Switch::Scripting, Some(true));
    // the first request that reaches Argus after the flip carries the clear
    s.goto(&s.url("evil.test", "/other")).await;
    settle(500).await;
    s.goto(&s.url("evil.test", "/a")).await;
    settle(800).await;
    assert_eq!(
        s.origin.requests_for("/a").len(),
        2,
        "the stale copy was used"
    );
    assert_eq!(
        count(&s.origin, "a"),
        ran,
        "the copy ran its script under the switch"
    );
});

// (j) I5 in a browser: the origin answers 304 to the request Argus made without validators; the
// page the browser holds is not kept (a 502 reaches it instead) and its script does not run again.
dual_test!(
    a_hostile_304_after_a_flip_never_keeps_the_stored_copy,
    |s| {
        beacon_route(&s.origin);
        let seen = Arc::new(AtomicUsize::new(0));
        let n = seen.clone();
        s.origin.route_fn("/h", move |req| {
            let k = n.fetch_add(1, Ordering::SeqCst);
            if k >= 1 || conditional(req) {
                MockResponse::new(304, "").header("etag", "\"h1\"")
            } else {
                MockResponse::html(reporting("h", ""))
                    .header("etag", "\"h1\"")
                    .header("cache-control", "no-cache")
            }
        });
        s.goto(&s.url("evil.test", "/h")).await;
        until_n(&s.origin, "h", 1).await;
        flip(&s.proxy, "evil.test", Switch::Scripting, Some(true));
        s.goto(&s.url("evil.test", "/h")).await;
        settle(800).await;
        assert_eq!(
            count(&s.origin, "h"),
            1,
            "the stored copy ran its script again"
        );
        assert!(seen.load(Ordering::SeqCst) >= 2);
    }
);

// (k) item 5: documents that are not frames of the page. `data:` and `srcdoc` frames inherit the
// page's policy (measured in both browsers); an `<object>` or `<embed>` document does not, so the
// policy carries `object-src 'none'`: none of them runs a script.
dual_test!(
    documents_nested_in_other_ways_run_no_script_under_no_scripting,
    |s| {
        beacon_route(&s.origin);
        let b = |k: &str| s.url("top.test", &format!("/beacon?k={k}"));
        for k in ["svgobj", "svgembed"] {
            s.origin.route(
            &format!("/{k}.x"),
            MockResponse::ok(format!(
                "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>new Image().src='{}'</script></svg>",
                b(k)
            ))
            .header("content-type", "image/svg+xml"),
        );
        }
        let page = format!(
            "<!doctype html><title>p</title>\
<iframe src=\"data:text/html,<script>new Image().src='{d}'</script>\"></iframe>\
<iframe srcdoc=\"<script>new Image().src='{sd}'</script>\"></iframe>\
<object data=\"{o}\" type=\"image/svg+xml\"></object><embed src=\"{e}\" type=\"image/svg+xml\">",
            d = b("data"),
            sd = b("srcdoc"),
            o = s.url("top.test", "/svgobj.x"),
            e = s.url("top.test", "/svgembed.x"),
        );
        s.origin.route(
            "/n",
            MockResponse::html(page).header("cache-control", "no-cache"),
        );
        let keys = ["data", "srcdoc", "svgobj", "svgembed"];
        // control: with no switch every one of them runs
        s.goto(&s.url("top.test", "/n")).await;
        settle(1500).await;
        for k in keys {
            assert!(count(&s.origin, k) >= 1, "control: {k} did not run");
        }
        s.origin.clear_requests();
        flip(&s.proxy, "top.test", Switch::Scripting, Some(true));
        s.goto(&s.url("top.test", "/n")).await;
        settle(1500).await;
        for k in keys {
            assert_eq!(
                count(&s.origin, k),
                0,
                "{k} ran its script under no-scripting"
            );
        }
    }
);

// `no-large-media` without the extension: a large image and a large video are held back (the
// element fails, as the browser sees a refusal), the small image loads, and turning the switch off
// loads them again. Click-to-load is the extension's, tested in `extension_{chromium,firefox}.rs`.
dual_test!(large_media_is_held_back_and_small_media_loads, |s| {
    use e2e_browser::media::{svg_of, wav_of, LM_PAGE};
    s.origin.route("/lm", MockResponse::html(LM_PAGE));
    s.origin.route(
        "/big.svg",
        MockResponse::ok(svg_of(100 * 1024))
            .header("content-type", "image/svg+xml")
            .header("cache-control", "no-store"),
    );
    s.origin.route(
        "/small.svg",
        MockResponse::ok(svg_of(10 * 1024))
            .header("content-type", "image/svg+xml")
            .header("cache-control", "no-store"),
    );
    s.origin.route(
        "/big.wav",
        MockResponse::ok(wav_of(100 * 1024))
            .header("content-type", "audio/wav")
            .header("cache-control", "no-store"),
    );
    let state = "document.body.getAttribute('data-st')";
    let url = s.url("page.test", "/lm");
    // another site, where the switch is off: everything loads
    s.goto(&s.url("victim.test", "/lm")).await;
    s.wait_for(
        "everything to load",
        &format!("{state} === 'big=ok small=ok v=ok'"),
    )
    .await;
    // on: the large image has no pixels, the video fails, the small image loads
    flip(&s.proxy, "page.test", Switch::LargeMedia, Some(true));
    s.goto(&url).await;
    s.wait_for(
        "the large media to be held back",
        &format!("{state} === 'big=fail small=ok v=fail'"),
    )
    .await;
    assert_eq!(
        s.eval("document.getElementById('big').naturalWidth").await,
        0
    );
    assert_eq!(
        s.eval("document.getElementById('small').naturalWidth")
            .await,
        40
    );
    // the switch off again: loaded as before (a copy of the media that was let through is not reused)
    flip(&s.proxy, "page.test", Switch::LargeMedia, None);
    s.goto(&url).await;
    s.wait_for(
        "everything to load again",
        &format!("{state} === 'big=ok small=ok v=ok'"),
    )
    .await;
});
