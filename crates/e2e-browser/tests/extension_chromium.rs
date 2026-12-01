//! The real extension in real Chromium against a real Argus process (no stubs): the proxy setting,
//! the real `407` answered by `onAuthRequired`, document binding, the menu calls the popup makes,
//! a browser-cookie relay, and the toggle going direct again.
//!
//! Needs the unpacked release build (`docs/TESTING.md`):
//!   cd extension && npx wxt build -b chrome
//! and a Chromium that honours `--load-extension` (Playwright's, `ARGUS_EXT_BROWSER`); branded
//! Chrome 137+ removed the switch. Without them the test skips, unless `ARGUS_EXT_E2E=1`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::network::CookieParam;
use chromiumoxide::cdp::browser_protocol::target::{
    CreateBrowserContextParams, CreateTargetParams,
};
use chromiumoxide::cdp::js_protocol::runtime::EvaluateParams;
use chromiumoxide::Page;
use e2e::{MockResponse, TestOrigin};
use e2e_browser::argus::Argus;
use futures_util::StreamExt;
use serde_json::{json, Value};

/// These suites need a built extension and a real Argus process, so they run only when asked
/// (`ARGUS_EXT_E2E=1`, as CI does); then a missing prerequisite is a failure, not a skip.
fn skip(why: &str) -> bool {
    if std::env::var("ARGUS_EXT_E2E").is_ok_and(|v| v == "1") {
        panic!("ARGUS_EXT_E2E=1 but {why}");
    }
    eprintln!("SKIPPED: {why} (set ARGUS_EXT_E2E=1 to run the extension suites)");
    true
}

fn chromium_with_extensions() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("ARGUS_EXT_BROWSER") {
        return Some(p.into());
    }
    let root = Path::new(&std::env::var_os("HOME")?).join(".cache/ms-playwright");
    let mut v: Vec<PathBuf> = std::fs::read_dir(root)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("chromium-"))
        .flat_map(|e| {
            std::fs::read_dir(e.path())
                .into_iter()
                .flatten()
                .filter_map(|d| d.ok())
                .map(|d| d.path().join("chrome"))
        })
        .filter(|p| p.is_file())
        .collect();
    v.sort();
    v.pop()
}

async fn eval(page: &Page, js: &str) -> Value {
    let params = EvaluateParams::builder()
        .expression(js)
        .await_promise(true)
        .return_by_value(true)
        .build()
        .unwrap();
    match page.evaluate_expression(params).await {
        Ok(r) => r.value().cloned().unwrap_or(Value::Null),
        Err(e) => panic!("eval `{js}`: {e}"),
    }
}

/// Evaluate `js` in target `target` over a second CDP connection (chromiumoxide cannot attach to
/// a popup target): attach with flattened sessions, `Runtime.evaluate`, detach.
async fn cdp_eval(ws_url: &str, target: &str, js: &str) -> Value {
    let r = cdp_calls(
        ws_url,
        target,
        &[(
            "Runtime.evaluate",
            json!({"expression": js, "awaitPromise": true, "returnByValue": true}),
        )],
    )
    .await;
    r["result"]["result"]["value"].clone()
}

/// Run CDP `calls` in target `target` over a fresh connection and session (the driver's own page
/// handle can hold a session the browser already dropped); the answer of the last call.
async fn cdp_calls(ws_url: &str, target: &str, calls: &[(&str, Value)]) -> Value {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_url)
        .await
        .expect("cdp ws");
    let mut next = 0u32;
    let mut call = |m: &str, p: Value, sid: Option<&str>| {
        next += 1;
        let mut v = json!({"id": next, "method": m, "params": p});
        if let Some(s) = sid {
            v["sessionId"] = json!(s);
        }
        (next, Message::Text(v.to_string()))
    };
    async fn answer(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        id: u32,
    ) -> Value {
        while let Some(Ok(Message::Text(t))) = ws.next().await {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["id"] == id {
                return v;
            }
        }
        panic!("cdp closed");
    }
    let (id, m) = call(
        "Target.attachToTarget",
        json!({"targetId": target, "flatten": true}),
        None,
    );
    ws.send(m).await.unwrap();
    let sid = answer(&mut ws, id).await["result"]["sessionId"]
        .as_str()
        .expect("session")
        .to_string();
    let mut r = Value::Null;
    for (method, params) in calls {
        let (id, m) = call(method, params.clone(), Some(&sid));
        ws.send(m).await.unwrap();
        r = answer(&mut ws, id).await;
    }
    r
}

async fn until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    for _ in 0..400 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_real_extension_binds_pages_relays_with_real_cookies_and_goes_direct_when_off() {
    if !std::env::var("ARGUS_EXT_E2E").is_ok_and(|v| v == "1") {
        skip("not asked");
        return;
    }
    let ext_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension/.output/chrome-mv3");
    let Some(bin) = chromium_with_extensions() else {
        if skip("no Chromium that honours --load-extension (set ARGUS_EXT_BROWSER)") {
            return;
        }
        unreachable!()
    };

    let origin = TestOrigin::start().await;
    let argus = Argus::start(origin.ca_pem()).await;
    let port = origin.https_port();
    let api = format!("https://api.test:{port}");
    let script = format!(
        "// ==UserScript==\n// @name Real\n// @namespace e2e\n// @version 1.0\n// @match *://app.test/*\n// @run-at document-end\n// @grant GM_xmlhttpRequest\n// @grant GM_registerMenuCommand\n// @connect api.test\n// ==/UserScript==\nGM_registerMenuCommand('Mark', () => {{ document.documentElement.dataset.fired = '1'; }});\nGM_xmlhttpRequest({{ method: 'GET', url: '{api}/cookies', onload: r => {{ document.documentElement.dataset.resp = r.responseText; }}, onerror: e => {{ document.documentElement.dataset.err = JSON.stringify(e); }} }});\n"
    );
    argus.install_script(&script).await;
    origin.route(
        "/page",
        MockResponse::html("<!doctype html><title>t</title><body>hi</body>"),
    );
    origin.route("/cookies", MockResponse::ok("seen"));

    let profile = tempfile::tempdir().unwrap();
    let ext = ext_dir.canonicalize().unwrap();
    // "Allow in Incognito" is a per-extension profile preference (the toggle on chrome://extensions,
    // which a driven browser cannot open): written into the new profile before the first start.
    {
        use sha2::{Digest, Sha256};
        let id: String = Sha256::digest(ext.to_string_lossy().as_bytes())[..16]
            .iter()
            .flat_map(|b| [b >> 4, b & 15])
            .map(|n| (b'a' + n) as char)
            .collect();
        std::fs::create_dir_all(profile.path().join("Default")).unwrap();
        std::fs::write(
            profile.path().join("Default/Preferences"),
            json!({"extensions": {"settings": {id: {"incognito": true}}}}).to_string(),
        )
        .unwrap();
    }
    let args = [
        "no-first-run",
        "no-default-browser-check",
        "disable-background-networking",
        "disable-sync",
        "disable-dev-shm-usage",
        "disable-component-update",
        "password-store=basic",
        "mute-audio",
        // The CA is Argus's own, created at startup; certificate trust is not under test here.
        "ignore-certificate-errors",
    ]
    .map(String::from)
    .into_iter()
    .chain([
        format!("load-extension={}", ext.display()),
        format!("disable-extensions-except={}", ext.display()),
    ]);
    let cfg = BrowserConfig::builder()
        .chrome_executable(&bin)
        .user_data_dir(profile.path())
        .new_headless_mode()
        .no_sandbox()
        .disable_default_args()
        .launch_timeout(Duration::from_secs(60))
        .args(args)
        .build()
        .unwrap();
    let (mut browser, mut handler) = Browser::launch(cfg).await.expect("launch chromium");
    let h = tokio::spawn(async move { while handler.next().await.is_some() {} });

    // the extension's id: an unpacked extension's id is derived from its path (sha256, a-p)
    use sha2::{Digest, Sha256};
    let id: String = Sha256::digest(ext.to_string_lossy().as_bytes())[..16]
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|n| (b'a' + n) as char)
        .collect();
    until("the extension's service worker", async || {
        browser
            .fetch_targets()
            .await
            .unwrap_or_default()
            .iter()
            .any(|t| t.url.starts_with(&format!("chrome-extension://{id}/")))
    })
    .await;
    // an extension page gives us `chrome.*`
    let ext_page = browser.new_page("about:blank").await.unwrap();
    ext_page
        .goto(format!("chrome-extension://{id}/options.html"))
        .await
        .unwrap();
    until("the extension APIs on its page", async || {
        eval(
            &ext_page,
            "typeof chrome !== 'undefined' && !!chrome.storage && !!chrome.proxy",
        )
        .await
            == true
    })
    .await;
    let cfg_js = format!(
        "chrome.storage.local.set({{ argusUrl: {:?}, token: {:?}, argusProxy: {{ enabled: true, stores: {{}} }}, granted: [\"*://*.api.test/*\", \"*://*.app.test/*\", \"*://127.0.0.1/*\"] }})",
        argus.web_url(),
        argus.token
    );
    eval(&ext_page, &cfg_js).await;

    // connected: the proxy setting points at the extension listener
    until("the browser proxy setting", async || {
        let v = eval(
            &ext_page,
            "new Promise(r => chrome.proxy.settings.get({}, d => r(d.value)))",
        )
        .await;
        v["mode"] == "fixed_servers" && v["rules"]["singleProxy"]["port"] == argus.ext
    })
    .await;
    let status = eval(
        &ext_page,
        "chrome.runtime.sendMessage({type:'bridge-status'})",
    )
    .await;
    assert_eq!(status["connected"], true);
    let sid = status["sid"].as_str().expect("sid").to_string();

    // a real cookie of the browser's profile for the relay target
    browser
        .set_cookies(vec![CookieParam::builder()
            .name("sess")
            .value("real-profile-cookie")
            .url(format!("{api}/"))
            .build()
            .unwrap()])
        .await
        .unwrap();

    // the page goes through the extension listener: the real 407 is answered, the document is bound
    let page = browser.new_page("about:blank").await.unwrap();
    page.goto(format!("https://app.test:{port}/page"))
        .await
        .expect("page through the proxy");
    let timing = eval(&page, "(performance.getEntriesByType('navigation')[0].serverTiming.find(e => e.name === 'argus') || {}).description || null").await;
    let mdoc = timing
        .as_str()
        .expect("a bound document carries its id in Server-Timing")
        .to_string();
    assert!(!mdoc.is_empty());

    // the relay used the real profile cookie (the jar of the script has none)
    until("the relayed response", async || {
        eval(&page, "!!document.documentElement.dataset.resp").await == true
    })
    .await;
    let seen = origin.requests_for("/cookies");
    assert!(
        seen.iter().any(|r| r.headers.iter().any(
            |(n, v)| n.eq_ignore_ascii_case("cookie") && v.contains("sess=real-profile-cookie")
        )),
        "the browser's cookie reached the origin: {seen:?}"
    );
    assert!(seen.iter().all(|r| r
        .headers
        .iter()
        .all(|(n, _)| !n.eq_ignore_ascii_case("x-argus-relay"))));

    // the popup's calls: list and trigger the page's menu command, from the bound session only
    let (st, menu) = argus
        .bridge(
            "GET",
            &format!("/api/v1/ext/menu?mdoc={mdoc}"),
            &sid,
            None,
            None,
        )
        .await;
    assert_eq!(st, 200, "{menu}");
    let cmd = &menu["commands"][0];
    assert_eq!(cmd["name"], "Mark");
    let (st, _) = argus
        .bridge(
            "GET",
            &format!("/api/v1/ext/menu?mdoc={mdoc}"),
            &sid,
            Some("c1x"),
            None,
        )
        .await;
    assert_eq!(st, 403, "another store's tab cannot list it");
    let (st, t) = argus
        .bridge(
            "POST",
            "/api/v1/ext/menu/trigger",
            &sid,
            None,
            Some(json!({"mdoc": mdoc, "script": cmd["script"], "cmd": cmd["cmd"]})),
        )
        .await;
    assert_eq!(st, 200, "{t}");
    until("the command to run in the page", async || {
        eval(&page, "document.documentElement.dataset.fired === '1'").await == true
    })
    .await;
    // no in-page button for a bound document
    assert_eq!(
        eval(
            &page,
            "document.querySelectorAll('[data-argus-menu], argus-menu').length"
        )
        .await,
        0
    );

    // a private window: the extension's incognito instance (its own channel, session and cookie
    // jar) binds it and relays with the private jar, never the regular profile's
    let private = browser
        .create_browser_context(CreateBrowserContextParams::default())
        .await
        .expect("an off-the-record context");
    let inc = browser
        .new_page(
            CreateTargetParams::builder()
                .url("about:blank")
                .browser_context_id(private)
                .build()
                .unwrap(),
        )
        .await
        .expect("a private tab");
    // (the incognito instance connects on its own; the first load may precede its proxy setting)
    let mut incognito_cookie_seen = false;
    for round in 0..40 {
        inc.goto(format!("https://app.test:{port}/page?r={round}"))
            .await
            .ok();
        inc.set_cookies(vec![CookieParam::builder()
            .name("sess")
            .value("incognito-cookie")
            .url(format!("{api}/"))
            .build()
            .unwrap()])
            .await
            .ok();
        tokio::time::sleep(Duration::from_millis(500)).await;
        if origin.requests_for("/cookies").iter().any(|r| {
            r.headers.iter().any(|(n, v)| {
                n.eq_ignore_ascii_case("cookie") && v.contains("sess=incognito-cookie")
            })
        }) {
            incognito_cookie_seen = true;
            break;
        }
    }
    assert!(
        incognito_cookie_seen,
        "the private window relayed with its own cookie jar"
    );
    assert!(
        origin.requests_for("/cookies").iter().all(|r| {
            let c = r
                .headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
                .map(|(_, v)| v.as_str())
                .collect::<String>();
            !(c.contains("sess=incognito-cookie") && c.contains("sess=real-profile-cookie"))
        }),
        "no request mixed the two jars"
    );
    let private_timing = eval(&inc, "(performance.getEntriesByType('navigation')[0].serverTiming.find(e => e.name === 'argus') || {}).description || null").await;
    let private_mdoc = private_timing
        .as_str()
        .expect("the private document is bound")
        .to_string();
    // it belongs to another session than the regular window's
    let (st, _) = argus
        .bridge(
            "GET",
            &format!("/api/v1/ext/menu?mdoc={private_mdoc}"),
            &sid,
            None,
            None,
        )
        .await;
    assert_eq!(
        st, 403,
        "the regular session cannot list the private window's document"
    );
    inc.close().await.ok();

    // the real popup, opened for the active tab: it lists the command and clicking it runs it
    let page_target = page.target_id().as_ref().to_string();
    eval(&page, "document.documentElement.dataset.fired = '0'").await;
    page.bring_to_front().await.unwrap();
    let opened = eval(
        &ext_page,
        "chrome.action.openPopup().then(() => 'ok', e => String(e))",
    )
    .await;
    assert_eq!(opened, "ok", "chrome.action.openPopup: {opened}");
    let popup_url = format!("chrome-extension://{id}/popup.html");
    let mut popup_target = String::new();
    until("the popup target", async || {
        let ts = browser.fetch_targets().await.unwrap_or_default();
        if let Some(t) = ts.iter().find(|t| t.url == popup_url) {
            popup_target = t.target_id.as_ref().to_string();
        }
        !popup_target.is_empty()
    })
    .await;
    let ws_url = browser.websocket_address().clone();
    until("the popup to list the command", async || {
        cdp_eval(
            &ws_url,
            &popup_target,
            "[...document.querySelectorAll('button.cmd')].some(b => b.textContent === 'Mark')",
        )
        .await
            == true
    })
    .await;
    cdp_eval(
        &ws_url,
        &popup_target,
        "[...document.querySelectorAll('button.cmd')].find(b => b.textContent === 'Mark').click()",
    )
    .await;
    // (the popup closes itself: from here on only a second CDP connection is used)
    until("the popup's click to run the command", async || {
        cdp_eval(
            &ws_url,
            &page_target,
            "document.documentElement.dataset.fired === '1'",
        )
        .await
            == true
    })
    .await;

    // toggle off: the setting is cleared, nothing is answered, a new page is not bound
    // (After the popup, and over a second CDP connection like the popup's click: the command reaches
    // the page on its long poll through the proxy, which the page cannot renew once the browser
    // goes direct, so a command run after this point depends on the poll in flight.)
    let ext_target = ext_page.target_id().as_ref().to_string();
    cdp_eval(
        &ws_url,
        &ext_target,
        "chrome.storage.local.set({ argusProxy: { enabled: false, stores: {} } })",
    )
    .await;
    until("the proxy setting to be cleared", async || {
        let v = cdp_eval(
            &ws_url,
            &ext_target,
            "new Promise(r => chrome.proxy.settings.get({}, d => r(d.value)))",
        )
        .await;
        v["mode"] != "fixed_servers"
    })
    .await;

    // Argus is off for this tab: its page polls direct. The poll that was already in flight
    // through the proxy takes a command (delivered); once it has expired nothing takes one.
    let trigger_body = json!({"mdoc": mdoc, "script": cmd["script"], "cmd": cmd["cmd"]});
    until("a trigger to go undelivered", async || {
        let (st, t) = argus
            .bridge(
                "POST",
                "/api/v1/ext/menu/trigger",
                &sid,
                None,
                Some(trigger_body.clone()),
            )
            .await;
        assert_eq!(st, 200, "{t}");
        t["delivered"] == false
    })
    .await;
    // the popup of this tab says to switch Argus on, and lists no command
    // (the first CDP connection is gone with the first popup: second connection only)
    let opened = cdp_eval(
        &ws_url,
        &ext_target,
        "chrome.action.openPopup().then(() => 'ok', e => String(e))",
    )
    .await;
    assert_eq!(opened, "ok", "chrome.action.openPopup: {opened}");
    let mut off_popup = String::new();
    until("the second popup target", async || {
        let ts = browser.fetch_targets().await.unwrap_or_default();
        if let Some(t) = ts.iter().find(|t| t.url == popup_url) {
            off_popup = t.target_id.as_ref().to_string();
        }
        !off_popup.is_empty()
    })
    .await;
    until("the popup's note", async || {
        cdp_eval(
            &ws_url,
            &off_popup,
            "document.body.textContent.includes('Switch Argus on and reload this page to use its commands.') && !document.querySelector('button.cmd')",
        )
        .await
            == true
    })
    .await;
    // the refused command is not queued: switching back on without a reload never runs it
    cdp_eval(
        &ws_url,
        &page_target,
        "document.documentElement.dataset.fired = '0'",
    )
    .await;
    cdp_eval(
        &ws_url,
        &ext_target,
        "chrome.storage.local.set({ argusProxy: { enabled: true, stores: {} } })",
    )
    .await;
    // wait until Argus sees the page poll again (so the check below cannot pass vacuously)
    until("the page to poll through Argus again", async || {
        let (st, m) = argus
            .bridge(
                "GET",
                &format!("/api/v1/ext/menu?mdoc={mdoc}"),
                &sid,
                None,
                None,
            )
            .await;
        st == 200 && m["polling"] == true
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        cdp_eval(
            &ws_url,
            &page_target,
            "document.documentElement.dataset.fired"
        )
        .await,
        "0",
        "the undelivered command ran later"
    );

    h.abort();
    drop(browser);
    argus.stop().await;
}

/// The cookie manager page in real Chromium: it lists what a page set (a partitioned cookie
/// included), edits one through the validated path, and exports Netscape text. No Argus needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cookie_manager_lists_edits_and_exports_a_pages_cookies() {
    if !std::env::var("ARGUS_EXT_E2E").is_ok_and(|v| v == "1") {
        skip("not asked");
        return;
    }
    let ext_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension/.output/chrome-mv3");
    let Some(bin) = chromium_with_extensions() else {
        if skip("no Chromium that honours --load-extension (set ARGUS_EXT_BROWSER)") {
            return;
        }
        unreachable!()
    };
    let origin = TestOrigin::start().await;
    let port = origin.https_port();
    origin.route(
        "/page",
        MockResponse::html("<!doctype html><title>t</title><body>hi</body>"),
    );
    let profile = tempfile::tempdir().unwrap();
    let ext = ext_dir.canonicalize().unwrap();
    let args = [
        "no-first-run",
        "no-default-browser-check",
        "disable-background-networking",
        "disable-sync",
        "disable-dev-shm-usage",
        "disable-component-update",
        "password-store=basic",
        "mute-audio",
        "ignore-certificate-errors",
        "host-resolver-rules=MAP *.test 127.0.0.1",
    ]
    .map(String::from)
    .into_iter()
    .chain([
        format!("load-extension={}", ext.display()),
        format!("disable-extensions-except={}", ext.display()),
    ]);
    let cfg = BrowserConfig::builder()
        .chrome_executable(&bin)
        .user_data_dir(profile.path())
        .new_headless_mode()
        .no_sandbox()
        .disable_default_args()
        .launch_timeout(Duration::from_secs(60))
        .args(args)
        .build()
        .unwrap();
    let (mut browser, mut handler) = Browser::launch(cfg).await.expect("launch chromium");
    let h = tokio::spawn(async move { while handler.next().await.is_some() {} });

    use sha2::{Digest, Sha256};
    let id: String = Sha256::digest(ext.to_string_lossy().as_bytes())[..16]
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|n| (b'a' + n) as char)
        .collect();
    until("the extension's service worker", async || {
        browser
            .fetch_targets()
            .await
            .unwrap_or_default()
            .iter()
            .any(|t| t.url.starts_with(&format!("chrome-extension://{id}/")))
    })
    .await;

    // a page that sets a plain and a partitioned cookie itself
    let page = browser.new_page("about:blank").await.unwrap();
    page.goto(format!("https://app.test:{port}/page"))
        .await
        .expect("the page");
    eval(
        &page,
        "document.cookie = 'plain=one; path=/; Secure; SameSite=Lax'; document.cookie = 'part=two; path=/; Secure; SameSite=None; Partitioned'; document.cookie",
    )
    .await;

    // the cookie manager, opened for that tab as the popup does
    let ext_page = browser
        .new_page(format!("chrome-extension://{id}/options.html"))
        .await
        .unwrap();
    until("the extension APIs on its page", async || {
        eval(&ext_page, "typeof chrome !== 'undefined' && !!chrome.tabs").await == true
    })
    .await;
    let tab_id = eval(
        &ext_page,
        "new Promise(r => chrome.tabs.query({}, ts => r((ts.find(t => (t.url || '').includes('app.test')) || {}).id)))",
    )
    .await
    .as_u64()
    .expect("the tab of the page");
    // Does this browser know partitioned cookies? (The page then must list the CHIPS cookie too.)
    let partitioned = eval(
        &ext_page,
        "chrome.cookies.getAll({ partitionKey: {} }).then(() => true, () => false)",
    )
    .await
        == true;
    assert!(
        partitioned,
        "this Chromium rejects cookies.getAll({{partitionKey: {{}}}}); the page cannot list CHIPS cookies here"
    );
    // The page's own startup errors and port traffic are recorded so a failure explains itself.
    let cm = browser.new_page("about:blank").await.unwrap();
    cm.evaluate_on_new_document(
        "window.__log = []; window.addEventListener('error', e => window.__log.push('error: ' + e.message)); window.addEventListener('unhandledrejection', e => window.__log.push('rejection: ' + e.reason));",
    )
    .await
    .unwrap();
    cm.goto(format!("chrome-extension://{id}/cookies.html#tab={tab_id}"))
        .await
        .unwrap();
    let names = "[...document.querySelectorAll('tr[data-row] td.nm .lnk')].map(e => e.textContent).join(',')";
    let mut seen = false;
    for _ in 0..400 {
        let n = eval(&cm, names).await;
        let s = n.as_str().unwrap_or_default();
        if s.contains("plain") && s.contains("part") {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !seen {
        let diag = eval(
            &cm,
            "JSON.stringify({ url: location.href, log: window.__log, text: document.body.innerText.slice(0, 400) })",
        )
        .await;
        panic!("the page's cookies never reached the table: {diag}");
    }
    let row = eval(
        &cm,
        "[...document.querySelectorAll('tr[data-row]')].find(r => r.querySelector('.nm .lnk').textContent === 'part').textContent",
    )
    .await;
    assert!(
        row.as_str().unwrap().contains("Partitioned"),
        "the partitioned cookie is flagged: {row}"
    );

    // edit the plain one through the drawer
    eval(
        &cm,
        "[...document.querySelectorAll('tr[data-row] .nm .lnk')].find(e => e.textContent === 'plain').click()",
    )
    .await;
    until("the drawer", async || {
        eval(&cm, "!!document.querySelector('#dv')").await == true
    })
    .await;
    eval(
        &cm,
        "(() => { const t = document.querySelector('#dv'); t.value = 'edited'; t.dispatchEvent(new Event('input', { bubbles: true })); })()",
    )
    .await;
    until("Save to be enabled", async || {
        eval(
            &cm,
            "!!document.querySelector('#dsave') && !document.querySelector('#dsave').disabled",
        )
        .await
            == true
    })
    .await;
    eval(&cm, "document.querySelector('#dsave').click()").await;
    until("the edited value in the browser's jar", async || {
        eval(
            &ext_page,
            "new Promise(r => chrome.cookies.getAll({ name: 'plain' }, cs => r(cs.some(c => c.value === 'edited'))))",
        )
        .await
            == true
    })
    .await;

    // export Netscape text for this site
    until("the drawer to close", async || {
        eval(
            &cm,
            "!document.querySelector('[data-testid=cookie-drawer]')",
        )
        .await
            == true
    })
    .await;
    eval(
        &cm,
        "[...document.querySelectorAll('button')].find(b => b.textContent === 'Export').click()",
    )
    .await;
    until("the Netscape preview", async || {
        let t = eval(
            &cm,
            "(document.querySelector('#exprev') || {}).textContent || ''",
        )
        .await;
        let t = t.as_str().unwrap_or_default();
        t.contains("# Netscape HTTP Cookie File")
            && t.contains("plain\tedited")
            && t.contains("app.test")
    })
    .await;

    h.abort();
    drop(browser);
}

mod popfix;

struct ChromiumDrv {
    browser: Browser,
    ext_page: Page,
    /// The extension's id (its popup is `chrome-extension://<id>/popup.html`).
    id: String,
    /// The open popup's CDP target.
    popup: Option<String>,
    /// New tabs let their service workers start (see `Drv::allow_service_workers`).
    workers: bool,
}

impl ChromiumDrv {
    /// The extension page the API calls go through. Signing in again (the extension's storage
    /// changes under it) can end the page's context; then a fresh one is opened.
    async fn ext_page_alive(&mut self) {
        if self.ext_page.evaluate("1").await.is_ok() {
            return;
        }
        // In the background: a new tab in front would hide the tab under test, and a browser
        // defers the media of a hidden tab (the 5 s click-to-load window could pass meanwhile).
        let page = self
            .browser
            .new_page(
                CreateTargetParams::builder()
                    .url("about:blank")
                    .background(true)
                    .build()
                    .unwrap(),
            )
            .await
            .unwrap();
        // `Page.navigate` only: `goto` also waits for the frame's lifecycle events and timed out
        // (30 s) under load; the poll below waits for what is actually needed.
        page.execute(
            chromiumoxide::cdp::browser_protocol::page::NavigateParams::new(format!(
                "chrome-extension://{}/options.html",
                self.id
            )),
        )
        .await
        .unwrap();
        until("the extension APIs on a fresh page", async || {
            page.evaluate("typeof chrome !== 'undefined' && !!chrome.storage && !!chrome.scripting")
                .await
                .is_ok_and(|r| r.value().is_some_and(|v| v == true))
        })
        .await;
        self.ext_page = page;
    }
    /// The id of the page target whose URL contains `needle` (asked of the browser, not of the driver's cache).
    async fn page_target(&mut self, needle: &str) -> Option<String> {
        let ts = self.browser.fetch_targets().await.unwrap_or_default();
        ts.iter()
            .find(|t| t.r#type == "page" && t.url.contains(needle))
            .map(|t| t.target_id.as_ref().to_string())
    }
    async fn popup_target(&mut self) -> Option<String> {
        let url = format!("chrome-extension://{}/popup.html", self.id);
        let ts = self.browser.fetch_targets().await.unwrap_or_default();
        ts.iter()
            .find(|t| t.url == url)
            .map(|t| t.target_id.as_ref().to_string())
    }
}

impl popfix::Drv for ChromiumDrv {
    async fn open(&mut self, url: &str) {
        if self.workers {
            // the driver attaches to a page's workers and never resumes them: tell it not to,
            // before the page can register one
            use chromiumoxide::cdp::browser_protocol::target::SetAutoAttachParams;
            let p = self.browser.new_page("about:blank").await.expect("new tab");
            p.execute(SetAutoAttachParams::new(false, false))
                .await
                .expect("stop attaching to new targets");
            p.goto(url).await.expect("goto");
            return;
        }
        let p = self.browser.new_page(url).await.expect("new tab");
        let _ = p;
    }
    async fn page_has(&mut self, needle: &str, text: &str) -> bool {
        for p in self.browser.pages().await.unwrap_or_default() {
            if p.url()
                .await
                .ok()
                .flatten()
                .is_some_and(|u| u.contains(needle))
            {
                if let Ok(c) = p.content().await {
                    return c.contains(text);
                }
            }
        }
        // The driver's page handle can hold a CDP session the browser already dropped (the page
        // moved to another process on a reload: "Session with given id not found"), or not list
        // the page yet. The extension reads the tab's markup without any such session.
        self.ext_eval(&format!(
            "const t = (await api.tabs.query(J({{}}))).find(t => (t.url||'').includes({needle:?})); if (!t) return false; try {{ const r = await api.scripting.executeScript(J({{ target: {{ tabId: t.id }}, func: () => document.documentElement.outerHTML }})); return String(r[0].result).includes({text:?}); }} catch (e) {{ return false; }}"
        ))
        .await
            == true
    }
    async fn click(&mut self, needle: &str, sel: &str) {
        for _ in 0..50 {
            for p in self.browser.pages().await.unwrap_or_default() {
                if p.url()
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|u| u.contains(needle))
                {
                    if let Ok(el) = p.find_element(sel).await {
                        // `Input.dispatchMouseEvent` is answered only once the page has handled
                        // the press; a click that opens a pop-up can wait on the driver attaching
                        // to the new target for ever. The press and release were sent by then, so
                        // stop waiting: what the click did is what the case asserts next.
                        match tokio::time::timeout(Duration::from_secs(8), el.click()).await {
                            Ok(r) => {
                                r.expect("trusted click");
                            }
                            Err(_) => eprintln!("click on `{sel}` was not acknowledged in 8 s"),
                        }
                        return;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no tab with `{needle}` and `{sel}`");
    }
    async fn page_eval(&mut self, needle: &str, expr: &str) -> Value {
        match self.page_target(needle).await {
            Some(t) => cdp_eval(&self.browser.websocket_address().clone(), &t, expr).await,
            None => Value::Null,
        }
    }
    async fn click_at(&mut self, needle: &str, x: f64, y: f64) {
        let t = self
            .page_target(needle)
            .await
            .unwrap_or_else(|| panic!("no tab with `{needle}`"));
        let ev = |ty: &str| {
            (
                "Input.dispatchMouseEvent",
                json!({"type": ty, "x": x, "y": y, "button": "left", "clickCount": 1}),
            )
        };
        cdp_calls(
            &self.browser.websocket_address().clone(),
            &t,
            &[
                (
                    "Input.dispatchMouseEvent",
                    json!({"type": "mouseMoved", "x": x, "y": y}),
                ),
                ev("mousePressed"),
                ev("mouseReleased"),
            ],
        )
        .await;
    }
    async fn goto(&mut self, needle: &str, url: &str) {
        for p in self.browser.pages().await.unwrap_or_default() {
            if p.url()
                .await
                .ok()
                .flatten()
                .is_some_and(|u| u.contains(needle))
            {
                p.goto(url).await.expect("goto");
                return;
            }
        }
        panic!("no tab with `{needle}`");
    }
    async fn restart_extension(&mut self) -> bool {
        // Stop the service worker: whatever it kept in memory is gone, the next event starts it afresh.
        use chromiumoxide::cdp::browser_protocol::service_worker::{
            EnableParams, StopAllWorkersParams,
        };
        self.ext_page
            .execute(EnableParams::default())
            .await
            .expect("ServiceWorker.enable");
        self.ext_page
            .execute(StopAllWorkersParams::default())
            .await
            .expect("ServiceWorker.stopAllWorkers");
        tokio::time::sleep(Duration::from_millis(500)).await;
        true
    }
    async fn ext_eval(&mut self, body: &str) -> Value {
        self.ext_page_alive().await;
        eval(
            &self.ext_page,
            &format!("(async () => {{ const api = chrome; const J = (o) => o; {body} }})()"),
        )
        .await
    }
    async fn allow_service_workers(&mut self) {
        self.workers = true;
    }
    async fn open_popup(&mut self, needle: &str) {
        // the real toolbar popup, for the window's active tab (a fresh API page, if one is needed, first)
        self.ext_page_alive().await;
        for p in self.browser.pages().await.unwrap_or_default() {
            if p.url()
                .await
                .ok()
                .flatten()
                .is_some_and(|u| u.contains(needle))
            {
                p.bring_to_front().await.unwrap();
            }
        }
        let opened = eval(
            &self.ext_page,
            "chrome.action.openPopup().then(() => 'ok', e => String(e))",
        )
        .await;
        assert_eq!(opened, "ok", "chrome.action.openPopup: {opened}");
        let mut target = None;
        for _ in 0..100 {
            target = self.popup_target().await;
            if target.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        self.popup = Some(target.expect("the popup target"));
    }
    async fn popup_eval(&mut self, expr: &str) -> Value {
        let t = self.popup.clone().expect("an open popup");
        let ws = self.browser.websocket_address().clone();
        cdp_eval(&ws, &t, expr).await
    }
    async fn close_popup(&mut self) {
        let t = self.popup.take().expect("an open popup");
        let ws = self.browser.websocket_address().clone();
        // the popup's page goes away, as when the user clicks elsewhere
        cdp_eval(&ws, &t, "setTimeout(() => window.close(), 20), true").await;
        for _ in 0..100 {
            if self.popup_target().await.is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the popup did not close");
    }
}

/// One browser, one Argus, one group of the pop-up scenarios, in real Chromium with the real extension.
async fn popfix_chromium(group: popfix::Group) {
    if !std::env::var("ARGUS_EXT_E2E").is_ok_and(|v| v == "1") {
        skip("not asked");
        return;
    }
    let ext_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension/.output/chrome-mv3");
    let Some(bin) = chromium_with_extensions() else {
        if skip("no Chromium that honours --load-extension (set ARGUS_EXT_BROWSER)") {
            return;
        }
        unreachable!()
    };
    let origin = TestOrigin::start().await;
    popfix::routes(&origin);
    let argus = Argus::start(origin.ca_pem()).await;
    let port = origin.https_port();
    let profile = tempfile::tempdir().unwrap();
    let ext = ext_dir.canonicalize().unwrap();
    let args = [
        "no-first-run",
        "no-default-browser-check",
        "disable-background-networking",
        "disable-sync",
        "disable-dev-shm-usage",
        "disable-component-update",
        "password-store=basic",
        "mute-audio",
        "ignore-certificate-errors",
        // before the extension connects, pages load straight from the origin
        "host-resolver-rules=MAP *.test 127.0.0.1",
    ]
    .map(String::from)
    .into_iter()
    .chain([
        format!("load-extension={}", ext.display()),
        format!("disable-extensions-except={}", ext.display()),
    ]);
    let cfg = BrowserConfig::builder()
        .chrome_executable(&bin)
        .user_data_dir(profile.path())
        .new_headless_mode()
        .no_sandbox()
        .disable_default_args()
        .launch_timeout(Duration::from_secs(60))
        .args(args)
        .build()
        .unwrap();
    let (mut browser, mut handler) = Browser::launch(cfg).await.expect("launch chromium");
    let h = tokio::spawn(async move { while handler.next().await.is_some() {} });
    use sha2::{Digest, Sha256};
    let id: String = Sha256::digest(ext.to_string_lossy().as_bytes())[..16]
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|n| (b'a' + n) as char)
        .collect();
    until("the extension's service worker", async || {
        browser
            .fetch_targets()
            .await
            .unwrap_or_default()
            .iter()
            .any(|t| t.url.starts_with(&format!("chrome-extension://{id}/")))
    })
    .await;
    let ext_page = browser.new_page("about:blank").await.unwrap();
    ext_page
        .goto(format!("chrome-extension://{id}/options.html"))
        .await
        .unwrap();
    until("the extension APIs on its page", async || {
        eval(
            &ext_page,
            "typeof chrome !== 'undefined' && !!chrome.storage && !!chrome.scripting",
        )
        .await
            == true
    })
    .await;
    let mut d = ChromiumDrv {
        browser,
        ext_page,
        id: id.clone(),
        popup: None,
        workers: false,
    };
    use popfix::Drv;

    // a tab opened before the extension connects
    let early = "already_open_tab_is_guarded_after_connect";
    if group == popfix::Group::Closes {
        d.open(&origin.https_url("site-a.test", &format!("/pu?m=popup&c={early}&ad=")))
            .await;
        tokio::time::sleep(Duration::from_millis(1000)).await;
    }
    popfix::connect(&mut d, &argus).await;
    if group == popfix::Group::Closes {
        popfix::already_open_tab_is_guarded(&mut d, &argus, &origin, early).await;
    }

    for k in popfix::cases(group) {
        popfix::run_case(&mut d, &argus, &origin, port, &k).await;
    }
    match group {
        popfix::Group::Closes => {
            popfix::popup_closed_after_background_restart(&mut d, &argus, &origin).await
        }
        popfix::Group::Rules => popfix::bridge_down_not_closed(&mut d, &argus, &origin).await,
        popfix::Group::User => {}
        popfix::Group::Switches => {
            popfix::noscript_content_revealed(&mut d, &argus, &origin).await;
            popfix::no_scripting_stops_every_script(&mut d, &argus, &origin).await;
            popfix::switch_from_popup(&mut d, &argus, &origin).await;
            popfix::switch_from_popup_past_a_service_worker(&mut d, &argus, &origin).await;
            popfix::large_media_click_to_load(&mut d, &argus, &origin).await;
        }
    }

    let _ = d.browser.close().await;
    h.abort();
    argus.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn popups_closed_on_the_proxys_verdict() {
    popfix_chromium(popfix::Group::Closes).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn popups_kept_when_the_user_acts() {
    popfix_chromium(popfix::Group::User).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn popups_kept_by_rules_and_settings() {
    popfix_chromium(popfix::Group::Rules).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn popups_closed_by_the_site_switch() {
    popfix_chromium(popfix::Group::Switches).await;
}
