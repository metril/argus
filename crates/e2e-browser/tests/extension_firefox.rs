//! The real extension in real Firefox (driven over Marionette, no geckodriver) against a real
//! Argus process: per-container routing, per-store 407 credentials, a container relay that sends
//! only that container's cookies, `Set-Cookie` landing in that container and not the default
//! store, and the private-window store.
//!
//! Needs `firefox` (or `ARGUS_FIREFOX`) and the unpacked build `extension/.output/firefox-mv3`
//! (`cd extension && npx wxt build -b firefox`). Without them the test skips, unless
//! `ARGUS_REQUIRE_BROWSER=1`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use e2e::{MockResponse, TestOrigin};
use e2e_browser::argus::Argus;
use e2e_browser::marionette::Marionette;
use serde_json::{json, Value};

const UUID: &str = "9c1f2a3b-4d5e-4f60-8a7b-0c1d2e3f4a5b";

/// These suites need a built extension and a real Argus process, so they run only when asked
/// (`ARGUS_EXT_E2E=1`, as CI does); then a missing prerequisite is a failure, not a skip.
fn skip(why: &str) -> bool {
    if std::env::var("ARGUS_EXT_E2E").is_ok_and(|v| v == "1") {
        panic!("ARGUS_EXT_E2E=1 but {why}");
    }
    eprintln!("SKIPPED: {why} (set ARGUS_EXT_E2E=1 to run the extension suites)");
    true
}

fn firefox() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("ARGUS_FIREFOX") {
        return Some(p.into());
    }
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join("firefox"))
            .find(|c| c.is_file())
    })
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .unwrap()
        .port()
}

/// `browser.<path>(...args)` on the extension page, result as JSON.
async fn api(m: &mut Marionette, path: &str, args: Value) -> Value {
    let body = "const w = window.wrappedJSObject; const [path, argsJson] = args; \
        const parts = path.split('.'); const last = parts.pop(); let o = w.browser; for (const p of parts) o = o[p]; \
        const a = w.JSON.parse(argsJson); const r = await o[last](...a); \
        const s = w.JSON.stringify(r === undefined ? null : r); return JSON.parse(s);";
    m.run(body, json!([path, args.to_string()]))
        .await
        .unwrap_or_else(|e| panic!("browser.{path} {args}: {e}"))
}

async fn until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    for _ in 0..600 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

fn cookie_header(r: &e2e::RecordedRequest) -> String {
    r.headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
        .map(|(_, v)| v.clone())
        .collect::<Vec<_>>()
        .join("; ")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn containers_private_windows_and_per_store_relays_in_real_firefox() {
    if !std::env::var("ARGUS_EXT_E2E").is_ok_and(|v| v == "1") {
        skip("not asked");
        return;
    }
    let ext_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension/.output/firefox-mv3");
    if !ext_dir.join("manifest.json").is_file()
        && skip("no Firefox build (cd extension && npx wxt build -b firefox)")
    {
        return;
    }
    let Some(bin) = firefox() else {
        if skip("no firefox (set ARGUS_FIREFOX)") {
            return;
        }
        unreachable!()
    };
    let ext_dir = ext_dir.canonicalize().unwrap();

    let origin = TestOrigin::start().await;
    let argus = Argus::start(origin.ca_pem()).await;
    let port = origin.https_port();
    let api_url = format!("https://api.test:{port}");
    let script = format!(
        "// ==UserScript==\n// @name Real\n// @namespace e2e\n// @version 1.0\n// @match *://app.test/*\n// @run-at document-end\n// @grant GM_xmlhttpRequest\n// @connect api.test\n// ==/UserScript==\n\
         const tag = new URLSearchParams(location.search).get('c');\n\
         const t = (performance.getEntriesByType('navigation')[0].serverTiming || []).find(e => e.name === 'argus');\n\
         GM_xmlhttpRequest({{ method: 'GET', url: '{api_url}/cookies?c=' + tag + '&t=' + encodeURIComponent(t ? t.description : ''), onload: () => {{}} }});\n"
    );
    argus.install_script(&script).await;
    origin.route(
        "/page",
        MockResponse::html("<!doctype html><title>t</title><body>hi</body>"),
    );
    origin.route_fn("/cookies", |r| {
        let c = r
            .path_and_query
            .split("c=")
            .nth(1)
            .unwrap_or("")
            .split('&')
            .next()
            .unwrap_or("")
            .to_string();
        MockResponse::ok("seen").header(
            "set-cookie",
            &format!("from={c}; Path=/; Secure; SameSite=None"),
        )
    });

    let profile = tempfile::tempdir().unwrap();
    let mport = free_port();
    let prefs = format!(
        "user_pref('marionette.port', {mport});\n\
         user_pref('extensions.webextensions.uuids', '{{\"argus@metril.github.io\":\"{UUID}\"}}');\n\
         user_pref('xpinstall.signatures.required', false);\n\
         user_pref('extensions.autoDisableScopes', 0);\n\
         user_pref('network.dns.localDomains', 'app.test,api.test');\n\
         user_pref('app.update.enabled', false);\n\
         user_pref('browser.shell.checkDefaultBrowser', false);\n\
         user_pref('datareporting.policy.dataSubmissionEnabled', false);\n\
         user_pref('toolkit.telemetry.enabled', false);\n\
         user_pref('network.captive-portal-service.enabled', false);\n\
         user_pref('browser.privatebrowsing.autostart', false);\n\
         user_pref('privacy.userContext.enabled', true);\n\
         user_pref('network.websocket.allowInsecureFromHTTPS', true);\n\
         user_pref('devtools.console.stdout.chrome', true);\n\
         user_pref('security.mixed_content.block_active_content', false);\n\
         user_pref('devtools.console.stdout.content', true);\n"
    );
    std::fs::write(profile.path().join("user.js"), prefs).unwrap();
    let log = std::fs::File::create(profile.path().join("ff.log")).unwrap();
    let mut child = tokio::process::Command::new(&bin)
        .args(["-headless", "-marionette", "-no-remote", "-profile"])
        .arg(profile.path())
        .arg("about:blank")
        .env("MOZ_HEADLESS", "1")
        .env("MOZ_LOG", "nsWebSocket:5,WebSocket:5,nsHttp:3")
        .env("MOZ_LOG_FILE", profile.path().join("moz.log"))
        .env("MOZ_REMOTE_ALLOW_SYSTEM_ACCESS", "1")
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn firefox");

    let mut m = Marionette::connect(mport).await.expect("marionette");
    m.trust_ca(&String::from_utf8_lossy(&argus.ca_pem))
        .await
        .expect("trust the Argus CA");
    // (direct loads of a switched-off container reach the origin without Argus)
    m.trust_ca(origin.ca_pem())
        .await
        .expect("trust the origin CA");
    m.install_addon(ext_dir.to_str().unwrap())
        .await
        .expect("install the add-on");
    m.open_privileged(&format!("moz-extension://{UUID}/options.html"))
        .await
        .expect("open the options page");
    api(
        &mut m,
        "storage.local.set",
        json!([{
            "argusUrl": argus.web_url(), "token": argus.token,
            "argusProxy": {"enabled": true, "stores": {}},
            "granted": ["*://*.api.test/*"],
        }]),
    )
    .await;
    let a = api(
        &mut m,
        "contextualIdentities.create",
        json!([{"name": "A", "color": "blue", "icon": "fingerprint"}]),
    )
    .await["cookieStoreId"]
        .as_str()
        .unwrap()
        .to_string();
    let b = api(
        &mut m,
        "contextualIdentities.create",
        json!([{"name": "B", "color": "red", "icon": "cart"}]),
    )
    .await["cookieStoreId"]
        .as_str()
        .unwrap()
        .to_string();

    // connected: the extension has a session and the server told it where the listener is
    until("the bridge connection", async || {
        api(
            &mut m,
            "runtime.sendMessage",
            json!([{"type": "bridge-status"}]),
        )
        .await["connected"]
            == true
    })
    .await;
    let state = api(
        &mut m,
        "runtime.sendMessage",
        json!([{"type": "proxy-get"}]),
    )
    .await;
    assert_eq!(state["firefox"], true);
    until("the proxy to become active", async || {
        api(
            &mut m,
            "runtime.sendMessage",
            json!([{"type": "proxy-get"}]),
        )
        .await["active"]
            == true
    })
    .await;

    // each store has its own cookie for the relay target
    for (store, who) in [
        ("firefox-default", "D"),
        (a.as_str(), "A"),
        (b.as_str(), "B"),
        ("firefox-private", "P"),
    ] {
        api(&mut m, "cookies.set", json!([{"url": format!("{api_url}/"), "name": "who", "value": who, "storeId": store, "secure": true}])).await;
    }
    let open = |tag: &str| format!("https://app.test:{port}/page?c={tag}");
    api(
        &mut m,
        "tabs.create",
        json!([{"url": open("D"), "cookieStoreId": "firefox-default"}]),
    )
    .await;
    api(
        &mut m,
        "tabs.create",
        json!([{"url": open("A"), "cookieStoreId": a}]),
    )
    .await;
    api(
        &mut m,
        "tabs.create",
        json!([{"url": open("B"), "cookieStoreId": b}]),
    )
    .await;
    api(
        &mut m,
        "windows.create",
        json!([{"url": open("P"), "incognito": true}]),
    )
    .await;

    let seen = |tag: &str| {
        origin
            .requests()
            .into_iter()
            .filter(|r| r.path() == "/cookies" && r.path_and_query.contains(&format!("c={tag}&")))
            .collect::<Vec<_>>()
    };
    for tag in ["D", "A", "B", "P"] {
        let mut hits = vec![];
        until(&format!("the relayed request of {tag}"), async || {
            hits = seen(tag);
            !hits.is_empty()
        })
        .await;
        let ck = cookie_header(&hits[0]);
        // only that store's cookie
        assert!(ck.contains(&format!("who={tag}")), "{tag}: {ck}");
        for other in ["D", "A", "B", "P"].iter().filter(|o| **o != tag) {
            assert!(
                !ck.contains(&format!("who={other}")),
                "{tag} sent {other}'s cookie: {ck}"
            );
        }
        // the document was bound (per-store 407 credentials): its id came with the request
        assert!(!hits[0].path_and_query.ends_with("t="), "{tag}: not bound");
        assert!(hits[0]
            .headers
            .iter()
            .all(|(n, _)| !n.eq_ignore_ascii_case("x-argus-relay")
                && !n.eq_ignore_ascii_case("x-argus-job")));
    }
    let ids: std::collections::HashSet<String> = ["D", "A", "B", "P"]
        .iter()
        .map(|t| seen(t)[0].path_and_query.clone())
        .collect();
    assert_eq!(ids.len(), 4, "every store's document has its own id");

    // Set-Cookie went to the store of its job: each store holds only its own `from`, and the
    // default store is not polluted by the container and private relays
    for (store, who) in [
        ("firefox-default", "D"),
        (a.as_str(), "A"),
        (b.as_str(), "B"),
        ("firefox-private", "P"),
    ] {
        let mut vals = vec![];
        until(&format!("Set-Cookie in {store}"), async || {
            vals = api(
                &mut m,
                "cookies.getAll",
                json!([{"name": "from", "storeId": store}]),
            )
            .await
            .as_array()
            .cloned()
            .unwrap_or_default();
            !vals.is_empty()
        })
        .await;
        assert!(
            vals.iter().all(|c| c["value"] == who),
            "{store} holds {vals:?}, expected only from={who}"
        );
    }

    // a host Argus tunnels without decrypting: the browser's own request reaches the origin, and
    // nothing of the binding (session, store token, proxy credentials) is in it or in any other
    argus
        .admin(
            "POST",
            "/api/v1/bypass/entries",
            Some(json!({"pattern": "byp.test", "mode": "no_decrypt"})),
        )
        .await;
    let normal_win = api(&mut m, "tabs.query", json!([{}]))
        .await
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["incognito"] == false)
        .unwrap()["windowId"]
        .clone();
    api(
        &mut m,
        "tabs.create",
        json!([{"url": format!("https://byp.test:{port}/page?c=BYP"), "cookieStoreId": a, "windowId": normal_win}]),
    )
    .await;
    until("the passthrough page to reach the origin", async || {
        origin
            .requests()
            .iter()
            .any(|r| r.host.starts_with("byp.test"))
    })
    .await;
    let sid = api(
        &mut m,
        "runtime.sendMessage",
        json!([{"type": "bridge-status"}]),
    )
    .await["sid"]
        .as_str()
        .unwrap()
        .to_string();
    let mut secrets = vec![sid];
    for store in [a.as_str(), b.as_str(), "firefox-private"] {
        secrets.push(
            api(
                &mut m,
                "runtime.sendMessage",
                json!([{"type": "store-token", "storeId": store}]),
            )
            .await
            .as_str()
            .unwrap()
            .to_string(),
        );
    }
    for r in origin.requests() {
        for (n, v) in &r.headers {
            let (nl, vl) = (n.to_ascii_lowercase(), v.to_ascii_lowercase());
            assert!(
                !nl.starts_with("x-argus") && nl != "proxy-authorization",
                "{} {}: header {n}",
                r.host,
                r.path_and_query
            );
            for sec in &secrets {
                assert!(
                    !vl.contains(&sec.to_ascii_lowercase()),
                    "{} {}: a secret is in {n}",
                    r.host,
                    r.path_and_query
                );
            }
            assert!(
                !vl.starts_with("ext:"),
                "{} {}: {n}",
                r.host,
                r.path_and_query
            );
        }
    }
    assert!(
        origin
            .requests()
            .iter()
            .any(|r| r.host.starts_with("byp.test")),
        "the passthrough request was checked too"
    );

    // per-container routing: B switched off goes direct (not bound, no relay), A still relays
    api(
        &mut m,
        "storage.local.set",
        json!([{"argusProxy": {"enabled": true, "stores": {b.clone(): false}}}]),
    )
    .await;
    until("the new state", async || {
        api(
            &mut m,
            "runtime.sendMessage",
            json!([{"type": "proxy-get"}]),
        )
        .await["state"]["stores"][&b]
            == false
    })
    .await;
    // (the last focused window is the private one: name the normal window)
    let win = api(&mut m, "tabs.query", json!([{}]))
        .await
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["incognito"] == false)
        .unwrap()["windowId"]
        .clone();
    api(
        &mut m,
        "tabs.create",
        json!([{"url": open("B2"), "cookieStoreId": b, "windowId": win}]),
    )
    .await;
    api(
        &mut m,
        "tabs.create",
        json!([{"url": open("A2"), "cookieStoreId": a, "windowId": win}]),
    )
    .await;
    until("A's second page to relay", async || !seen("A2").is_empty()).await;
    until("B's direct page to load", async || {
        origin
            .requests()
            .iter()
            .any(|r| r.path() == "/page" && r.path_and_query.contains("c=B2"))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        seen("B2").is_empty(),
        "a container switched off is not bound and does not relay"
    );

    let _ = child.kill().await;
    argus.stop().await;
}

mod popfix;

struct FirefoxDrv {
    m: Marionette,
    ext: String,
    /// The window handle of the popup's tab.
    popup: Option<String>,
}

fn unwrap_value(v: Value) -> Value {
    v.get("value").cloned().unwrap_or(v)
}

impl FirefoxDrv {
    async fn switch_to_ext(&mut self) {
        let h = self.ext.clone();
        self.m
            .call(
                "WebDriver:SwitchToWindow",
                json!({"handle": h, "focus": false}),
            )
            .await
            .expect("switch to the extension page");
    }
    /// Switch to the tab whose URL contains `needle`; false when none does.
    async fn switch_to_tab(&mut self, needle: &str) -> bool {
        let handles = self
            .m
            .call("WebDriver:GetWindowHandles", json!({}))
            .await
            .unwrap();
        for h in handles.as_array().cloned().unwrap_or_default() {
            if h.as_str() == Some(&self.ext) {
                continue;
            }
            self.m
                .call(
                    "WebDriver:SwitchToWindow",
                    json!({"handle": h, "focus": true}),
                )
                .await
                .ok();
            let u = unwrap_value(
                self.m
                    .call("WebDriver:GetCurrentURL", json!({}))
                    .await
                    .unwrap_or(Value::Null),
            );
            if u.as_str().is_some_and(|u| u.contains(needle)) {
                return true;
            }
        }
        false
    }
}

impl popfix::Drv for FirefoxDrv {
    async fn open(&mut self, url: &str) {
        popfix::Drv::ext_eval(
            self,
            &format!("await api.tabs.create(J({{ url: {url:?} }})); return true;"),
        )
        .await;
    }
    async fn page_has(&mut self, needle: &str, text: &str) -> bool {
        let found = self.switch_to_tab(needle).await;
        let src = if found {
            unwrap_value(
                self.m
                    .call("WebDriver:GetPageSource", json!({}))
                    .await
                    .unwrap_or(Value::Null),
            )
            .as_str()
            .is_some_and(|c| c.contains(text))
        } else {
            false
        };
        self.switch_to_ext().await;
        src
    }
    async fn page_eval(&mut self, needle: &str, expr: &str) -> Value {
        let v = if self.switch_to_tab(needle).await {
            unwrap_value(
                self.m
                    .call(
                        "WebDriver:ExecuteScript",
                        json!({"script": format!("return {expr};"), "args": []}),
                    )
                    .await
                    .unwrap_or(Value::Null),
            )
        } else {
            Value::Null
        };
        self.switch_to_ext().await;
        v
    }
    async fn click_at(&mut self, needle: &str, x: f64, y: f64) {
        assert!(self.switch_to_tab(needle).await, "no tab with `{needle}`");
        let mv = json!({"type": "pointerMove", "x": x.round() as i64, "y": y.round() as i64, "origin": "viewport", "duration": 0});
        self.m
            .call(
                "WebDriver:PerformActions",
                json!({"actions": [{"type": "pointer", "id": "mouse", "parameters": {"pointerType": "mouse"},
                    "actions": [mv, {"type": "pointerDown", "button": 0}, {"type": "pointerUp", "button": 0}]}]}),
            )
            .await
            .expect("trusted click");
        self.switch_to_ext().await;
    }
    async fn click(&mut self, needle: &str, sel: &str) {
        for _ in 0..50 {
            if self.switch_to_tab(needle).await {
                let el = self
                    .m
                    .call(
                        "WebDriver:FindElement",
                        json!({"using": "css selector", "value": sel}),
                    )
                    .await;
                if let Ok(el) = el {
                    let id = unwrap_value(el)
                        .as_object()
                        .and_then(|o| o.values().next().cloned())
                        .and_then(|v| v.as_str().map(String::from))
                        .expect("element id");
                    self.m
                        .call("WebDriver:ElementClick", json!({"id": id}))
                        .await
                        .expect("trusted click");
                    self.switch_to_ext().await;
                    return;
                }
            }
            self.switch_to_ext().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no tab with `{needle}` and `{sel}`");
    }
    /// Firefox reports every driven load (tabs.update, fixupAndLoadURIString, Marionette) as `link`:
    /// only the real address bar yields `typed`, so that case is covered by the vitest suite here.
    fn can_type_a_url(&self) -> bool {
        false
    }
    async fn goto(&mut self, _needle: &str, _url: &str) {
        unreachable!("a typed load cannot be driven in Firefox");
    }
    async fn restart_extension(&mut self) -> bool {
        self.switch_to_ext().await;
        let _ = self
            .m
            .run(
                "window.wrappedJSObject.browser.runtime.reload(); return null;",
                json!([]),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(2000)).await;
        self.m
            .open_privileged(&format!("moz-extension://{UUID}/options.html"))
            .await
            .expect("reopen the options page");
        let h = unwrap_value(
            self.m
                .call("WebDriver:GetWindowHandle", json!({}))
                .await
                .unwrap(),
        );
        self.ext = h.as_str().expect("handle").to_string();
        true
    }
    async fn open_popup(&mut self, needle: &str) {
        let id = popfix::Drv::ext_eval(
            self,
            &format!("return (await api.tabs.query(J({{}}))).find(t => (t.url || '').includes({needle:?})).id;"),
        )
        .await;
        // the popup's page in a tab, for the given tab (WebDriver cannot click the toolbar button)
        self.m
            .open_privileged(&format!("moz-extension://{UUID}/popup.html#tab={id}"))
            .await
            .expect("open the popup page");
        let h = unwrap_value(
            self.m
                .call("WebDriver:GetWindowHandle", json!({}))
                .await
                .unwrap(),
        );
        self.popup = Some(h.as_str().expect("handle").to_string());
    }
    async fn popup_eval(&mut self, expr: &str) -> Value {
        let h = self.popup.clone().expect("an open popup");
        self.m
            .call(
                "WebDriver:SwitchToWindow",
                json!({"handle": h, "focus": false}),
            )
            .await
            .expect("switch to the popup");
        self.m
            .run(&format!("return await ({expr});"), json!([]))
            .await
            .unwrap_or_else(|e| panic!("popup_eval `{expr}`: {e}"))
    }
    async fn close_popup(&mut self) {
        self.popup = None;
        popfix::Drv::ext_eval(
            self,
            "for (const t of await api.tabs.query(J({}))) if ((t.url || '').includes('/popup.html')) await api.tabs.remove(t.id); return true;",
        )
        .await;
    }
    async fn ext_eval(&mut self, body: &str) -> Value {
        self.switch_to_ext().await;
        let code = format!(
            "const w = window.wrappedJSObject; const api = w.browser; const J = (o) => w.JSON.parse(JSON.stringify(o)); \
             const r = await (async () => {{ {body} }})(); return JSON.parse(w.JSON.stringify(r === undefined ? null : r));"
        );
        self.m
            .run(&code, json!([]))
            .await
            .unwrap_or_else(|e| panic!("ext_eval `{body}`: {e}"))
    }
}

/// One browser, one Argus, one group of the pop-up scenarios, in real Firefox with the real extension.
async fn popfix_firefox(group: popfix::Group) {
    if !std::env::var("ARGUS_EXT_E2E").is_ok_and(|v| v == "1") {
        skip("not asked");
        return;
    }
    let ext_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension/.output/firefox-mv3");
    if !ext_dir.join("manifest.json").is_file()
        && skip("no Firefox build (cd extension && npx wxt build -b firefox)")
    {
        return;
    }
    let Some(bin) = firefox() else {
        if skip("no firefox (set ARGUS_FIREFOX)") {
            return;
        }
        unreachable!()
    };
    let ext_dir = ext_dir.canonicalize().unwrap();
    let origin = TestOrigin::start().await;
    popfix::routes(&origin);
    let argus = Argus::start(origin.ca_pem()).await;
    let port = origin.https_port();
    let profile = tempfile::tempdir().unwrap();
    let mport = free_port();
    let prefs = format!(
        "user_pref('marionette.port', {mport});\n\
         user_pref('extensions.webextensions.uuids', '{{\"argus@metril.github.io\":\"{UUID}\"}}');\n\
         user_pref('xpinstall.signatures.required', false);\n\
         user_pref('extensions.autoDisableScopes', 0);\n\
         user_pref('network.dns.localDomains', 'site-a.test,pop.test,ads.test,other.test');\n\
         user_pref('app.update.enabled', false);\n\
         user_pref('browser.shell.checkDefaultBrowser', false);\n\
         user_pref('datareporting.policy.dataSubmissionEnabled', false);\n\
         user_pref('toolkit.telemetry.enabled', false);\n\
         user_pref('network.captive-portal-service.enabled', false);\n\
         user_pref('network.websocket.allowInsecureFromHTTPS', true);\n\
         user_pref('devtools.console.stdout.chrome', true);\n\
         user_pref('security.mixed_content.block_active_content', false);\n"
    );
    std::fs::write(profile.path().join("user.js"), prefs).unwrap();
    let log = std::fs::File::create(std::env::temp_dir().join(format!("ff-browser-{mport}.log")))
        .unwrap();
    let mut child = tokio::process::Command::new(&bin)
        .args(["-headless", "-marionette", "-no-remote", "-profile"])
        .arg(profile.path())
        .arg("about:blank")
        .env("MOZ_HEADLESS", "1")
        .env("MOZ_REMOTE_ALLOW_SYSTEM_ACCESS", "1")
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn firefox");
    let mut m = Marionette::connect(mport).await.expect("marionette");
    m.trust_ca(&String::from_utf8_lossy(&argus.ca_pem))
        .await
        .expect("trust the Argus CA");
    m.trust_ca(origin.ca_pem())
        .await
        .expect("trust the origin CA");
    m.install_addon(ext_dir.to_str().unwrap())
        .await
        .expect("install the add-on");
    m.open_privileged(&format!("moz-extension://{UUID}/options.html"))
        .await
        .expect("open the options page");
    let ext = unwrap_value(
        m.call("WebDriver:GetWindowHandle", json!({}))
            .await
            .unwrap(),
    )
    .as_str()
    .expect("handle")
    .to_string();
    let mut d = FirefoxDrv {
        m,
        ext,
        popup: None,
    };
    use popfix::Drv;

    // a tab opened before the extension connects (loads straight from the origin)
    let early = "already_open_tab_is_guarded_after_connect";
    if group == popfix::Group::Closes {
        d.open(&origin.https_url("site-a.test", &format!("/pu?m=popup&c={early}&ad=")))
            .await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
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
            popfix::no_scripting_survives_a_reload(&mut d, &argus, &origin).await;
            popfix::switch_from_popup(&mut d, &argus, &origin).await;
            popfix::switch_from_popup_past_a_service_worker(&mut d, &argus, &origin).await;
            popfix::large_media_click_to_load(&mut d, &argus, &origin).await;
        }
    }

    let _ = child.kill().await;
    argus.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn popups_closed_on_the_proxys_verdict_in_firefox() {
    popfix_firefox(popfix::Group::Closes).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn popups_kept_when_the_user_acts_in_firefox() {
    popfix_firefox(popfix::Group::User).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn popups_kept_by_rules_and_settings_in_firefox() {
    popfix_firefox(popfix::Group::Rules).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn popups_closed_by_the_site_switch_in_firefox() {
    popfix_firefox(popfix::Group::Switches).await;
}
