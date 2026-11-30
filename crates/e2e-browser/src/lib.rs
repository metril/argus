//! Real-browser test harness: headless Chromium driven over CDP through the production proxy.
//!
//! * Browser discovery: `ARGUS_BROWSER` (path), then `chromium`/`google-chrome`/... on `PATH`,
//!   then Playwright's cache (`~/.cache/ms-playwright`). With none found, tests skip with a message,
//!   unless `ARGUS_REQUIRE_BROWSER=1` (CI), which turns the skip into a failure.
//! * Every [`Session`] owns its origin, proxy (fresh CA), throwaway Chromium profile and CDP port.
//! * The proxy CA is trusted with `--ignore-certificate-errors-spki-list=<hash of the CA key>`, not
//!   a blanket error override; the baseline test additionally checks the served chain via CDP.
//! * Every session records console errors, uncaught exceptions, `securitypolicyviolation` events
//!   and Log-domain security entries; [`Session::assert_clean`] fails on any of them.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::log::EventEntryAdded;
use chromiumoxide::cdp::browser_protocol::network::{
    EnableParams as NetworkEnable, EventResponseReceived,
};
use chromiumoxide::cdp::js_protocol::runtime::{
    EvaluateParams, EventConsoleApiCalled, EventExceptionThrown,
};
use chromiumoxide::Page;
use futures_util::StreamExt;
use sha2::{Digest, Sha256};

pub use e2e::{EntryMode, MockResponse, SourceRelay, TestOrigin, TestProxy};

/// Scenarios that currently fail because of a real proxy bug. A test listed here still runs and
/// still prints its failure; it just does not fail the suite. Keep empty when everything passes.
/// Each entry: (test name, bug description).
pub const KNOWN_FAILING: &[(&str, &str)] = &[];

/// Run a scenario body; if the test is in [`KNOWN_FAILING`], report instead of failing.
pub async fn run_known<F: std::future::Future<Output = ()> + Send + 'static>(name: &str, body: F) {
    match KNOWN_FAILING.iter().find(|(n, _)| *n == name) {
        None => body.await,
        Some((_, bug)) => {
            let r = tokio::spawn(body).await;
            match r {
                Err(_) => eprintln!("KNOWN_FAILING {name}: still failing ({bug})"),
                Ok(()) => eprintln!("KNOWN_FAILING {name}: now PASSES, remove it from the list"),
            }
        }
    }
}

pub mod argus;
pub mod marionette;
pub mod media;

const BROWSER_NAMES: &[&str] = &[
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "chrome",
    "chrome-headless-shell",
];

fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join(name))
            .find(|c| c.is_file())
    })
}

/// Newest Playwright-cache Chromium (`chrome-linux*/chrome` or `chrome-headless-shell`).
fn playwright_cache() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    let root = Path::new(&home).join(".cache/ms-playwright");
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("chromium-"))
        })
        .collect();
    dirs.sort();
    dirs.reverse();
    for d in dirs {
        for sub in ["chrome-linux64/chrome", "chrome-linux/chrome"] {
            let c = d.join(sub);
            if c.is_file() {
                return Some(c);
            }
        }
    }
    None
}

/// The browser binary to use, if any.
pub fn find_browser() -> Option<PathBuf> {
    if let Some(p) = common::env::var_os("BROWSER") {
        return Some(PathBuf::from(p));
    }
    BROWSER_NAMES
        .iter()
        .find_map(|n| which(n))
        .or_else(playwright_cache)
}

/// SHA-256 of the CA certificate's SubjectPublicKeyInfo, base64 (Chromium's SPKI-list format),
/// and its subject common name.
fn ca_spki(ca_pem: &[u8]) -> (String, String) {
    let der = rustls_pemfile::certs(&mut &*ca_pem)
        .next()
        .expect("CA pem has a certificate")
        .expect("CA pem parses");
    let (_, cert) = x509_parser::parse_x509_certificate(&der).expect("CA der parses");
    let hash = Sha256::digest(cert.public_key().raw);
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .unwrap_or("")
        .to_string();
    (base64::engine::general_purpose::STANDARD.encode(hash), cn)
}

/// Every hostname the scenarios use.
pub const HOSTS: &[&str] = &[
    "csp.test",
    "page.test",
    "blk.test",
    "top.test",
    "frame.test",
    "enc.test",
    "ws.test",
    "evil.test",
    "victim.test",
    "tok.test",
    "proc.test",
    "shadow.test",
    "ops.test",
    "fam.test",
    "hook.test",
    "nohook.test",
    "hostile.test",
    "pin.test",
    "gen.test",
    "pp.test",
    "sty.test",
    "us.test",
    "us2.test",
    "api.test",
    "deny.test",
    "sp.test",
    "cdn.test",
    "adblock.invalid",
];

fn leaf_spki(der: &[u8]) -> String {
    let (_, cert) = x509_parser::parse_x509_certificate(der).expect("leaf der parses");
    base64::engine::general_purpose::STANDARD.encode(Sha256::digest(cert.public_key().raw))
}

#[derive(Default)]
struct Events {
    console_errors: Vec<String>,
    exceptions: Vec<String>,
    log_errors: Vec<String>,
    /// (url, status, protocol, issuer, sans) of every response.
    responses: Vec<ResponseInfo>,
}

#[derive(Clone, Debug)]
pub struct ResponseInfo {
    pub url: String,
    pub status: i64,
    pub protocol: String,
    pub issuer: Option<String>,
    pub sans: Vec<String>,
    /// Response headers (names as the browser reports them).
    pub headers: serde_json::Value,
}

impl ResponseInfo {
    /// First header named `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers.as_object()?.iter().find_map(|(k, v)| {
            k.eq_ignore_ascii_case(name)
                .then(|| v.as_str().unwrap_or("").to_string())
        })
    }
}

/// Init script run in every document: records CSP violations (frames forward theirs to the top
/// window, which collects them in `window.__viol`).
const INIT_JS: &str = r#"(() => {
  if (window.__abInit) return; window.__abInit = 1; window.__viol = window.__viol || [];
  const rec = (e) => {
    const v = { dir: e.violatedDirective, eff: e.effectiveDirective, uri: e.blockedURI,
                disp: e.disposition, sample: e.sample, doc: location.href };
    window.__viol.push(v);
    try { if (window.top !== window) window.top.postMessage({ __abviol: v }, '*'); } catch (_) {}
  };
  document.addEventListener('securitypolicyviolation', rec, true);
  window.addEventListener('message', (e) => {
    if (e.data && e.data.__abviol && window.top === window) window.__viol.push(e.data.__abviol);
  });
})();"#;

/// One origin + proxy + Chromium for a single test.
pub struct Session {
    pub origin: TestOrigin,
    pub proxy: TestProxy,
    pub mode: EntryMode,
    pub page: Page,
    pub ca_cn: String,
    browser: Browser,
    handler: tokio::task::JoinHandle<()>,
    events: Arc<parking_lot_lite::Mutex<Events>>,
    _profile: tempfile::TempDir,
}

/// Minimal std-mutex wrapper (avoids another dependency).
mod parking_lot_lite {
    pub struct Mutex<T>(std::sync::Mutex<T>);
    impl<T: Default> Default for Mutex<T> {
        fn default() -> Self {
            Self(Default::default())
        }
    }
    impl<T> Mutex<T> {
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }
    }
}

/// Which scriptlet/redirect resource library the proxy loads.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Resources {
    /// A tiny local `set-constant` (no dependencies), so browser behaviour can be tested
    /// independently of the converted uBO library.
    Minimal,
    /// The repo's pinned uBO snapshot, read at runtime (never compiled in: GPL data). Goes through
    /// the same validation as any library, so what the page runs is what the proxy would serve.
    Bundled,
}

fn resources_json(which: Resources) -> String {
    match which {
        Resources::Minimal => {
            let js = "function setConstant(chain, raw) { \
                const v = raw === 'undefined' ? undefined : (isNaN(+raw) ? raw : +raw); \
                Object.defineProperty(window, chain, { value: v, configurable: true, writable: false }); }";
            let b64 = base64::engine::general_purpose::STANDARD.encode(js);
            serde_json::json!([{
                "name": "set-constant.js", "aliases": ["set-constant"],
                "kind": {"mime": "application/javascript"}, "content": b64
            }])
            .to_string()
        }
        Resources::Bundled => {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../filter-engine/resources");
            let read = |n: &str| {
                let p = dir.join(n);
                std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
            };
            // The uBO library plus AdGuard's `ag:` function resources, as the service loads them.
            let ag: filter_engine::AdguardSnapshot =
                serde_json::from_str(&read("adguard-scriptlets.json")).expect("adguard snapshot");
            let lib = filter_engine::merge_resources_json(
                &read("ubo-resources.json"),
                &serde_json::to_string(&ag.resources).unwrap(),
            )
            .expect("merge resources");
            // Plus uBO's `$redirect` resources: the text ones (`nofab`, `noeval`, ...) are
            // scriptlets as well.
            filter_engine::merge_resources_json(&lib, &read("ubo-redirects.json"))
                .expect("merge redirect resources")
        }
    }
}

impl Session {
    /// Start in explicit-proxy mode with `rules`. `None` (after printing why) when there is no
    /// browser, unless `ARGUS_REQUIRE_BROWSER=1`, which panics instead.
    pub async fn start(rules: &[&str]) -> Option<Session> {
        Self::start_mode(EntryMode::Explicit, rules).await
    }

    pub async fn start_mode(mode: EntryMode, rules: &[&str]) -> Option<Session> {
        Self::start_full(mode, rules, Resources::Minimal).await
    }

    pub async fn start_full(
        mode: EntryMode,
        rules: &[&str],
        resources: Resources,
    ) -> Option<Session> {
        Self::start_args(mode, rules, resources, &[]).await
    }

    /// As [`Self::start_full`], with extra Chromium switches (e.g. `--ignore-certificate-errors`,
    /// which service workers need: they refuse a page whose certificate chain was only accepted
    /// by the SPKI list).
    pub async fn start_args(
        mode: EntryMode,
        rules: &[&str],
        resources: Resources,
        extra: &[&str],
    ) -> Option<Session> {
        let Some(bin) = find_browser() else {
            let msg = "no Chromium found (set ARGUS_BROWSER=/path/to/chrome)";
            if common::env::var("REQUIRE_BROWSER").is_some_and(|v| v == "1") {
                panic!("ARGUS_REQUIRE_BROWSER=1 but {msg}");
            }
            eprintln!("SKIPPED: {msg}");
            return None;
        };
        let origin = TestOrigin::start().await;
        let proxy = TestProxy::start(mode, &origin, rules)
            .await
            .expect("start proxy");
        proxy
            .engine
            .set_resources_from_json(&resources_json(resources))
            .expect("load scriptlet resources");
        let (ca_hash, ca_cn) = ca_spki(&proxy.ca_pem);
        // Chromium matches the SPKI list against the chain the server sends, and the proxy sends
        // only the leaf; so pin the CA plus the (cached) leaf of every hostname the tests use.
        let mut spki = vec![ca_hash];
        let mitm = proxy.mitm.as_ref().expect("MITM enabled");
        for h in HOSTS {
            let cert = mitm.get_certificate(h).await.expect("leaf cert");
            spki.push(leaf_spki(cert.cert.as_ref()));
        }
        let spki = spki.join(",");
        let profile = tempfile::tempdir().expect("profile dir");

        let mut args: Vec<String> = [
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-sync",
            "--disable-dev-shm-usage",
            "--disable-component-update",
            "--disable-features=Translate,HttpsUpgrades,OptimizationHints",
            "--password-store=basic",
            "--use-mock-keychain",
            "--mute-audio",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        args.push(format!("--ignore-certificate-errors-spki-list={spki}"));
        args.extend(extra.iter().map(|a| a.to_string()));
        if let Some(p) = common::env::var("BROWSER_NETLOG") {
            args.push(format!("--log-net-log={p}"));
        }
        match mode {
            EntryMode::Explicit => args.push(format!("--proxy-server=http://{}", proxy.addr)),
            // No proxy: every hostname resolves to loopback and the page URL carries the
            // transparent listener's port (see `Session::url`).
            EntryMode::Transparent => {
                args.push("--no-proxy-server".into());
                args.push("--host-resolver-rules=MAP *.test 127.0.0.1".into());
            }
        }
        let mut cfg = BrowserConfig::builder()
            .chrome_executable(&bin)
            .user_data_dir(profile.path())
            .new_headless_mode()
            .no_sandbox()
            .disable_default_args()
            // The default would call Security.setIgnoreCertificateErrors: certificates are under test.
            .respect_https_errors()
            .launch_timeout(Duration::from_secs(60))
            .request_timeout(Duration::from_secs(30))
            .args(args.iter().map(|a| a.trim_start_matches("--").to_string()));
        cfg = cfg.window_size(1000, 800);
        let (browser, mut handler) = Browser::launch(cfg.build().expect("browser config"))
            .await
            .unwrap_or_else(|e| panic!("launch {}: {e}", bin.display()));
        let handler = tokio::spawn(async move { while handler.next().await.is_some() {} });
        let page = browser.new_page("about:blank").await.expect("new page");

        let events: Arc<parking_lot_lite::Mutex<Events>> = Arc::default();
        page.execute(NetworkEnable::default()).await.expect("net");
        page.enable_log().await.expect("log");
        page.enable_runtime().await.expect("runtime");
        page.evaluate_on_new_document(INIT_JS).await.expect("init");

        let mut log = page.event_listener::<EventEntryAdded>().await.unwrap();
        let mut exc = page.event_listener::<EventExceptionThrown>().await.unwrap();
        let mut con = page
            .event_listener::<EventConsoleApiCalled>()
            .await
            .unwrap();
        let mut net = page
            .event_listener::<EventResponseReceived>()
            .await
            .unwrap();
        let ev = events.clone();
        tokio::spawn(async move {
            while let Some(e) = log.next().await {
                let en = &e.entry;
                if format!("{:?}", en.level).to_lowercase().contains("error") {
                    ev.lock().log_errors.push(format!(
                        "[{:?}] {} ({})",
                        en.source,
                        en.text,
                        en.url.clone().unwrap_or_default()
                    ));
                }
            }
        });
        let ev = events.clone();
        tokio::spawn(async move {
            while let Some(e) = exc.next().await {
                let d = &e.exception_details;
                let desc = d
                    .exception
                    .as_ref()
                    .and_then(|o| o.description.clone())
                    .unwrap_or_default();
                ev.lock().exceptions.push(format!("{} {desc}", d.text));
            }
        });
        let ev = events.clone();
        tokio::spawn(async move {
            while let Some(e) = con.next().await {
                if format!("{:?}", e.r#type).to_lowercase().contains("error") {
                    let text: Vec<String> = e
                        .args
                        .iter()
                        .map(|a| {
                            a.value
                                .as_ref()
                                .map(|v| v.to_string())
                                .or_else(|| a.description.clone())
                                .unwrap_or_default()
                        })
                        .collect();
                    ev.lock().console_errors.push(text.join(" "));
                }
            }
        });
        let ev = events.clone();
        tokio::spawn(async move {
            while let Some(e) = net.next().await {
                let r = &e.response;
                let sd = r.security_details.as_ref();
                ev.lock().responses.push(ResponseInfo {
                    url: r.url.clone(),
                    status: r.status,
                    protocol: r.protocol.clone().unwrap_or_default(),
                    issuer: sd.map(|s| s.issuer.clone()),
                    sans: sd.map(|s| s.san_list.clone()).unwrap_or_default(),
                    headers: serde_json::to_value(r.headers.inner()).unwrap_or_default(),
                });
            }
        });

        Some(Session {
            origin,
            proxy,
            mode,
            page,
            ca_cn,
            browser,
            handler,
            events,
            _profile: profile,
        })
    }

    /// Port a page URL must carry for this entry mode.
    pub fn port(&self) -> u16 {
        match self.proxy.transparent_addr {
            Some(a) if self.mode == EntryMode::Transparent => a.port(),
            _ => self.origin.https_port(),
        }
    }

    /// `https://host:port` as the browser must address `host`.
    pub fn base(&self, host: &str) -> String {
        format!("https://{host}:{}", self.port())
    }

    pub fn url(&self, host: &str, path: &str) -> String {
        format!("{}{path}", self.base(host))
    }

    /// `wss://host:port<path>`
    pub fn ws_url(&self, host: &str, path: &str) -> String {
        format!("wss://{host}:{}{path}", self.port())
    }

    /// The same origin response fetched directly (no proxy: loopback is never proxied).
    pub fn direct_url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.origin.http_port())
    }

    /// Navigate (waits for the load event).
    pub async fn goto(&self, url: &str) {
        self.page
            .goto(url)
            .await
            .unwrap_or_else(|e| panic!("goto {url}: {e}\n{}", self.dump()));
    }

    /// Let the browser use its HTTP cache (the automation default turns it off), for scenarios
    /// about revalidation.
    pub async fn enable_cache(&self) {
        use chromiumoxide::cdp::browser_protocol::network::SetCacheDisabledParams;
        self.page
            .execute(SetCacheDisabledParams::new(false))
            .await
            .expect("enable the HTTP cache");
    }

    /// Let service workers start. The automation driver attaches to every new target and holds it
    /// until it is resumed, which nobody does for a worker: its registration stays `Starting`
    /// for ever (measured with no proxy at all, straight to the origin's TLS port: the same
    /// stall). With the auto-attach off a registration through the proxy settles in ~100 ms.
    pub async fn allow_service_workers(&self) {
        use chromiumoxide::cdp::browser_protocol::target::SetAutoAttachParams;
        self.page
            .execute(SetAutoAttachParams::new(false, false))
            .await
            .expect("stop attaching to new targets");
    }

    /// Evaluate a JS expression (promises are awaited) and return its JSON value.
    pub async fn eval(&self, js: &str) -> serde_json::Value {
        let params = EvaluateParams::builder()
            .expression(js)
            .await_promise(true)
            .return_by_value(true)
            .build()
            .expect("eval params");
        match self.page.evaluate_expression(params).await {
            Ok(r) => r.value().cloned().unwrap_or(serde_json::Value::Null),
            Err(e) => panic!("eval `{js}`: {e}\n{}", self.dump()),
        }
    }

    /// As [`Self::eval`]; the name `FfSession::eval_any` shares, for scenarios whose page carries a
    /// policy that forbids `eval`.
    pub async fn eval_any(&self, js: &str) -> serde_json::Value {
        self.eval(js).await
    }

    /// A second tab in the same browser profile (same origin storage and BroadcastChannels).
    pub async fn new_tab(&self) -> Page {
        let p = self.browser.new_page("about:blank").await.expect("new tab");
        p.enable_runtime().await.expect("runtime");
        p.evaluate_on_new_document(INIT_JS).await.expect("init");
        p
    }

    /// A tab in a fresh browser context (own storage) whose traffic goes through `proxy_server`
    /// (`http://host:port`), e.g. a [`SourceRelay`] giving it its own device address. Explicit
    /// mode only.
    pub async fn new_context_tab(&self, proxy_server: &str) -> Page {
        use chromiumoxide::cdp::browser_protocol::target::{
            CreateBrowserContextParams, CreateTargetParams,
        };
        let ctx = self
            .browser
            .create_browser_context(
                CreateBrowserContextParams::builder()
                    .proxy_server(proxy_server)
                    .build(),
            )
            .await
            .expect("browser context");
        let p = self
            .browser
            .new_page(
                CreateTargetParams::builder()
                    .url("about:blank")
                    .browser_context_id(ctx)
                    .build()
                    .expect("target params"),
            )
            .await
            .expect("context tab");
        p.enable_runtime().await.expect("runtime");
        p.evaluate_on_new_document(INIT_JS).await.expect("init");
        p
    }

    /// Poll `js` until it is truthy (no fixed sleeps); panics with diagnostics on timeout.
    pub async fn wait_for(&self, what: &str, js: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let v = self.eval(js).await;
            if v.as_bool().unwrap_or(false) || v.as_i64().is_some_and(|n| n != 0) {
                return;
            }
            if Instant::now() > deadline {
                panic!(
                    "timed out waiting for {what}: `{js}` = {v}\n{}",
                    self.dump()
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn display(&self, selector: &str) -> String {
        self.eval(&format!(
            "(() => {{ const e = document.querySelector({selector:?}); \
             return e ? getComputedStyle(e).display : 'missing'; }})()"
        ))
        .await
        .as_str()
        .unwrap_or("?")
        .to_string()
    }

    /// CSP violations seen by the top document (and frames that forwarded theirs).
    pub async fn violations(&self) -> Vec<serde_json::Value> {
        self.eval("window.__viol || []")
            .await
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    pub fn responses(&self) -> Vec<ResponseInfo> {
        self.events.lock().responses.clone()
    }

    /// `/__adblock__/` resources the document fetched: (path, HTTP status).
    pub async fn internal_loads(&self) -> Vec<(String, i64)> {
        let v = self
            .eval(
                "performance.getEntriesByType('resource').filter(e => e.name.includes('/__adblock__/'))\
                 .map(e => [new URL(e.name).pathname, e.responseStatus])",
            )
            .await;
        v.as_array()
            .map(|a| {
                a.iter()
                    .map(|p| {
                        (
                            p[0].as_str().unwrap_or("").to_string(),
                            p[1].as_i64().unwrap_or(0),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Everything the browser reported that the proxy's own resources could have caused.
    pub fn problems_sync(&self, violations: &[serde_json::Value]) -> Vec<String> {
        let ev = self.events.lock();
        let violations: Vec<&serde_json::Value> = violations
            .iter()
            .filter(|v| {
                !v["uri"]
                    .as_str()
                    .is_some_and(|u| u.ends_with("/favicon.ico"))
            })
            .collect();
        let mut out: Vec<String> = violations
            .iter()
            .map(|v| format!("CSP violation: {v}"))
            .collect();
        for l in &ev.log_errors {
            let lower = l.to_lowercase();
            if lower.contains("content security policy")
                || lower.contains("trusted type")
                || lower.contains("__adblock__")
                || lower.contains("[security]")
            {
                out.push(format!("log: {l}"));
            }
        }
        for c in &ev.console_errors {
            if c.contains("__adblock__") || c.to_lowercase().contains("content security policy") {
                out.push(format!("console.error: {c}"));
            }
        }
        for x in &ev.exceptions {
            out.push(format!("uncaught exception: {x}"));
        }
        out
    }

    /// Fail on any CSP violation, security log entry, uncaught exception or console error that
    /// involves our injected resources.
    pub async fn assert_clean(&self) {
        let v = self.violations().await;
        let p = self.problems_sync(&v);
        assert!(
            p.is_empty(),
            "browser reported problems:\n{}\n{}",
            p.join("\n"),
            self.dump()
        );
    }

    /// Human-readable dump of everything recorded (for failure messages).
    pub fn dump(&self) -> String {
        let ev = self.events.lock();
        format!(
            "-- console errors: {:?}\n-- exceptions: {:?}\n-- log errors: {:?}\n-- origin saw: {:?}",
            ev.console_errors,
            ev.exceptions,
            ev.log_errors,
            self.origin
                .requests()
                .iter()
                .map(|r| format!("{} {}{}", r.method, r.host, r.path_and_query))
                .collect::<Vec<_>>()
        )
    }

    /// Close the browser (also happens on drop, less tidily).
    pub async fn finish(mut self) {
        let _ = self.browser.close().await;
        let _ = self.browser.wait().await;
        self.handler.abort();
    }
}

/// Evaluate `js` on another page (promises are awaited).
pub async fn eval_on(page: &Page, js: &str) -> serde_json::Value {
    let params = EvaluateParams::builder()
        .expression(js)
        .await_promise(true)
        .return_by_value(true)
        .build()
        .expect("eval params");
    match page.evaluate_expression(params).await {
        Ok(r) => r.value().cloned().unwrap_or(serde_json::Value::Null),
        Err(e) => panic!("eval `{js}`: {e}"),
    }
}

/// Standard HTML page with a `.ad` element and a parse-time probe of `foo` and the ad's display.
pub const TEST_GIF: &[u8] = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\x21\xf9\x04\x01\x00\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b";

/// The same scenarios in Firefox: one origin + proxy + a headless Firefox driven over Marionette,
/// with the same method names as [`Session`] so a scenario body runs in either. The proxy is the
/// browser's explicit HTTP(S) proxy and its CA is trusted browser-wide. Page scripts run through
/// `window.wrappedJSObject.eval`, so they see the page's own objects, not Xray wrappers.
/// Console errors and CSP reports are not collected ([`Self::assert_clean`] checks nothing).
pub struct FfSession {
    pub origin: TestOrigin,
    pub proxy: TestProxy,
    m: tokio::sync::Mutex<marionette::Marionette>,
    child: tokio::process::Child,
    _profile: tempfile::TempDir,
}

fn find_firefox() -> Option<PathBuf> {
    if let Some(p) = common::env::var_os("FIREFOX") {
        return Some(PathBuf::from(p));
    }
    which("firefox")
}

impl FfSession {
    /// `None` (after printing why) when there is no Firefox, unless `ARGUS_REQUIRE_BROWSER=1`.
    pub async fn start(rules: &[&str]) -> Option<FfSession> {
        Self::start_full(rules, Resources::Minimal).await
    }

    /// As [`Self::start`], with the scriptlet/redirect library `resources` loaded.
    pub async fn start_full(rules: &[&str], resources: Resources) -> Option<FfSession> {
        let Some(bin) = find_firefox() else {
            let msg = "no Firefox found (set ARGUS_FIREFOX=/path/to/firefox)";
            if common::env::var("REQUIRE_BROWSER").is_some_and(|v| v == "1") {
                panic!("ARGUS_REQUIRE_BROWSER=1 but {msg}");
            }
            eprintln!("SKIPPED: {msg}");
            return None;
        };
        let origin = TestOrigin::start().await;
        let proxy = TestProxy::start(EntryMode::Explicit, &origin, rules)
            .await
            .expect("start proxy");
        proxy
            .engine
            .set_resources_from_json(&resources_json(resources))
            .expect("load scriptlet resources");
        let profile = tempfile::tempdir().expect("profile dir");
        let mport = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("free port")
            .port();
        let (host, port) = (proxy.addr.ip(), proxy.addr.port());
        let prefs = format!(
            "user_pref('marionette.port', {mport});\n\
             user_pref('network.proxy.type', 1);\n\
             user_pref('network.proxy.http', '{host}');\n\
             user_pref('network.proxy.http_port', {port});\n\
             user_pref('network.proxy.ssl', '{host}');\n\
             user_pref('network.proxy.ssl_port', {port});\n\
             user_pref('network.proxy.no_proxies_on', 'localhost, 127.0.0.1');\n\
             user_pref('app.update.enabled', false);\n\
             user_pref('browser.shell.checkDefaultBrowser', false);\n\
             user_pref('datareporting.policy.dataSubmissionEnabled', false);\n\
             user_pref('toolkit.telemetry.enabled', false);\n\
             user_pref('network.captive-portal-service.enabled', false);\n\
             user_pref('browser.privatebrowsing.autostart', false);\n\
             user_pref('security.mixed_content.block_active_content', false);\n"
        );
        std::fs::write(profile.path().join("user.js"), prefs).expect("user.js");
        let log = std::fs::File::create(profile.path().join("ff.log")).expect("log");
        let child = tokio::process::Command::new(&bin)
            .args(["-headless", "-marionette", "-no-remote", "-profile"])
            .arg(profile.path())
            .arg("about:blank")
            .env("MOZ_HEADLESS", "1")
            .env("MOZ_REMOTE_ALLOW_SYSTEM_ACCESS", "1")
            .stdout(std::process::Stdio::from(log.try_clone().expect("log")))
            .stderr(std::process::Stdio::from(log))
            .kill_on_drop(true)
            .spawn()
            .unwrap_or_else(|e| panic!("launch {}: {e}", bin.display()));
        let mut m = marionette::Marionette::connect(mport)
            .await
            .expect("marionette");
        m.trust_ca(&String::from_utf8_lossy(&proxy.ca_pem))
            .await
            .expect("trust the proxy CA");
        Some(FfSession {
            origin,
            proxy,
            m: tokio::sync::Mutex::new(m),
            child,
            _profile: profile,
        })
    }

    /// Firefox needs nothing for its workers (see `Session::allow_service_workers`).
    pub async fn allow_service_workers(&self) {}

    pub fn port(&self) -> u16 {
        self.origin.https_port()
    }
    pub fn base(&self, host: &str) -> String {
        format!("https://{host}:{}", self.port())
    }
    pub fn url(&self, host: &str, path: &str) -> String {
        format!("{}{path}", self.base(host))
    }
    /// The same origin response fetched directly (no proxy: loopback is never proxied).
    pub fn direct_url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.origin.http_port())
    }

    pub async fn goto(&self, url: &str) {
        self.m
            .lock()
            .await
            .navigate(url)
            .await
            .unwrap_or_else(|e| panic!("goto {url}: {e}"));
    }

    /// Evaluate a JS expression (promises are awaited) and return its JSON value.
    pub async fn eval(&self, js: &str) -> serde_json::Value {
        let body = "const w = window.wrappedJSObject; const v = await w.eval(args[0]); \
                    const s = w.JSON.stringify(v === undefined ? null : v); return s === undefined ? null : JSON.parse(s);";
        self.m
            .lock()
            .await
            .run(body, serde_json::json!([js]))
            .await
            .unwrap_or_else(|e| panic!("eval `{js}`: {e}"))
    }

    /// Evaluate `js` in Marionette's own sandbox, not in the page: a page policy that forbids
    /// `eval` (`script-src` without `unsafe-eval`) does not apply. The page is `window`, so write
    /// `window.navigator`, `window.caches`; its promises are awaited.
    pub async fn eval_any(&self, js: &str) -> serde_json::Value {
        let body =
            "const v = await eval(args[0]); const s = JSON.stringify(v === undefined ? null : v); \
                    return s === undefined ? null : JSON.parse(s);";
        self.m
            .lock()
            .await
            .run(body, serde_json::json!([js]))
            .await
            .unwrap_or_else(|e| panic!("eval_any `{js}`: {e}"))
    }

    /// Poll `js` until it is truthy; panics on timeout.
    pub async fn wait_for(&self, what: &str, js: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let v = self.eval(js).await;
            if v.as_bool().unwrap_or(false) || v.as_i64().is_some_and(|n| n != 0) {
                return;
            }
            if Instant::now() > deadline {
                panic!("timed out waiting for {what}: `{js}` = {v}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn display(&self, selector: &str) -> String {
        self.eval(&format!(
            "(() => {{ const e = document.querySelector({selector:?}); \
             return e ? getComputedStyle(e).display : 'missing'; }})()"
        ))
        .await
        .as_str()
        .unwrap_or("?")
        .to_string()
    }

    /// Nothing is collected in Firefox (see the type's docs): scenarios assert behaviour.
    pub async fn assert_clean(&self) {}

    pub async fn finish(mut self) {
        let _ = self.child.kill().await;
    }
}
