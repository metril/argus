//! Shared pop-up / pop-under scenarios for the Chromium and Firefox extension suites. Each browser
//! implements `Drv` (open a tab, a trusted click, a typed-style navigation, the extension's API);
//! the cases and their expectations are the same.
#![allow(dead_code, async_fn_in_trait)]

use std::time::Duration;

use e2e::{MockResponse, TestOrigin};
use e2e_browser::argus::Argus;
use serde_json::{json, Value};

pub const GUARD_ID: &str = "argus-popup-guard";

struct Timed(&'static str, std::time::Instant);
impl Drop for Timed {
    fn drop(&mut self) {
        eprintln!("  {} took {:?}", self.0, self.1.elapsed());
    }
}

pub trait Drv {
    /// A new tab in the normal window on `url`.
    async fn open(&mut self, url: &str);
    /// A trusted click on `sel` in the tab whose URL contains `needle`.
    async fn click(&mut self, needle: &str, sel: &str);
    /// Evaluate a JS expression in the page of the tab whose URL contains `needle`; the result must be JSON.
    async fn page_eval(&mut self, needle: &str, expr: &str) -> Value;
    /// A real (trusted) mouse click at viewport point (`x`, `y`) of the tab whose URL contains `needle`.
    async fn click_at(&mut self, needle: &str, x: f64, y: f64);
    /// Whether the tab whose URL contains `needle` shows a document whose markup contains `text`.
    async fn page_has(&mut self, needle: &str, text: &str) -> bool;
    /// Whether `goto` produces a `typed` transition in this browser.
    fn can_type_a_url(&self) -> bool {
        true
    }
    /// Navigate the tab whose URL contains `needle` the way an address-bar load goes.
    async fn goto(&mut self, needle: &str, url: &str);
    /// Evaluate an async function body in the extension page. `api` is `chrome` / `browser`;
    /// wrap object arguments in `J(..)`. The result must be JSON.
    async fn ext_eval(&mut self, body: &str) -> Value;
    /// Reload the extension (its background script restarts and forgets everything in memory) and
    /// reopen the extension page for `ext_eval`. False when this browser cannot do that.
    async fn restart_extension(&mut self) -> bool {
        false
    }
    /// Open the extension's popup for the tab whose URL contains `needle` (Chromium: the real action
    /// popup; Firefox: `popup.html#tab=<id>` in a tab, which a driven browser cannot click open).
    async fn open_popup(&mut self, needle: &str);
    /// Evaluate a JS expression (it may be an async function call) in the open popup; the result must be JSON.
    async fn popup_eval(&mut self, expr: &str) -> Value;
    /// Close the popup the way the user does: its page goes away.
    async fn close_popup(&mut self);
    /// Let service workers start (Chromium: the automation driver otherwise holds every new
    /// target for ever, and a registration never settles).
    async fn allow_service_workers(&mut self) {}
}

pub fn routes(origin: &TestOrigin) {
    origin.route(
        "/pu",
        MockResponse::html(
            r#"<!doctype html><title>opener</title><button id=go>go</button>
<a id=lk target=_blank href="" >link</a> <a id=rl href="/redir">redirector</a>
<form id=fm method=get><input type=hidden name=c><button id=fs>submit</button></form>
<script>
const q = new URLSearchParams(location.search), m = q.get('m'), c = q.get('c'), P = location.port;
const pop = 'https://pop.test:' + P + '/pop?c=' + c + '#frag';
document.getElementById('lk').href = pop;
// a link through a redirector (302 to the ad): its handler opens the content in a new tab
document.getElementById('rl').onclick = () => { window.open('https://site-a.test:' + P + '/content?c=' + c); };
// a form whose GET submit goes to the ad while its handler opens the content in a new tab
const fm = document.getElementById('fm');
fm.action = 'https://ads.test:' + P + '/ad';
fm.elements.c.value = c;
fm.onsubmit = () => { window.open('https://site-a.test:' + P + '/content?c=' + c); };
// a custom element whose CLOSED shadow root holds the ad link (pop-under shape: the link opens
// the content in a new tab, and following it moves the opener to the ad)
if (m && m.startsWith('shadow')) {
  customElements.define('x-ad', class extends HTMLElement {
    constructor() {
      super();
      const r = this.attachShadow({ mode: 'closed' });
      const a = document.createElement('a');
      a.href = 'https://' + q.get('ad') + ':' + P + '/ad?c=' + c;
      a.textContent = 'ad';
      a.style.cssText = 'display:block;width:160px;height:50px;background:#ccc';
      a.onclick = () => { window.open('https://site-a.test:' + P + '/content?c=' + c); };
      r.appendChild(a);
    }
  });
  const h = document.createElement('x-ad');
  h.id = 'sh';
  h.style.cssText = 'display:block;width:160px;height:50px';
  document.body.appendChild(h);
}
document.getElementById('go').onclick = () => {
  if (m === 'popup') window.open(pop);
  if (m === 'blank') { const w = window.open('about:blank'); setTimeout(() => { w.location = pop; }, 100); }
  if (m === 'popunder' || m === 'popunder_idle' || m === 'shadow_under') {
    window.open('https://site-a.test:' + P + '/content?c=' + c);
    if (m === 'popunder' || m === 'shadow_under') location.href = 'https://' + q.get('ad') + ':' + P + '/ad?c=' + c;
  }
};
</script>"#,
        ),
    );
    origin.route(
        "/redir",
        MockResponse::new(302, "")
            .header("location", "/ad?c=popunder_clicked_redirector_link_kept"),
    );
    // the pop-up carries a link the user can click inside it
    origin.route(
        "/pop",
        MockResponse::html(
            r#"<!doctype html><title>pop</title><a id=nx href="">next</a>
<script>document.getElementById('nx').href = 'https://other.test:' + location.port + '/next' + location.search;</script>"#,
        ),
    );
    // a page with `<noscript>` content and a script that renames the title when it runs
    origin.route(
        "/ns",
        MockResponse::html(
            r#"<!doctype html><html><head><title>plain</title></head><body><noscript><p id="ns">NSMARK</p></noscript><script>document.title = 'ran';</script></body></html>"#,
        ),
    );
    // `no-scripting`: a page whose every kind of script reports to `/beacon` when it runs
    let beacon = origin.https_url("beacon.test", "/beacon");
    origin.route(
        "/beacon",
        MockResponse::ok("").header("content-type", "image/gif"),
    );
    let b = beacon.clone();
    origin.route_fn("/bs.js", move |req| {
        let q = req.path_and_query.split_once('?').map_or("", |(_, q)| q);
        MockResponse::ok(format!("new Image().src = '{b}?{q}';"))
            .header("content-type", "application/javascript")
            // the cached copy must be served from the browser's cache once the switch is on
            .header("cache-control", "max-age=3600")
    });
    let (b, o) = (beacon.clone(), origin.https_url("site-c.test", "/fr"));
    origin.route_fn("/nsx", move |req| {
        let c = req
            .path_and_query
            .split("c=")
            .nth(1)
            .and_then(|v| v.split('&').next())
            .unwrap_or("");
        let third = o.replace("site-c.test", "site-b.test").replace("/fr", "/bs.js");
        MockResponse::html(format!(
            r#"<!doctype html><html><head><meta name="referrer" content="no-referrer"><title>plain</title></head><body>
<div class="ad" id="padmark">ADMARK</div>
<noscript><p id="ns">NSMARK</p></noscript>
<script>new Image().src = '{b}?c={c}&k=inline';</script>
<script src="/bs.js?c={c}&k=first"></script>
<script src="/bs.js?c={c}&k=cached"></script>
<script src="{third}?c={c}&k=third"></script>
<img src="x:" onerror="new Image().src = '{b}?c={c}&k=handler'">
<iframe referrerpolicy="strict-origin-when-cross-origin" src="{o}?c={c}"></iframe>
</body></html>"#
        ))
    });
    let b = beacon;
    origin.route_fn("/fr", move |req| {
        let c = req
            .path_and_query
            .split("c=")
            .nth(1)
            .and_then(|v| v.split('&').next())
            .unwrap_or("")
            .to_string();
        MockResponse::html(format!(
            r#"<!doctype html><title>frame</title><body><script>new Image().src = '{b}?c={c}&k=frame';</script></body>"#
        ))
    });
    // `no-scripting` and a document the origin revalidates: a 200 with `frame-ancestors`, a 304
    // with other policy lines. Page script reports `k=inline`, a framing violation `k=fa`.
    let b = origin.https_url("beacon.test", "/beacon");
    origin.route_fn("/rv", move |req| {
        let c = req
            .path_and_query
            .split("c=")
            .nth(1)
            .and_then(|v| v.split('&').next())
            .unwrap_or("")
            .to_string();
        if req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))
        {
            MockResponse::new(304, "")
                .header("etag", "\"rv1\"")
                .header("content-security-policy", "default-src *")
        } else {
            MockResponse::html(format!(
                r#"<!doctype html><title>plain</title><body><div class="ad" id="padmark">ADMARK</div><script>new Image().src = '{b}?c={c}&k=inline';</script></body>"#
            ))
            .header("etag", "\"rv1\"")
            .header(
                "content-security-policy",
                &format!("frame-ancestors 'self'; report-uri {b}?c={c}&k=fa"),
            )
        }
    });
    let o = origin.https_url("site-a.test", "/rv");
    origin.route_fn("/rvf", move |req| {
        let c = req
            .path_and_query
            .split("c=")
            .nth(1)
            .and_then(|v| v.split('&').next())
            .unwrap_or("");
        MockResponse::html(format!(
            r#"<!doctype html><title>framer</title><iframe src="{o}?c={c}"></iframe>"#
        ))
    });
    // an app-shell: a service worker that serves the document it cached at install, whatever the
    // network says, and a page that records when it is controlled
    origin.route_fn("/app", |req| {
        let unreg = req.path_and_query.contains("unreg=1");
        let body = if unreg {
            "navigator.serviceWorker.getRegistrations().then(rs => Promise.all(rs.map(r => r.unregister()))).then(() => { document.documentElement.dataset.unreg = '1'; });"
        } else {
            "navigator.serviceWorker.register('/appsw.js?u=' + encodeURIComponent(location.href)).then(() => navigator.serviceWorker.ready).then(() => { const mark = () => { document.documentElement.dataset.sw = '1'; }; if (navigator.serviceWorker.controller) mark(); else navigator.serviceWorker.addEventListener('controllerchange', mark); }).catch((e) => { document.documentElement.dataset.swerr = String(e).replace(/\"/g, ''); });"
        };
        MockResponse::html(format!(
            "<!doctype html><title>plain</title><body><script>document.title = 'ran'; {body}</script></body>"
        ))
    });
    origin.route(
        "/appsw.js",
        MockResponse::ok(
            "const u = new URL(location.href).searchParams.get('u');\n\
             self.addEventListener('install', e => e.waitUntil(caches.open('shell').then(c => c.add(u)).then(() => self.skipWaiting())));\n\
             self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));\n\
             self.addEventListener('fetch', e => { if (e.request.mode === 'navigate' && e.request.url === u) e.respondWith(caches.match(u).then(r => r || fetch(e.request))); });",
        )
        .header("content-type", "application/javascript"),
    );
    for p in ["/content", "/ad", "/next"] {
        origin.route(
            p,
            MockResponse::html(format!("<!doctype html><title>{p}</title><body>{p}</body>")),
        );
    }
}

async fn until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    // (several browsers start at once on a loaded machine: the first waits take well over 20 s)
    for _ in 0..600 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Diagnostics for a timed-out case: the tabs and the TAB events.
pub async fn diag<D: Drv>(d: &mut D, argus: &Argus) -> String {
    let ext = d
        .ext_eval("const p = await api.permissions.getAll(); const r = await api.scripting.getRegisteredContentScripts(); const t = (await api.tabs.query(J({}))).find(t => (t.url||'').includes('/pu')); let ex = null; try { ex = await api.scripting.executeScript(J({ target: { tabId: t.id }, files: ['content-scripts/popup-guard.js'] })); } catch (e) { ex = String(e); } return { origins: p.origins, reg: r.map(x => x.id), ex };")
        .await;
    format!(
        "tabs {:?}; TAB events {:?}; ext {ext}",
        tabs(d).await,
        argus.tab_events().await.len()
    )
}

pub async fn tabs<D: Drv>(d: &mut D) -> Vec<String> {
    d.ext_eval("return (await api.tabs.query(J({}))).map(t => t.url || '');")
        .await
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

pub async fn has<D: Drv>(d: &mut D, needles: &[&str]) -> bool {
    tabs(d)
        .await
        .iter()
        .any(|u| needles.iter().all(|n| u.contains(n)))
}

/// Settings, then wait until the bridge is up, the proxy is active and the guard is registered.
pub async fn connect<D: Drv>(d: &mut D, argus: &Argus) {
    let t0 = std::time::Instant::now();
    let _g = Timed("connect", t0);
    d.ext_eval(&format!(
        "await api.storage.local.set(J({{ argusUrl: {:?}, token: {:?}, argusProxy: {{ enabled: true, stores: {{}} }}, granted: [] }})); return true;",
        argus.web_url(),
        argus.token
    ))
    .await;
    until("the bridge", async || {
        d.ext_eval(
            "return (await api.runtime.sendMessage(J({type:'bridge-status'}))).connected === true;",
        )
        .await
            == true
    })
    .await;
    until("the proxy", async || {
        d.ext_eval("return (await api.runtime.sendMessage(J({type:'proxy-get'}))).active === true;")
            .await
            == true
    })
    .await;
    until("the guard script", async || {
        d.ext_eval(&format!(
            "return (await api.scripting.getRegisteredContentScripts(J({{ids:['{GUARD_ID}']}}))).length === 1;"
        ))
        .await
            == true
    })
    .await;
}

async fn cleanup<D: Drv>(d: &mut D, tag: &str) {
    d.ext_eval(&format!(
        "for (const t of await api.tabs.query(J({{}}))) if ((t.url||'').includes('c={tag}')) await api.tabs.remove(t.id); return true;"
    ))
    .await;
}

/// Wait (up to 10 s) for the TAB event the extension's `popclosed` produces: the close happened.
async fn blocked_event_since(argus: &Argus, n0: usize) {
    for _ in 0..200 {
        if argus.tab_events().await.len() > n0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(1700)).await;
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Expect {
    PopupClosed,
    OpenerClosed,
    Kept,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Special {
    None,
    /// The guard script is unregistered while the opener loads.
    Unguarded,
    SiteOff,
    SettingOff,
    /// The opener navigates by an address-bar style load.
    Typed,
    /// The user clicks a `target=_blank` link.
    LinkClick,
    /// The user clicks a link whose navigation goes through a 302 to the ad.
    RedirectClick,
    /// The user submits a form whose GET action is the ad.
    FormSubmit,
    /// The user clicks a link inside a closed shadow root.
    ShadowClick,
    /// The user clicks a link inside the pop-up tab itself.
    ClickInPopup,
}

/// Which test of a browser runs a case (each test starts one browser and one Argus).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Group {
    /// A rule matches and the tab closes; the guard's lifecycle.
    Closes,
    /// A rule matches but the user's own action keeps the tab.
    User,
    /// Rules, exceptions and settings keep the tab.
    Rules,
    /// The per-site `no-popups` switch, and `no-scripting` showing `<noscript>` content.
    Switches,
}

impl Case {
    /// The case's rule matches, so the extension's local refusal is logged as an allowed TAB event.
    fn logs_kept(&self) -> bool {
        self.expect == Expect::Kept && self.group == Group::User
    }
}

pub struct Case {
    pub group: Group,
    pub name: &'static str,
    pub rules: &'static str,
    pub host: &'static str,
    pub mode: &'static str,
    pub ad: &'static str,
    pub expect: Expect,
    pub special: Special,
    /// The site `no-popups` is turned on for while the case runs (`""`: none).
    pub switch: &'static str,
}

const POPUP: &str = "||pop.test^$popup";
const UNDER3P: &str = "*$popunder,3p,domain=site-a.test";

pub fn cases(group: Group) -> Vec<Case> {
    let c = |name, rules, mode, ad, expect, special| Case {
        group: match (expect, special) {
            (
                Expect::Kept,
                Special::LinkClick
                | Special::RedirectClick
                | Special::FormSubmit
                | Special::ShadowClick
                | Special::ClickInPopup
                | Special::Unguarded
                | Special::Typed,
            ) => Group::User,
            (Expect::Kept, _) => Group::Rules,
            _ => Group::Closes,
        },
        name,
        rules,
        host: "site-a.test",
        mode,
        ad,
        expect,
        special,
        switch: "",
    };
    use Expect::*;
    use Special::*;
    // The switch cases: no rule at all, the switch is what decides.
    let sw = |name, mode, ad, expect, special, switch| Case {
        group: Group::Switches,
        rules: "",
        switch,
        ..c(name, "", mode, ad, expect, special)
    };
    vec![
        sw(
            "no_popups_closes_unruled_popup",
            "popup",
            "",
            PopupClosed,
            None,
            "site-a.test",
        ),
        sw(
            "no_popups_keeps_clicked_link",
            "link",
            "",
            Kept,
            LinkClick,
            "site-a.test",
        ),
        // the switch is on for the site the pop-under sends the opener to: pop-unders are not
        // its business, and the content tab is opened by `site-a.test`, which has none
        sw(
            "no_popups_leaves_popunder",
            "popunder",
            "ads.test",
            Kept,
            None,
            "ads.test",
        ),
        c("popup_closed", POPUP, "popup", "", PopupClosed, None),
        c(
            "popup_about_blank_then_navigate_closed",
            POPUP,
            "blank",
            "",
            PopupClosed,
            None,
        ),
        c(
            "popunder_closes_opener_keeps_content",
            UNDER3P,
            "popunder",
            "ads.test",
            OpenerClosed,
            None,
        ),
        c(
            "shadow_page_script_popunder_without_click_on_it_closes_opener",
            UNDER3P,
            "shadow_under",
            "ads.test",
            OpenerClosed,
            None,
        ),
        c(
            "popunder_same_site_without_3p_closes_opener",
            "*$popunder,domain=site-a.test",
            "popunder",
            "site-a.test",
            OpenerClosed,
            None,
        ),
        c(
            "popunder_same_site_with_3p_rule_kept",
            UNDER3P,
            "popunder",
            "site-a.test",
            Kept,
            None,
        ),
        c(
            "clicked_target_blank_link_not_closed",
            POPUP,
            "link",
            "",
            Kept,
            LinkClick,
        ),
        c(
            "unguarded_opener_popup_not_closed",
            POPUP,
            "popup",
            "",
            Kept,
            Unguarded,
        ),
        c(
            "site_switch_off_not_closed",
            POPUP,
            "popup",
            "",
            Kept,
            SiteOff,
        ),
        c(
            "exception_rule_not_closed",
            "||pop.test^$popup\n@@||pop.test^$popup",
            "popup",
            "",
            Kept,
            None,
        ),
        c(
            "user_exception_rule_not_closed",
            "*$popunder,3p,domain=site-a.test\n@@||ads.test^$popunder",
            "popunder",
            "ads.test",
            Kept,
            None,
        ),
        c(
            "popup_rule_does_not_close_popunder",
            "||ads.test^$popup",
            "popunder",
            "ads.test",
            Kept,
            None,
        ),
        c(
            "popunder_typed_navigation_kept",
            UNDER3P,
            "popunder_idle",
            "ads.test",
            Kept,
            Typed,
        ),
        c(
            "popunder_clicked_redirector_link_kept",
            "*$popunder,domain=site-a.test",
            "redirect",
            "",
            Kept,
            RedirectClick,
        ),
        c(
            "form_submit_counts",
            "*$popunder,domain=site-a.test",
            "form",
            "",
            Kept,
            FormSubmit,
        ),
        c(
            "closed_shadow_click_keeps_opener",
            UNDER3P,
            "shadow",
            "ads.test",
            Kept,
            ShadowClick,
        ),
        c(
            "click_inside_popup_keeps_it",
            "||other.test^$popup",
            "link",
            "",
            Kept,
            ClickInPopup,
        ),
        c(
            "setting_off_not_closed",
            POPUP,
            "popup",
            "",
            Kept,
            SettingOff,
        ),
    ]
    .into_iter()
    .filter(|k| k.group == group)
    .collect()
}

/// One case; panics with the case name on a failed expectation.
pub async fn run_case<D: Drv>(d: &mut D, argus: &Argus, origin: &TestOrigin, port: u16, k: &Case) {
    if k.special == Special::Typed && !d.can_type_a_url() {
        eprintln!(
            "CASE {} SKIPPED: this browser cannot drive a typed load",
            k.name
        );
        return;
    }
    eprintln!("CASE {}", k.name);
    let t0 = std::time::Instant::now();
    let tag = k.name;
    argus.set_custom_rules(k.rules).await;
    if k.special == Special::SettingOff {
        argus.set_close_popups(false).await;
    }
    if !k.switch.is_empty() {
        argus
            .admin(
                "PUT",
                &format!("/api/v1/my-rules/switches/site/{}/no-popups", k.switch),
                Some(json!({"on": true})),
            )
            .await;
    }
    if k.special == Special::SiteOff {
        argus
            .admin("PUT", "/api/v1/rules/site-exceptions/site-a.test", None)
            .await;
    }
    if k.special == Special::Unguarded {
        d.ext_eval(&format!(
            "await api.scripting.unregisterContentScripts(J({{ids:['{GUARD_ID}']}})); return true;"
        ))
        .await;
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    let url = origin.https_url(k.host, &format!("/pu?m={}&c={tag}&ad={}", k.mode, k.ad));
    let _ = port;
    d.open(&url).await;
    until("the opener to load", async || {
        has(d, &[&format!("c={tag}"), "/pu"]).await
    })
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await; // the guard says hello
    let sel = match k.special {
        Special::LinkClick | Special::ClickInPopup => "#lk",
        Special::RedirectClick => "#rl",
        Special::FormSubmit => "#fs",
        Special::ShadowClick => "#sh",
        _ => "#go",
    };
    if k.special == Special::Typed {
        d.ext_eval("globalThis.__nav = []; api.webNavigation.onCommitted.addListener(e => { if (e.frameId === 0) globalThis.__nav.push([e.url, e.transitionType, e.transitionQualifiers]); }); return true;").await;
    }
    let n0 = argus.tab_events().await.len();
    d.click(&format!("c={tag}"), sel).await;
    if k.special == Special::Typed {
        until("the content tab", async || {
            has(d, &["/content", &format!("c={tag}")]).await
        })
        .await;
        d.goto(
            &format!("/pu?m={}&c={tag}", k.mode),
            &origin.https_url("ads.test", &format!("/ad?c={tag}")),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let nav = d
            .ext_eval("return globalThis.__nav.filter(n => n[0].includes('/ad?')) ;")
            .await;
        eprintln!("TRANSITION of the address-bar style load ({tag}): {nav}");
    }
    if k.special == Special::ClickInPopup {
        until("the pop-up tab", async || {
            has(d, &["pop.test", &format!("c={tag}")]).await
        })
        .await;
        tokio::time::sleep(Duration::from_millis(800)).await; // its guard script is running
        d.click(&format!("/pop?c={tag}"), "#nx").await;
        until("the click inside the pop-up to navigate it", async || {
            has(d, &["/next?c=", tag]).await
        })
        .await;
        settle().await; // longer than the verdict timeout: a wrong close would have happened
    }
    if k.special == Special::LinkClick {
        // The user's link: the page itself is served, not the block page.
        until("the clicked link's own page", async || {
            d.page_has(&format!("/pop?c={tag}"), "<title>pop</title>")
                .await
        })
        .await;
    }
    let content = format!("c={tag}");
    match k.expect {
        Expect::PopupClosed => {
            until("the pop-up tab to close", async || {
                !has(d, &["pop.test", &content]).await
            })
            .await;
            assert!(
                has(d, &["/pu", &content]).await,
                "{tag}: the opener must stay"
            );
        }
        Expect::OpenerClosed => {
            until("the opener to close", async || {
                !has(d, &["/ad?", &content]).await && !has(d, &["/pu", &content]).await
            })
            .await;
            // (a tab that is still loading is listed without its address: wait until it shows it,
            // and it must then stay)
            until("the content tab to be listed", async || {
                has(d, &["/content", &content]).await
            })
            .await;
            assert!(
                has(d, &["/content", &content]).await,
                "{tag}: the content tab must stay"
            );
        }
        Expect::Kept => {
            // The proxy logs a refusal for a matched rule within milliseconds (`popclosed kept`):
            // wait for that signal. With no rule matched or the setting off nothing is ever sent, so
            // one short bounded wait (longer than the extension's own 1.5 s verdict timeout).
            if k.logs_kept() {
                for _ in 0..100 {
                    if argus.tab_events().await.len() > n0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            } else {
                tokio::time::sleep(Duration::from_millis(1700)).await;
            }
            match k.mode {
                "popunder" | "popunder_idle" | "redirect" | "form" | "shadow" => {
                    assert!(has(d, &["/content", &content]).await, "{tag}: content tab");
                    assert!(
                        has(d, &["/ad?", &content]).await,
                        "{tag}: the opener (now on the ad) must stay"
                    );
                }
                _ => assert!(
                    has(
                        d,
                        &[
                            if k.special == Special::ClickInPopup {
                                "other.test"
                            } else {
                                "pop.test"
                            },
                            &content
                        ]
                    )
                    .await,
                    "{tag}: the pop-up tab must stay"
                ),
            }
        }
    }
    // (popclosed follows the removal, so the event can lag it)
    let mut ev: Vec<Value> = vec![];
    // (the extension reports a kept or closed tab after the proxy's verdict: on a loaded machine that takes seconds)
    for _ in 0..400 {
        // (the log keeps no query string: the events of this case are the ones added since the click)
        let all = argus.tab_events().await;
        ev = all[..all.len().saturating_sub(n0)].to_vec();
        let want = match k.expect {
            Expect::Kept => k.logs_kept(),
            _ => true,
        };
        if !want || !ev.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    match k.expect {
        Expect::Kept => assert!(
            ev.iter().all(|e| e["action"] != "blocked"),
            "{tag}: no block event for a kept tab: {ev:?}"
        ),
        _ => {
            if !ev.iter().any(|e| e["action"] == "blocked") {
                let all = argus
                    .admin("GET", "/api/v1/logs/requests?limit=40", None)
                    .await;
                let lines: Vec<String> = all["entries"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|e| {
                        format!(
                            "{} {} {} {}",
                            e["method"], e["action"], e["request_type"], e["url"]
                        )
                    })
                    .collect();
                panic!("{tag}: a Blocked TAB event, got {ev:?}; log {lines:#?}");
            }
            let e = ev.iter().find(|e| e["action"] == "blocked").unwrap();
            assert!(e["rule"].is_string(), "{tag}: {e}");
            if !k.switch.is_empty() {
                assert_eq!(
                    e["rule"],
                    format!("no-popups: {} true", k.switch),
                    "{tag}: the switch is the reason"
                );
            }
            let u = e["url"].as_str().unwrap_or_default();
            assert!(
                !u.contains(['#', '?']),
                "{tag}: logged URL has no fragment or query: {u}"
            );
            assert_eq!(
                e["request_type"],
                if k.expect == Expect::OpenerClosed {
                    "popunder"
                } else {
                    "popup"
                },
                "{tag}"
            );
        }
    }
    if k.logs_kept() {
        assert!(
            ev.iter().any(|e| e["action"] == "allowed"),
            "{tag}: logged as kept (clicked): {ev:?}"
        );
    }
    // restore
    if !k.switch.is_empty() {
        argus
            .admin(
                "DELETE",
                &format!("/api/v1/my-rules/switches/site/{}/no-popups", k.switch),
                None,
            )
            .await;
    }
    if k.special == Special::SettingOff {
        argus.set_close_popups(true).await;
    }
    if k.special == Special::SiteOff {
        argus
            .admin("DELETE", "/api/v1/rules/site-exceptions/site-a.test", None)
            .await;
    }
    if k.special == Special::Unguarded {
        d.ext_eval(&format!("await api.scripting.registerContentScripts(J([{{ id: '{GUARD_ID}', js: ['content-scripts/popup-guard.js'], matches: ['http://*/*','https://*/*'], allFrames: true, runAt: 'document_start', persistAcrossSessions: true }}])); return true;")).await;
    }
    cleanup(d, tag).await;
    eprintln!("CASE {} took {:?}", k.name, t0.elapsed());
    let _ = json!(null);
}

/// An opener loaded before the extension connected is guarded by the injection at connect.
pub async fn already_open_tab_is_guarded<D: Drv>(
    d: &mut D,
    argus: &Argus,
    origin: &TestOrigin,
    early: &str,
) {
    eprintln!("CASE already_open_tab_is_guarded_after_connect");
    let t0 = std::time::Instant::now();
    argus.set_custom_rules(POPUP).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let n0 = argus.tab_events().await.len();
    d.click(&format!("c={early}"), "#go").await;
    blocked_event_since(argus, n0).await;
    assert!(
        !has(d, &["pop.test", &format!("c={early}")]).await,
        "the pop-up of the already-open tab must close: {}",
        diag(d, argus).await
    );
    assert!(has(d, &["/pu", &format!("c={early}")]).await);
    eprintln!("CASE already_open took {:?}", t0.elapsed());
    cleanup(d, early).await;
    let _ = origin;
}

/// The extension is signed out: no verdict can arrive, so the pop-up stays.
pub async fn bridge_down_not_closed<D: Drv>(d: &mut D, argus: &Argus, origin: &TestOrigin) {
    eprintln!("CASE bridge_down_not_closed");
    argus.set_custom_rules(POPUP).await;
    d.ext_eval("await api.runtime.sendMessage(J({type:'sign-out'})); return true;")
        .await;
    until("the bridge to be down", async || {
        d.ext_eval(
            "return (await api.runtime.sendMessage(J({type:'bridge-status'}))).connected !== true;",
        )
        .await
            == true
    })
    .await;
    let tag = "bridge_down_not_closed";
    d.open(&origin.https_url("site-a.test", &format!("/pu?m=popup&c={tag}&ad=")))
        .await;
    until("the opener to load", async || {
        has(d, &[&format!("c={tag}"), "/pu"]).await
    })
    .await;
    d.click(&format!("c={tag}"), "#go").await;
    until("the pop-up tab", async || {
        has(d, &["pop.test", &format!("c={tag}")]).await
    })
    .await;
    settle().await;
    assert!(
        has(d, &["pop.test", &format!("c={tag}")]).await,
        "{tag}: nothing closes without a verdict"
    );
}

/// The background restarted and forgot every tab: tabs that already run the guard are greeted
/// again on connect, with no navigation, and a pop-up is closed again.
pub async fn popup_closed_after_background_restart<D: Drv>(
    d: &mut D,
    argus: &Argus,
    origin: &TestOrigin,
) {
    let tag = "popup_closed_after_background_restart";
    eprintln!("CASE {tag}");
    let t0 = std::time::Instant::now();
    argus.set_custom_rules(POPUP).await;
    d.open(&origin.https_url("site-a.test", &format!("/pu?m=popup&c={tag}&ad=")))
        .await;
    until("the opener to load", async || {
        has(d, &[&format!("c={tag}"), "/pu"]).await
    })
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await; // the guard says hello
    if !d.restart_extension().await {
        eprintln!("CASE {tag} SKIPPED: this browser cannot restart the extension here");
        cleanup(d, tag).await;
        return;
    }
    connect(d, argus).await;
    tokio::time::sleep(Duration::from_millis(1500)).await; // injection and hello
    let n0 = argus.tab_events().await.len();
    d.click(&format!("c={tag}"), "#go").await;
    blocked_event_since(argus, n0).await;
    assert!(
        !has(d, &["pop.test", &format!("c={tag}")]).await,
        "the pop-up of the already-open tab must close after the background restarted: {}",
        diag(d, argus).await
    );
    assert!(has(d, &["/pu", &format!("c={tag}")]).await);
    cleanup(d, tag).await;
    eprintln!("CASE {tag} took {:?}", t0.elapsed());
}

/// `no-scripting` shows `<noscript>` content and the page's own script does not run; without the
/// switch the same page runs its script and keeps `<noscript>` hidden.
pub async fn noscript_content_revealed<D: Drv>(d: &mut D, argus: &Argus, origin: &TestOrigin) {
    let tag = "noscript_content_revealed";
    eprintln!("CASE {tag}");
    let t0 = std::time::Instant::now();
    let url = origin.https_url("site-a.test", &format!("/ns?c={tag}"));
    let shown = "<p id=\"ns\">NSMARK</p>";
    // control: scripts run, the noscript content stays text
    argus.set_custom_rules("").await;
    d.open(&url).await;
    until("the control page to run its script", async || {
        d.page_has(&format!("c={tag}"), "<title>ran</title>").await
    })
    .await;
    assert!(
        d.page_has(&format!("c={tag}"), "<noscript>").await,
        "{tag}: the noscript element stays while scripts run"
    );
    cleanup(d, tag).await;
    argus
        .admin(
            "PUT",
            "/api/v1/my-rules/switches/site/site-a.test/no-scripting",
            Some(json!({"on": true})),
        )
        .await;
    d.open(&url).await;
    until("the noscript content to show", async || {
        d.page_has(&format!("c={tag}"), shown).await
    })
    .await;
    assert!(
        !d.page_has(&format!("c={tag}"), "<noscript>").await,
        "{tag}: the noscript element is gone, its content is part of the page"
    );
    assert!(
        !d.page_has(&format!("c={tag}"), "<title>ran</title>").await,
        "{tag}: the page's script must not run"
    );
    argus
        .admin(
            "DELETE",
            "/api/v1/my-rules/switches/site/site-a.test/no-scripting",
            None,
        )
        .await;
    cleanup(d, tag).await;
    eprintln!("CASE {tag} took {:?}", t0.elapsed());
}

/// Which of the page's scripts reported in, by `k`.
fn ran(origin: &TestOrigin, tag: &str) -> Vec<String> {
    let mut v: Vec<String> = origin
        .requests_for("/beacon")
        .iter()
        .filter(|r| r.path_and_query.contains(&format!("c={tag}")))
        .filter_map(|r| r.path_and_query.split("k=").nth(1).map(str::to_string))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// `no-scripting` stops every kind of script of the page: inline code, event handlers, first-
/// and third-party files (the third-party one fetched with no `Referer`), a script of a frame
/// and a script the browser already has cached, while Argus's own procedural cosmetic rule
/// still hides its element and `<noscript>` content shows.
pub async fn no_scripting_stops_every_script<D: Drv>(
    d: &mut D,
    argus: &Argus,
    origin: &TestOrigin,
) {
    let tag = "no_scripting_stops_every_script";
    eprintln!("CASE {tag}");
    let t0 = std::time::Instant::now();
    let url = origin.https_url("site-a.test", &format!("/nsx?c={tag}"));
    // the procedural runtime hides a node with a rule in an adopted stylesheet (not in the markup)
    // keyed by random attributes it sets on the node: `id="padmark" a1b2...=""`
    let hidden = "id=\"padmark\" a";
    let all = ["cached", "first", "frame", "handler", "inline", "third"];
    argus
        .set_custom_rules("site-a.test##.ad:has-text(ADMARK)")
        .await;
    tokio::time::sleep(Duration::from_millis(2500)).await; // the profile rebuilds in the background
                                                           // control: everything runs, and the procedural rule hides the element
    d.open(&url).await;
    until("every script of the control page to run", async || {
        ran(origin, tag) == all
    })
    .await;
    until("the procedural rule to hide the element", async || {
        d.page_has(&format!("c={tag}"), hidden).await
    })
    .await;
    cleanup(d, tag).await;
    // on, and the page loaded again (the cached script is in the browser's cache now)
    argus
        .admin(
            "PUT",
            "/api/v1/my-rules/switches/site/site-a.test/no-scripting",
            Some(json!({"on": true})),
        )
        .await;
    let before = origin.requests_for("/beacon").len();
    d.open(&url).await;
    until("the noscript content to show", async || {
        d.page_has(&format!("c={tag}"), "<p id=\"ns\">NSMARK</p>")
            .await
    })
    .await;
    // Argus's own runtime still works under its policy
    until(
        "the procedural rule to still hide the element",
        async || d.page_has(&format!("c={tag}"), hidden).await,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await; // late scripts would be in by now
    let after = origin.requests_for("/beacon").len();
    assert_eq!(
        before,
        after,
        "{tag}: a script ran under no-scripting: {:?}",
        origin
            .requests_for("/beacon")
            .iter()
            .skip(before)
            .map(|r| r.path_and_query.clone())
            .collect::<Vec<_>>()
    );
    argus
        .admin(
            "DELETE",
            "/api/v1/my-rules/switches/site/site-a.test/no-scripting",
            None,
        )
        .await;
    argus.set_custom_rules("").await;
    cleanup(d, tag).await;
    eprintln!("CASE {tag} took {:?}", t0.elapsed());
}

/// Reports at `/beacon` of one case with `k`.
fn beacons(origin: &TestOrigin, tag: &str, k: &str) -> usize {
    origin
        .requests_for("/beacon")
        .iter()
        .filter(|r| {
            r.path_and_query.contains(&format!("c={tag}"))
                && r.path_and_query.contains(&format!("k={k}"))
        })
        .count()
}

/// A document under `no-scripting` is asked for whole on every load, never revalidated: Argus's
/// own script still runs on the reload, the page's does not, and the site's `frame-ancestors`
/// still refuses a cross-site frame.
pub async fn no_scripting_survives_a_reload<D: Drv>(d: &mut D, argus: &Argus, origin: &TestOrigin) {
    let tag = "no_scripting_survives_a_reload";
    eprintln!("CASE {tag}");
    let t0 = std::time::Instant::now();
    let url = origin.https_url("site-a.test", &format!("/rv?c={tag}"));
    let beacon = origin.https_url("beacon.test", "/beacon");
    argus
        .set_custom_rules(&format!(
            "site-a.test##.ad\nsite-a.test#%#new Image().src = '{beacon}?c={tag}&k=sl';"
        ))
        .await;
    tokio::time::sleep(Duration::from_millis(2500)).await; // the profile rebuilds in the background
    argus
        .admin(
            "PUT",
            "/api/v1/my-rules/switches/site/site-a.test/no-scripting",
            Some(json!({"on": true})),
        )
        .await;
    d.open(&url).await;
    until("Argus's script to run on the first load", async || {
        beacons(origin, tag, "sl") == 1
    })
    .await;
    cleanup(d, tag).await;
    // the reload: a shaped document is never stored, so it is asked for whole, not revalidated
    d.open(&url).await;
    until("Argus's script to run again after the reload", async || {
        beacons(origin, tag, "sl") == 2
    })
    .await;
    let reqs = origin.requests_for("/rv");
    assert_eq!(reqs.len(), 2, "{tag}: both loads reached the origin");
    assert!(
        reqs.iter().all(|r| !r
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("if-none-match"))),
        "{tag}: a shaped document must never be revalidated: {:?}",
        reqs.iter().map(|r| r.headers.clone()).collect::<Vec<_>>()
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        beacons(origin, tag, "inline"),
        0,
        "{tag}: the page's own script ran"
    );
    cleanup(d, tag).await;
    // the stored policy still keeps the page out of a foreign frame
    d.open(&origin.https_url("site-b.test", &format!("/rvf?c={tag}")))
        .await;
    until("the framing to be reported", async || {
        beacons(origin, tag, "fa") >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        beacons(origin, tag, "sl"),
        2,
        "{tag}: the framed page must not have loaded"
    );
    argus
        .admin(
            "DELETE",
            "/api/v1/my-rules/switches/site/site-a.test/no-scripting",
            None,
        )
        .await;
    argus.set_custom_rules("").await;
    cleanup(d, tag).await;
    eprintln!("CASE {tag} took {:?}", t0.elapsed());
}

/// Whether the popup answers `expr` with `true`.
async fn popup_until<D: Drv>(d: &mut D, what: &str, expr: &str) {
    until(what, async || d.popup_eval(expr).await == true).await;
}

fn switch_button(kind: &str) -> String {
    format!("document.querySelector('[data-testid=\"sw-{kind}\"] button[role=switch]')")
}

/// Open the popup for the tab of case `tag`, flip `no-scripting` in it and wait for the save.
async fn flip_in_popup<D: Drv>(d: &mut D, tag: &str) {
    flip_kind_in_popup(d, tag, "no-scripting").await;
}

/// Open the popup for the tab of case `tag`, flip the switch `kind` in it and wait for the save.
async fn flip_kind_in_popup<D: Drv>(d: &mut D, tag: &str, kind: &str) {
    let button = switch_button(kind);
    d.open_popup(&format!("c={tag}")).await;
    popup_until(
        d,
        "the popup's switches to load",
        &format!("!!{button} && !{button}.disabled"),
    )
    .await;
    d.popup_eval(&format!("({button}.click(), true)")).await;
    popup_until(
        d,
        "the switch to be saved",
        "!!document.querySelector('[data-testid=\"sw-saved\"]')",
    )
    .await;
}

fn docs_of(origin: &TestOrigin, path: &str, tag: &str) -> Vec<e2e::RecordedRequest> {
    origin
        .requests_for(path)
        .into_iter()
        .filter(|r| r.path_and_query.contains(&format!("c={tag}")))
        .collect()
}

/// A profile of its own, and a token pinned to it with the scopes the popup needs. The extension
/// signs in with it, so the browser's traffic is filtered with that profile (loopback is not a valid
/// device address). Returns the profile id, the token's id and secret, and the old token to restore.
async fn own_profile<D: Drv>(d: &mut D, argus: &Argus, name: &str) -> (String, String, String) {
    let p = argus
        .admin("POST", "/api/v1/profiles", Some(json!({"name": name})))
        .await["id"]
        .as_str()
        .expect("profile id")
        .to_string();
    tokio::time::sleep(Duration::from_millis(2500)).await; // the profile's engine is built in the background
    let t = argus
        .admin(
            "POST",
            "/api/v1/tokens",
            Some(json!({
                "name": name,
                "scopes": ["userscripts:bridge", "logs:read", "rules:site", "bypass:site"],
                "profiles": [p],
            })),
        )
        .await;
    let (id, secret) = (
        t["token"]["id"].as_str().expect("token id").to_string(),
        t["secret"].as_str().expect("secret").to_string(),
    );
    let old = d
        .ext_eval("return (await api.runtime.sendMessage(J({type:'bridge-status'}))).sid;")
        .await;
    // The browser caches the proxy credentials it was given and a closed channel's session lives
    // on for a grace period, so the old token must go (its sessions end now) for the browser to
    // be asked again, and answered with the new session.
    let current = d
        .ext_eval("return (await api.storage.local.get('token')).token;")
        .await;
    let cur_id = current
        .as_str()
        .and_then(|t| t.split('_').nth(1))
        .expect("the extension's token id")
        .to_string();
    argus
        .admin("DELETE", &format!("/api/v1/tokens/{cur_id}"), None)
        .await;
    d.ext_eval(&format!(
        "await api.storage.local.set(J({{ token: {secret:?} }})); return true;"
    ))
    .await;
    until(
        "the bridge to reconnect with the pinned token",
        async || {
            let s = d
                .ext_eval("return await api.runtime.sendMessage(J({type:'bridge-status'}));")
                .await;
            s["connected"] == true && s["sid"] != old
        },
    )
    .await;
    until("the proxy to be active again", async || {
        d.ext_eval("return (await api.runtime.sendMessage(J({type:'proxy-get'}))).active === true;")
            .await
            == true
    })
    .await;
    (p, id, secret)
}

/// Sign the extension in again with a plain bridge token, and drop the pinned token and the profile.
async fn leave_profile<D: Drv>(d: &mut D, argus: &Argus, profile: &str, token_id: &str) {
    let plain = argus
        .admin(
            "POST",
            "/api/v1/tokens",
            Some(json!({"name": "ext again", "scopes": ["userscripts:bridge", "logs:read"]})),
        )
        .await["secret"]
        .as_str()
        .expect("secret")
        .to_string();
    argus
        .admin("DELETE", &format!("/api/v1/tokens/{token_id}"), None)
        .await;
    d.ext_eval(&format!(
        "await api.storage.local.set(J({{ token: {plain:?} }})); return true;"
    ))
    .await;
    until("the bridge to be back", async || {
        d.ext_eval(
            "return (await api.runtime.sendMessage(J({type:'bridge-status'}))).connected === true;",
        )
        .await
            == true
    })
    .await;
    argus
        .admin("DELETE", &format!("/api/v1/profiles/{profile}"), None)
        .await;
}

async fn switch_on(argus: &Argus, profile: &str, host: &str) -> bool {
    argus
        .admin(
            "GET",
            &format!("/api/v1/my-rules/switches/site/{host}?profile={profile}"),
            None,
        )
        .await["switches"]
        .as_array()
        .and_then(|a| a.iter().find(|s| s["switch"] == "no-scripting"))
        .is_some_and(|s| s["on"] == true)
}

/// (The host is one no connection of the browser has used yet: a tunnel keeps the session it was opened
/// for, so after the sign-in with the pinned token only a new host is filtered with the pinned profile.)
/// The popup's switches, end to end: the device is on its own profile, the toggle writes that
/// profile (never the default one), nothing reloads while the popup is open, and closing it
/// reloads the page with `bypassCache` (the origin sees `Cache-Control: no-cache`, not the
/// `max-age=0` of a plain reload), after which the page's script no longer runs; flipping back
/// and closing runs it again.
pub async fn switch_from_popup<D: Drv>(d: &mut D, argus: &Argus, origin: &TestOrigin) {
    let tag = "switch_from_popup";
    eprintln!("CASE {tag}");
    let t0 = std::time::Instant::now();
    let url = origin.https_url("switch.test", &format!("/ns?c={tag}"));
    let (profile, token_id, _) = own_profile(d, argus, "Popup switches").await;
    d.open(&url).await;
    until("the page to run its script", async || {
        d.page_has(&format!("c={tag}"), "<title>ran</title>").await
    })
    .await;
    assert_eq!(docs_of(origin, "/ns", tag).len(), 1);
    // the device's profile is the pinned one because the browser's traffic is bound to the session
    // through the extension listener (not because the token is restricted)
    let who = d
        .ext_eval("return await api.runtime.sendMessage(J({type:'ext-profile'}));")
        .await;
    assert_eq!(
        (who["profile"].as_str(), who["how"].as_str()),
        (Some(profile.as_str()), Some("pinned")),
        "{tag}: {who}"
    );

    flip_in_popup(d, tag).await;
    let host = d
        .popup_eval("document.querySelector('[data-testid=\"switches\"] .lbl').textContent")
        .await;
    assert_eq!(host, "Switches for switch.test", "{tag}: the exact host");
    // written to the device's profile, not the default one
    assert!(
        switch_on(argus, &profile, "switch.test").await,
        "{tag}: the device's profile has the switch"
    );
    assert!(
        !switch_on(argus, "0", "switch.test").await,
        "{tag}: the default profile does not"
    );
    // nothing reloads while the popup is open
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        docs_of(origin, "/ns", tag).len(),
        1,
        "{tag}: the page waits for the popup to close"
    );
    d.close_popup().await;
    until("the reload after the popup closed", async || {
        docs_of(origin, "/ns", tag).len() == 2
    })
    .await;
    let reload = docs_of(origin, "/ns", tag).remove(1);
    let header = |n: &str| {
        reload
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default()
    };
    assert!(
        header("cache-control").contains("no-cache"),
        "{tag}: a cache-bypassing reload, not a plain one: {:?}",
        reload.headers
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !d.page_has(&format!("c={tag}"), "<title>ran</title>").await,
        "{tag}: the page's script must not run after the flip"
    );

    // and back again
    flip_in_popup(d, tag).await;
    assert!(!switch_on(argus, &profile, "switch.test").await);
    d.close_popup().await;
    until("the page's script to run again", async || {
        docs_of(origin, "/ns", tag).len() == 3
            && d.page_has(&format!("c={tag}"), "<title>ran</title>").await
    })
    .await;

    leave_profile(d, argus, &profile, &token_id).await;
    cleanup(d, tag).await;
    eprintln!("CASE {tag} took {:?}", t0.elapsed());
}

/// Design case (g): an app-shell service worker serves the cached, unshaped document. The flip
/// from the popup reloads with `bypassCache`, which skips the worker: the first load afterwards
/// already reaches Argus and is blocked (a plain reload would serve the cached copy again).
pub async fn switch_from_popup_past_a_service_worker<D: Drv>(
    d: &mut D,
    argus: &Argus,
    origin: &TestOrigin,
) {
    let tag = "switch_from_popup_sw";
    eprintln!("CASE {tag}");
    let t0 = std::time::Instant::now();
    let url = origin.https_url("shell.test", &format!("/app?c={tag}"));
    // a worker is only neutralised by the guard; this is the case where the user has it off
    argus.set_guard_service_workers(false).await;
    d.allow_service_workers().await;
    let (profile, token_id, _) = own_profile(d, argus, "Popup shell").await;
    d.open(&url).await;
    until("the page to be controlled by its worker", async || {
        d.page_has(&format!("c={tag}"), "data-sw=\"1\"").await
            || d.page_has(&format!("c={tag}"), "data-swerr").await
    })
    .await;
    assert!(
        !d.page_has(&format!("c={tag}"), "data-swerr").await,
        "{tag}: the worker did not register"
    );
    // (the worker's install fetched the document once more)
    until("the worker to have cached the document", async || {
        docs_of(origin, "/app", tag).len() >= 2
    })
    .await;
    let before = docs_of(origin, "/app", tag).len();

    flip_in_popup(d, tag).await;
    d.close_popup().await;
    until(
        "the reload to reach the origin past the worker",
        async || docs_of(origin, "/app", tag).len() > before,
    )
    .await;
    let reload = docs_of(origin, "/app", tag).pop().unwrap();
    assert!(
        reload
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("cache-control")
                && v.to_ascii_lowercase().contains("no-cache")),
        "{tag}: {:?}",
        reload.headers
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !d.page_has(&format!("c={tag}"), "<title>ran</title>").await,
        "{tag}: the first reload after the flip must already be blocked"
    );

    // leave nothing behind: the switch off, the worker unregistered
    argus
        .admin(
            "DELETE",
            &format!("/api/v1/my-rules/switches/site/shell.test/no-scripting?profile={profile}"),
            None,
        )
        .await;
    cleanup(d, tag).await;
    let off = origin.https_url("shell.test", &format!("/app?c={tag}_off&unreg=1"));
    d.open(&off).await;
    until("the worker to be unregistered", async || {
        d.page_has(&format!("c={tag}_off"), "data-unreg=\"1\"")
            .await
    })
    .await;
    cleanup(d, &format!("{tag}_off")).await;
    leave_profile(d, argus, &profile, &token_id).await;
    argus.set_guard_service_workers(true).await;
    eprintln!("CASE {tag} took {:?}", t0.elapsed());
}

use e2e_browser::media::{svg_of, wav_of, LM_PAGE};

const LM_OK: &str = "data-st=\"big=ok small=ok v=ok\"";
const LM_HELD: &str = "data-st=\"big=fail small=ok v=fail\"";

/// Wait for the page's reported state to contain `want`; on a timeout say what it showed instead.
/// Is Argus's overlay on top of the element `id` of the tab (its centre hits the overlay's host
/// element, which a closed shadow root retargets to), and where is the centre (viewport pixels)?
async fn lm_over<D: Drv>(d: &mut D, needle: &str, id: &str) -> Option<(bool, f64, f64)> {
    let r = d
        .page_eval(
            needle,
            &format!(
                "(() => {{ const e = document.getElementById({id:?}); if (!e) return null; const b = e.getBoundingClientRect(); const x = b.left + b.width / 2, y = b.top + b.height / 2; const h = document.elementFromPoint(x, y); return {{ over: !!h && h.localName === 'div' && (h.getAttribute('style') || '').includes('pointer-events'), x, y }}; }})()"
            ),
        )
        .await;
    Some((
        r.get("over")?.as_bool()?,
        r.get("x")?.as_f64()?,
        r.get("y")?.as_f64()?,
    ))
}

/// The element's centre once the tab answers (it may not, for a moment, while a popup closes).
async fn lm_centre<D: Drv>(d: &mut D, needle: &str, id: &str) -> (f64, f64) {
    for _ in 0..100 {
        if let Some((_, x, y)) = lm_over(d, needle, id).await {
            return (x, y);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no centre of `{id}` in the tab with `{needle}`");
}

/// A browser defers the media of a tab that is not in front (with several browsers running at
/// once the page of this one may not be): bring it forward, as `navigate` does.
async fn lm_front<D: Drv>(d: &mut D, needle: &str) {
    d.ext_eval(&format!(
        "const t = (await api.tabs.query(J({{}}))).find(t => (t.url||'').includes({needle:?})); if (t) {{ await api.tabs.update(t.id, J({{ active: true }})); try {{ await api.windows.update(t.windowId, J({{ focused: true }})); }} catch (e) {{}} }} return true;"
    ))
    .await;
}

async fn lm_wait<D: Drv>(d: &mut D, what: &str, needle: &str, want: &str) {
    lm_front(d, needle).await;
    for _ in 0..200 {
        if d.page_has(needle, want).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut seen = vec![];
    for a in ["ok", "fail"] {
        for b in ["ok", "fail"] {
            for c in ["ok", "fail"] {
                let t = format!("data-st=\"big={a} small={b} v={c}\"");
                if d.page_has(needle, &t).await {
                    seen.push(t);
                }
            }
        }
    }
    let raw = d
        .ext_eval(&format!(
            "const t = (await api.tabs.query(J({{}}))).find(t => (t.url||'').includes({needle:?})); if (!t) return 'no tab'; const r = await api.scripting.executeScript(J({{ target: {{ tabId: t.id }}, func: () => document.body ? document.body.getAttribute('data-st') + ' | ' + ''  : 'no body' }})); return r[0].result;"
        ))
        .await;
    panic!("timed out waiting for {what}: wanted {want}, the page shows {seen:?} / {raw}");
}

/// Navigate the tab whose URL contains `needle` to `url`, from the extension (a link-like load in both browsers).
async fn navigate<D: Drv>(d: &mut D, needle: &str, url: &str) {
    d.ext_eval(&format!(
        "const t = (await api.tabs.query(J({{}}))).find(t => (t.url||'').includes({needle:?})); await api.tabs.update(t.id, J({{ url: {url:?}, active: true }})); try {{ await api.windows.update(t.windowId, J({{ focused: true }})); }} catch (e) {{}} return true;"
    ))
    .await;
}

/// `no-large-media`, end to end in the real extension: turned on from the popup, large media is held
/// back after the reload (the small image loads), the page shows "Click to load" where it was, a click
/// loads that one element, "Load all on this page" loads the rest and stays on within the site, and
/// leaving the site takes it back.
pub async fn large_media_click_to_load<D: Drv>(d: &mut D, argus: &Argus, origin: &TestOrigin) {
    let tag = "large_media";
    eprintln!("CASE {tag}");
    let t0 = std::time::Instant::now();
    origin.route("/lm", MockResponse::html(LM_PAGE));
    origin.route(
        "/big.svg",
        MockResponse::ok(svg_of(100 * 1024))
            .header("content-type", "image/svg+xml")
            .header("cache-control", "no-store"),
    );
    origin.route(
        "/small.svg",
        MockResponse::ok(svg_of(10 * 1024))
            .header("content-type", "image/svg+xml")
            .header("cache-control", "no-store"),
    );
    origin.route(
        "/big.wav",
        MockResponse::ok(wav_of(100 * 1024))
            .header("content-type", "audio/wav")
            .header("cache-control", "no-store"),
    );
    origin.route(
        "/elsewhere",
        MockResponse::html("<!doctype html><title>elsewhere</title><body>elsewhere</body>"),
    );
    let page = |c: &str| origin.https_url("shop.test", &format!("/lm?c={c}"));
    let (profile, token_id, _) = own_profile(d, argus, "Large media").await;

    // the switch is off: everything loads
    d.open(&page(tag)).await;
    lm_wait(d, "everything to load", &format!("c={tag}"), LM_OK).await;

    // turned on in the popup: nothing changes until it closes, then the page reloads (bypassing the
    // cache) and the large image and the video are held back, the small image loads
    flip_kind_in_popup(d, tag, "no-large-media").await;
    d.close_popup().await;
    lm_wait(
        d,
        "the large media to be held back",
        &format!("c={tag}"),
        LM_HELD,
    )
    .await;
    // the buttons are in a closed shadow root: the page sees one host element on top of each failed element
    for id in ["big", "v"] {
        until("Click to load over the held-back element", async || {
            lm_over(d, &format!("c={tag}"), id)
                .await
                .is_some_and(|o| o.0)
        })
        .await;
    }
    // the popup says how many
    d.open_popup(&format!("c={tag}")).await;
    let mut shown = Value::Null;
    for _ in 0..100 {
        shown = d
            .popup_eval("document.querySelector('[data-testid=\"lm-count\"]')?.textContent ?? null")
            .await;
        if shown == "2 files held back on this page." {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(
        shown, "2 files held back on this page.",
        "the popup's count"
    );
    d.close_popup().await;

    // a click loads that element (a trusted click on its button), then the other
    lm_front(d, &format!("c={tag}")).await;
    let (x, y) = lm_centre(d, &format!("c={tag}"), "big").await;
    d.click_at(&format!("c={tag}"), x, y).await;
    lm_wait(
        d,
        "the clicked image to load",
        &format!("c={tag}"),
        "data-st=\"big=ok small=ok v=fail\"",
    )
    .await;
    lm_front(d, &format!("c={tag}")).await;
    let (x, y) = lm_centre(d, &format!("c={tag}"), "v").await;
    d.click_at(&format!("c={tag}"), x, y).await;
    lm_wait(d, "the video to load", &format!("c={tag}"), LM_OK).await;

    // (one click let the page through for 5 seconds: wait for the window to end)
    tokio::time::sleep(Duration::from_millis(5500)).await;
    // "Load all on this page": a new page of the same site is held back again; one press loads it all
    let tag2 = "large_media_all";
    navigate(d, &format!("c={tag}"), &page(tag2)).await;
    lm_wait(
        d,
        "the page to be held back again",
        &format!("c={tag2}"),
        LM_HELD,
    )
    .await;
    d.open_popup(&format!("c={tag2}")).await;
    popup_until(
        d,
        "Load all to be offered",
        "!!document.querySelector('[data-testid=\"lm-all\"]') && !document.querySelector('[data-testid=\"lm-all\"]').disabled",
    )
    .await;
    d.popup_eval("(document.querySelector('[data-testid=\"lm-all\"]').click(), true)")
        .await;
    popup_until(
        d,
        "Load all to be on",
        "document.querySelector('[data-testid=\"lm-all-on\"]')?.textContent === 'Large media loads on this page.'",
    )
    .await;
    d.close_popup().await;
    lm_wait(
        d,
        "every held-back element to load",
        &format!("c={tag2}"),
        LM_OK,
    )
    .await;
    // and it stays on for the site: another page of it loads everything at once
    let tag3 = "large_media_same_site";
    navigate(d, &format!("c={tag2}"), &page(tag3)).await;
    lm_wait(
        d,
        "the same site to load everything",
        &format!("c={tag3}"),
        LM_OK,
    )
    .await;

    // leaving the site takes it back
    navigate(
        d,
        &format!("c={tag3}"),
        &origin.https_url("other.test", &format!("/elsewhere?c={tag3}_away")),
    )
    .await;
    until("the other site", async || {
        d.page_has(&format!("c={tag3}_away"), "elsewhere").await
    })
    .await;
    let tag4 = "large_media_back";
    navigate(d, &format!("c={tag3}_away"), &page(tag4)).await;
    lm_wait(
        d,
        "large media to be held back again",
        &format!("c={tag4}"),
        LM_HELD,
    )
    .await;

    // leave nothing behind
    argus
        .admin(
            "DELETE",
            &format!("/api/v1/my-rules/switches/site/shop.test/no-large-media?profile={profile}"),
            None,
        )
        .await;
    cleanup(d, "large_media").await;
    leave_profile(d, argus, &profile, &token_id).await;
    eprintln!("CASE {tag} took {:?}", t0.elapsed());
}
