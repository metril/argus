//! Shared pop-up / pop-under scenarios for the Chromium and Firefox extension suites. Each browser
//! implements `Drv` (open a tab, a trusted click, a typed-style navigation, the extension's API);
//! the cases and their expectations are the same.
#![allow(dead_code, async_fn_in_trait)]

use std::time::Duration;

use e2e::{MockResponse, TestOrigin};
use e2e_browser::argus::Argus;
use serde_json::{json, Value};

pub const GUARD_ID: &str = "argus-popup-guard";

pub trait Drv {
    /// A new tab in the normal window on `url`.
    async fn open(&mut self, url: &str);
    /// A trusted click on `sel` in the tab whose URL contains `needle`.
    async fn click(&mut self, needle: &str, sel: &str);
    /// Whether `goto` produces a `typed` transition in this browser.
    fn can_type_a_url(&self) -> bool {
        true
    }
    /// Navigate the tab whose URL contains `needle` the way an address-bar load goes.
    async fn goto(&mut self, needle: &str, url: &str);
    /// Evaluate an async function body in the extension page. `api` is `chrome` / `browser`;
    /// wrap object arguments in `J(..)`. The result must be JSON.
    async fn ext_eval(&mut self, body: &str) -> Value;
}

pub fn routes(origin: &TestOrigin) {
    origin.route(
        "/pu",
        MockResponse::html(
            r#"<!doctype html><title>opener</title><button id=go>go</button>
<a id=lk target=_blank href="" >link</a>
<script>
const q = new URLSearchParams(location.search), m = q.get('m'), c = q.get('c'), P = location.port;
const pop = 'https://pop.test:' + P + '/pop?c=' + c;
document.getElementById('lk').href = pop;
document.getElementById('go').onclick = () => {
  if (m === 'popup') window.open(pop);
  if (m === 'blank') { const w = window.open('about:blank'); setTimeout(() => { w.location = pop; }, 100); }
  if (m === 'popunder' || m === 'popunder_idle') {
    window.open('https://site-a.test:' + P + '/content?c=' + c);
    if (m === 'popunder') location.href = 'https://' + q.get('ad') + ':' + P + '/ad?c=' + c;
  }
};
</script>"#,
        ),
    );
    for p in ["/content", "/ad", "/pop"] {
        origin.route(
            p,
            MockResponse::html(format!("<!doctype html><title>{p}</title><body>{p}</body>")),
        );
    }
}

async fn until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    for _ in 0..200 {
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
        .ext_eval(&format!("const p = await api.permissions.getAll(); const r = await api.scripting.getRegisteredContentScripts(); const t = (await api.tabs.query(J({{}}))).find(t => (t.url||'').includes('/pu')); let ex = null; try {{ ex = await api.scripting.executeScript(J({{ target: {{ tabId: t.id }}, files: ['content-scripts/popup-guard.js'] }})); }} catch (e) {{ ex = String(e); }} return {{ origins: p.origins, reg: r.map(x => x.id), ex }};"))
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

async fn settle() {
    tokio::time::sleep(Duration::from_millis(4000)).await;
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
}

pub struct Case {
    pub name: &'static str,
    pub rules: &'static str,
    pub host: &'static str,
    pub mode: &'static str,
    pub ad: &'static str,
    pub expect: Expect,
    pub special: Special,
}

const POPUP: &str = "||pop.test^$popup";
const UNDER3P: &str = "*$popunder,3p,domain=site-a.test";

pub fn cases() -> Vec<Case> {
    let c = |name, rules, mode, ad, expect, special| Case {
        name,
        rules,
        host: "site-a.test",
        mode,
        ad,
        expect,
        special,
    };
    use Expect::*;
    use Special::*;
    vec![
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
            "setting_off_not_closed",
            POPUP,
            "popup",
            "",
            Kept,
            SettingOff,
        ),
    ]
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
    let tag = k.name;
    argus.set_custom_rules(k.rules).await;
    if k.special == Special::SettingOff {
        argus.set_close_popups(false).await;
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
    let sel = if k.special == Special::LinkClick {
        "#lk"
    } else {
        "#go"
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
            assert!(
                has(d, &["/content", &content]).await,
                "{tag}: the content tab must stay"
            );
        }
        Expect::Kept => {
            // the tab it would close has to exist before and after the settle time
            settle().await;
            match k.mode {
                "popunder" | "popunder_idle" => {
                    assert!(has(d, &["/content", &content]).await, "{tag}: content tab");
                    assert!(
                        has(d, &["/ad?", &content]).await,
                        "{tag}: the opener (now on the ad) must stay"
                    );
                }
                _ => assert!(
                    has(d, &["pop.test", &content]).await,
                    "{tag}: the pop-up tab must stay"
                ),
            }
        }
    }
    // (popclosed follows the removal, so the event can lag it)
    let mut ev: Vec<Value> = vec![];
    for _ in 0..50 {
        // (the log keeps no query string: the events of this case are the ones added since the click)
        let all = argus.tab_events().await;
        ev = all[..all.len().saturating_sub(n0)].to_vec();
        let want = match k.expect {
            Expect::Kept => k.special == Special::LinkClick,
            _ => true,
        };
        if !want || !ev.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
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
    if k.special == Special::LinkClick {
        assert!(
            ev.iter().any(|e| e["action"] == "allowed"),
            "{tag}: logged as kept (clicked): {ev:?}"
        );
    }
    // restore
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
    argus.set_custom_rules(POPUP).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    d.click(&format!("c={early}"), "#go").await;
    for _ in 0..100 {
        if !has(d, &["pop.test", &format!("c={early}")]).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !has(d, &["pop.test", &format!("c={early}")]).await,
        "the pop-up of the already-open tab must close: {}",
        diag(d, argus).await
    );
    assert!(has(d, &["/pu", &format!("c={early}")]).await);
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
