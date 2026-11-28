//! Test a URL: which rule decides a request.

use api_types::TestUrlResponse;
use leptos::prelude::*;

use crate::api::ApiClient;
use crate::components::Icon;

const TYPES: &[&str] = &[
    "other",
    "document",
    "sub_frame",
    "script",
    "image",
    "stylesheet",
    "font",
    "xhr",
    "media",
    "ping",
    "websocket",
];

/// "in <list>", linking to the list page filtered to the rule.
fn list_link(r: &TestUrlResponse, rule: Option<String>) -> Option<impl IntoView> {
    let id = r.list_id.clone()?;
    let name = r.list_name.clone().unwrap_or_else(|| id.clone());
    let q = rule
        .map(|m| {
            let m: String = m.chars().take(256).collect();
            format!("?q={}", String::from(js_sys::encode_uri_component(&m)))
        })
        .unwrap_or_default();
    Some(view! { " in "<a class="lnk" href=format!("/filters/{id}{q}")>{name}</a> })
}

fn url_no_page(page: &str) -> bool {
    page.trim().is_empty()
}

#[component]
pub fn TestUrlTab() -> impl IntoView {
    let url = RwSignal::new(String::new());
    let page = RwSignal::new(String::new());
    let kind = RwSignal::new("other".to_string());
    let result = RwSignal::new(Option::<TestUrlResponse>::None);
    let error = RwSignal::new(Option::<String>::None);
    let busy = RwSignal::new(false);

    let run = move || {
        let (u, k, p) = (
            url.get_untracked(),
            kind.get_untracked(),
            page.get_untracked(),
        );
        if u.trim().is_empty() {
            error.set(Some(
                "Enter a URL, for example https://example.com/ads.js".into(),
            ));
            return;
        }
        busy.set(true);
        error.set(None);
        wasm_bindgen_futures::spawn_local(async move {
            match ApiClient::new().test_url(u.trim(), &p, &k).await {
                Ok(r) => result.set(Some(r)),
                Err(e) => {
                    result.set(None);
                    error.set(Some(e.text()));
                }
            }
            busy.set(false);
        });
    };

    view! {
        <div class="card tk-card">
            <div class="tu-row">
                <div class="field grow">
                    <label for="tuUrl">"URL"</label>
                    <input id="tuUrl" class="input mono" placeholder="https://example.com/ads.js" spellcheck="false"
                        prop:value=move || url.get()
                        on:input=move |ev| url.set(event_target_value(&ev))
                        on:keydown=move |ev: web_sys::KeyboardEvent| if ev.key() == "Enter" { run() } />
                </div>
                <div class="field tu-page">
                    <label for="tuPage">"Loaded from page (optional)"</label>
                    <input id="tuPage" class="input mono" placeholder="https://news.example/" spellcheck="false"
                        prop:value=move || page.get()
                        on:input=move |ev| page.set(event_target_value(&ev))
                        on:keydown=move |ev: web_sys::KeyboardEvent| if ev.key() == "Enter" { run() } />
                </div>
                <div class="field">
                    <label for="tuType">"Type"</label>
                    <select id="tuType" class="select tu-type" prop:value=move || kind.get() on:change=move |ev| kind.set(event_target_value(&ev))>
                        {TYPES.iter().map(|t| view! { <option value=*t>{*t}</option> }).collect_view()}
                    </select>
                </div>
                <button type="button" class="btn primary" disabled=move || busy.get() on:click=move |_| run()>"Test"</button>
            </div>
            <div class="tu-out" aria-live="polite">
                {move || error.get().map(|e| view! { <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{e}</span></div> })}
                {move || match result.get() {
                    None if error.get().is_none() => view! { <div class="hint">"Enter a URL and press Test."</div> }.into_any(),
                    None => ().into_any(),
                    Some(r) if r.protection_off => view! {
                        <div class="banner warn" role="status"><Icon name="alert" />
                            <span class="bt"><b>"Protection is off."</b>" Nothing is blocked while it is off, so this URL is not blocked."</span></div>
                    }.into_any(),
                    Some(r) if r.blocked => view! {
                        <div class="banner err" role="alert"><Icon name="x" />
                            <span class="bt">
                                <b>"Blocked"</b>
                                {r.matched_rule.clone().map(|m| view! { " by "<code class="mono">{m}</code> })}
                                {list_link(&r, r.matched_rule.clone())}
                                {r.important.then(|| view! { <span class="dim">" \u{b7} important rule"</span> })}
                                {r.redirected.then(|| view! { <span class="dim">" \u{b7} redirected to a neutered resource"</span> })}
                            </span></div>
                    }.into_any(),
                    Some(r) => view! {
                        <div class="banner ok" role="status"><Icon name="check" />
                            <span class="bt">
                                <b>"Allowed"</b>
                                {match (r.exception_rule.clone(), r.matched_rule.clone()) {
                                    (Some(e), _) => view! { ". An exception matched: "<code class="mono">{e.clone()}</code>{list_link(&r, Some(e))} }.into_any(),
                                    (None, Some(m)) => view! { " by "<code class="mono">{m.clone()}</code>{list_link(&r, Some(m))} }.into_any(),
                                    (None, None) => view! { ". No rule matched this request." }.into_any(),
                                }}
                                {(url_no_page(&page.get_untracked()) && r.matched_rule.is_none() && r.exception_rule.is_none()).then(|| view! {
                                    <div class="dim">"Tested as loaded from its own site. Enter the page that loads it to test third-party rules."</div>
                                })}
                                {r.rewritten_url.clone().map(|m| view! { <div class="dim">"Rewritten to "<code class="mono">{m}</code></div> })}
                            </span></div>
                    }.into_any(),
                }}
            </div>
        </div>
    }
}
