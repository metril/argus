//! Traffic: bytes and speed per device and host, counted on the client-facing socket.

mod logic;

use std::collections::HashMap;

use leptos::prelude::*;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

use crate::api::traffic::{TrafficResponse, TrafficRowDto};
use crate::api::ApiClient;
use crate::components::spark::{sparkline, SparkSeries};
use crate::components::tabs::remember_url;
use crate::components::{ConfirmButton, Icon, Layout, Menu, MenuItem, Segmented, Tile};
use crate::state::{use_app_state, use_auth_state};
use logic::*;

const LIMIT: u32 = 200;
const OTHER_HOSTS_TIP: &str = "Smaller hosts merged to keep memory bounded.";

/// Drawing width for the sparkline: the card's inner width, so it is drawn 1:1 and stays
/// 168px tall (page padding 48, sparkline padding 32, border 2; sidebar 216 from 760px).
fn spark_width() -> f64 {
    let iw = web_sys::window()
        .and_then(|w| w.inner_width().ok())
        .and_then(|v| v.as_f64())
        .unwrap_or(1200.0);
    let main = if iw >= 760.0 { iw - 216.0 } else { iw };
    (main.min(1240.0) - 82.0).max(280.0)
}

/// Focus an element once the view has re-rendered (the one that had focus is gone).
fn focus_later(sel: &'static str) {
    gloo_timers::callback::Timeout::new(120, move || {
        if let Some(e) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.query_selector(sel).ok().flatten())
            .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = e.focus();
        }
    })
    .forget();
}

/// Put focus on the row button of `id` (after Back, the row that was drilled).
fn focus_row(id: String) {
    gloo_timers::callback::Timeout::new(150, move || {
        let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
            return;
        };
        let Ok(list) = doc.query_selector_all(".trp .rowbtn") else {
            return;
        };
        for i in 0..list.length() {
            if let Some(e) = list
                .item(i)
                .and_then(|n| n.dyn_into::<web_sys::HtmlElement>().ok())
            {
                if e.get_attribute("data-k").as_deref() == Some(id.as_str()) {
                    let _ = e.focus();
                    return;
                }
            }
        }
    })
    .forget();
}

/// Measure the chart's drawing width (its CSS pixels), so the viewBox is 1:1 and the axis
/// labels keep their 11px whatever the layout.
fn measure_spark(wrap: NodeRef<leptos::html::Div>, w: RwSignal<f64>) {
    gloo_timers::callback::Timeout::new(0, move || {
        let Some(el) = wrap.get_untracked() else {
            return;
        };
        let px = el
            .query_selector("svg")
            .ok()
            .flatten()
            .map(|s| s.client_width() as f64)
            .filter(|v| *v > 100.0)
            .unwrap_or_else(|| el.client_width() as f64 - 32.0 - 72.0);
        if px > 100.0 && w.try_get_untracked().is_some_and(|c| (c - px).abs() > 0.5) {
            let _ = w.try_set(px);
        }
    })
    .forget();
}

/// Is focus inside `card`? (Computed when asked: nothing to go stale when the focused
/// element is removed, which Firefox does not report with `focusout`.)
fn focus_in(card: NodeRef<leptos::html::Div>) -> bool {
    let Some(c) = card.get_untracked() else {
        return false;
    };
    web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.active_element())
        .is_some_and(|a| c.contains(Some(a.unchecked_ref::<web_sys::Node>())))
}

fn now_ms() -> u64 {
    js_sys::Date::now() as u64
}

fn clock(ms: f64) -> String {
    let d = js_sys::Date::new(&JsValue::from_f64(ms));
    format!(
        "{:02}:{:02}:{:02}",
        d.get_hours(),
        d.get_minutes(),
        d.get_seconds()
    )
}

fn parse_ms(ts: &str) -> Option<f64> {
    let v = js_sys::Date::parse(ts);
    (!v.is_nan()).then_some(v)
}

fn location_search() -> String {
    web_sys::window()
        .and_then(|w| w.location().search().ok())
        .unwrap_or_default()
}

/// Write the address: `push` makes a history entry (a drill-down), otherwise it replaces.
fn write_url(st: &UrlState, push: bool) {
    let Some(w) = web_sys::window() else { return };
    let url = st.to_url("/traffic");
    if let Ok(h) = w.history() {
        let _ = if push {
            h.push_state_with_url(&JsValue::NULL, "", Some(&url))
        } else {
            h.replace_state_with_url(&JsValue::NULL, "", Some(&url))
        };
        remember_url(&url);
    }
}

/// Rows keyed by id: values update in place, the order changes only when allowed.
#[derive(Clone, Copy)]
struct Rows {
    map: StoredValue<HashMap<String, RwSignal<TrafficRowDto>>>,
    order: RwSignal<Vec<String>>,
    last_resort: StoredValue<u64>,
}

impl Rows {
    fn new() -> Self {
        Self {
            map: StoredValue::new(HashMap::new()),
            order: RwSignal::new(Vec::new()),
            last_resort: StoredValue::new(0),
        }
    }

    fn clear(&self) {
        self.map.update_value(|m| m.clear());
        self.order.set(Vec::new());
        self.last_resort.set_value(0);
    }

    fn apply(&self, rows: &[TrafficRowDto], force: bool, interacting: bool) {
        let server: Vec<String> = rows.iter().map(row_key).collect();
        self.map.update_value(|m| {
            for r in rows {
                match m.get(&row_key(r)) {
                    Some(s) => s.set(r.clone()),
                    None => {
                        m.insert(row_key(r), RwSignal::new(r.clone()));
                    }
                }
            }
        });
        let now = now_ms();
        let resort = force || resort_due(now, self.last_resort.get_value(), interacting);
        let cur = self.order.get_untracked();
        let next = next_order(&cur, &server, resort);
        if resort {
            self.last_resort.set_value(now);
        }
        if next != cur {
            self.map.update_value(|m| m.retain(|k, _| next.contains(k)));
            self.order.set(next);
        }
    }

    fn get(&self, k: &str) -> Option<RwSignal<TrafficRowDto>> {
        self.map.with_value(|m| m.get(k).copied())
    }
}

fn row_key(r: &TrafficRowDto) -> String {
    match (&r.host, &r.device_id) {
        (Some(h), _) => h.clone(),
        (None, Some(d)) => d.clone(),
        _ => String::new(),
    }
}

fn kind_of(id: &str) -> &'static str {
    match id.get(..2) {
        Some("t:") => "Device token",
        Some("x:") => "Extension",
        _ => "Address",
    }
}

fn rate_cell(bytes_per_s: f64) -> impl IntoView {
    match rate_parts(bytes_per_s) {
        Some((v, u)) => view! { <span class="rv">{v}</span><span class="ru">{u}</span> }.into_any(),
        // The same two empty slots as a value, so the width is identical by construction.
        None => view! {
            <span class="idle">
                <span class="rv"></span>
                <span class="ru"></span>
                <i>"idle"</i>
            </span>
        }
        .into_any(),
    }
}

fn bytes_cell(n: u64) -> impl IntoView {
    let (v, u) = bytes_parts(n);
    view! { <span class="rv">{v}</span><span class="ru b">{u}</span> }
}

/// What the rows of both tables share.
#[derive(Clone, Copy)]
struct Cx {
    /// Server time of the last answer, for "12 s ago".
    at_ms: RwSignal<u64>,
    /// Largest download rate in view (bytes per second), for the bars.
    max_rate: RwSignal<f64>,
    /// Hosts of a device can be opened (needs `logs:read`).
    can_drill: bool,
    /// Per-host figures are in the answer.
    tops: RwSignal<bool>,
    drill: Callback<String>,
}

fn ago_cell(r: &TrafficRowDto, at_ms: u64) -> impl IntoView {
    match r.last_active.as_deref() {
        Some(ts) => {
            let secs = parse_ms(ts)
                .map(|ms| (at_ms as f64 - ms) as i64 / 1000)
                .unwrap_or(0);
            let abs = crate::utils::fmt_datetime(ts);
            view! { <span title=abs>{ago_text(secs)}</span> }.into_any()
        }
        None => view! { <span class="dim">"\u{2013}"</span> }.into_any(),
    }
}

fn bar(rate: f64, max: f64) -> impl IntoView {
    view! { <div class="bar" aria-hidden="true"><i style=format!("width:{:.1}%", bar_pct(rate, max))></i></div> }
}

#[component]
fn DeviceRow(row: RwSignal<TrafficRowDto>, cx: Cx) -> impl IntoView {
    let idle = move || row.with(|r| r.down_rate + r.up_rate) * 8.0 < 1000.0;
    let id = move || row.with(|r| r.device_id.clone().unwrap_or_default());
    let name = move || row.with(|r| device_label(r.device_name.as_deref(), &id()));
    let tops = move || {
        if !cx.tops.get() {
            return None;
        }
        let t = row.with(|r| {
            r.top_hosts
                .iter()
                .filter(|h| (h.down_rate + h.up_rate) * 8.0 >= 1000.0)
                .take(3)
                .map(|h| format!("{} {}", h.host, rate_text(h.down_rate + h.up_rate)))
                .collect::<Vec<_>>()
                .join(" \u{b7} ")
        });
        Some(t)
    };
    view! {
        <tr class=move || format!("trr{}{}", if idle() { " idle" } else { "" }, if cx.can_drill { " drill" } else { "" })
            on:click=move |_| if cx.can_drill { cx.drill.run(id()) }>
            <td class="c-name">
                <div class="nm">
                    {if cx.can_drill {
                        view! { <button type="button" class="rowbtn" data-k=id title=name>{name}</button> }.into_any()
                    } else {
                        view! { <b title=name>{name}</b> }.into_any()
                    }}
                    <small class="dim">{move || kind_of(&id())}</small>
                </div>
                {move || tops().map(|t| if t.is_empty() { view! { <div class="tops e">"\u{a0}"</div> }.into_any() } else { view! { <div class="tops">{t}</div> }.into_any() })}
            </td>
            <td class="num r c-down" data-label="Speed \u{2193}">
                <span class="rate">{move || row.with(|r| rate_cell(r.down_rate).into_any())}</span>
                {move || row.with(|r| bar(r.down_rate, cx.max_rate.get()))}
            </td>
            <td class="num r" data-label="Speed \u{2191}"><span class="rate">{move || row.with(|r| rate_cell(r.up_rate).into_any())}</span></td>
            <td class="num r c-dn" data-label="Downloaded / Uploaded">
                <span class="rate">{move || row.with(|r| bytes_cell(r.down))}</span>
                <span class="rate mu" aria-hidden="true"><span class="sl">"/"</span>{move || row.with(|r| bytes_cell(r.up))}</span>
            </td>
            <td class="num r c-up" data-label="Uploaded"><span class="rate">{move || row.with(|r| bytes_cell(r.up))}</span></td>
            <td class="num r" data-label="Connections">{move || row.with(|r| format!("{} / {}", r.connections_active, r.connections_total))}</td>
            <td class="num r c-ago" data-label="Last active">{move || row.with(|r| ago_cell(r, cx.at_ms.get()))}</td>
            <td class="r c-act">
                {cx.can_drill.then(|| view! { <div class="acts"><button type="button" class="btn sm" tabindex="-1" aria-hidden="true">"Hosts"</button></div> })}
            </td>
        </tr>
    }
}

fn handling_cell(r: &TrafficRowDto) -> impl IntoView {
    let h = &r.handling;
    let kind = handled(h.decrypted, h.tunnelled, h.plain);
    let tip = handling_tip(h.decrypted, h.tunnelled, h.plain, r.local_bytes);
    let class = match kind {
        Handled::Decrypted => "pill p-dec",
        Handled::Tunnelled => "pill p-pass",
        _ => "pill p-neutral",
    };
    view! { <span class=class title=tip>{kind.label()}</span> }
}

#[component]
fn HostRow(row: RwSignal<TrafficRowDto>, cx: Cx) -> impl IntoView {
    let host = move || row.with(|r| r.host.clone().unwrap_or_default());
    let special = move || {
        row.with(|r| {
            r.other
                || r.host.as_deref() == Some("(invalid)")
                || r.host.as_deref() == Some("(unknown)")
        })
    };
    let idle = move || row.with(|r| r.down_rate + r.up_rate) * 8.0 < 1000.0;
    view! {
        <tr class=move || format!("trr{}", if idle() { " idle" } else { "" })>
            <td class="c-name">
                <span class=move || if special() { "mono hostname dim2 it" } else { "mono hostname" }
                    title=move || if row.with(|r| r.other) { OTHER_HOSTS_TIP.to_string() } else { host() }>{host}</span>
            </td>
            <td class="num r c-down" data-label="Speed \u{2193}">
                <span class="rate">{move || row.with(|r| rate_cell(r.down_rate).into_any())}</span>
                {move || row.with(|r| bar(r.down_rate, cx.max_rate.get()))}
            </td>
            <td class="num r" data-label="Speed \u{2191}"><span class="rate">{move || row.with(|r| rate_cell(r.up_rate).into_any())}</span></td>
            <td class="num r c-dn" data-label="Downloaded / Uploaded">
                <span class="rate">{move || row.with(|r| bytes_cell(r.down))}</span>
                <span class="rate mu" aria-hidden="true"><span class="sl">"/"</span>{move || row.with(|r| bytes_cell(r.up))}</span>
            </td>
            <td class="num r c-up" data-label="Uploaded"><span class="rate">{move || row.with(|r| bytes_cell(r.up))}</span></td>
            <td class="c-hand" data-label="Handling">{move || row.with(handling_cell)}</td>
            <td class="num r" data-label="Connections">{move || row.with(|r| format!("{} / {}", r.connections_active, r.connections_total))}</td>
            <td class="num r c-ago" data-label="Last active">{move || row.with(|r| ago_cell(r, cx.at_ms.get()))}</td>
        </tr>
    }
}

fn skeleton(cols: usize) -> impl IntoView {
    (0..5)
        .map(|_| {
            view! {
                <tr class="trr trsk" aria-hidden="true">
                    {(0..cols).map(|i| view! { <td class=if i < 3 { "sk1" } else { "" }><span class="sk"></span></td> }).collect_view()}
                </tr>
            }
        })
        .collect_view()
}

#[component]
pub fn TrafficPage() -> impl IntoView {
    let user = use_auth_state().user;
    let has = move |s: &'static str| {
        user.get()
            .map(|u| u.scopes.iter().any(|x| x.as_str() == s))
            .unwrap_or(false)
    };
    let stats_ok = Signal::derive(move || has("stats:read"));
    view! {
        <Layout class="tkp trp">
            <Show
                when=move || stats_ok.get()
                fallback=|| view! {
                    <div class="ph"><div class="t"><h1>"Traffic"</h1></div></div>
                    <div class="banner warn" role="alert"><div class="bt">"You do not have access to traffic statistics."</div></div>
                }
            >
                <TrafficBody />
            </Show>
        </Layout>
    }
}

#[component]
fn TrafficBody() -> impl IntoView {
    let app = use_app_state();
    let user = use_auth_state().user;
    let logs_ok = Memo::new(move |_| {
        user.get()
            .map(|u| u.scopes.iter().any(|x| x.as_str() == "logs:read"))
            .unwrap_or(false)
    });
    let reset_ok = Memo::new(move |_| {
        user.get()
            .map(|u| u.scopes.iter().any(|x| x.as_str() == "stats:reset"))
            .unwrap_or(false)
    });

    let mut initial = UrlState::parse(&location_search());
    if initial.view == Mode::Hosts && !logs_ok.get_untracked() {
        initial = UrlState::default();
    }
    let st = RwSignal::new(initial);
    let paused = RwSignal::new(false);
    let paused_at = RwSignal::new(String::new());
    let loaded = RwSignal::new(false);
    let hosts_loaded = RwSignal::new(false);
    let error = RwSignal::new(None::<String>);
    let reconnecting = RwSignal::new(false);
    let announce = RwSignal::new(String::new());
    let wrap: NodeRef<leptos::html::Div> = NodeRef::new();
    let interval = RwSignal::new(1000u64);
    let at_ms = RwSignal::new(0u64);
    let since_ms = RwSignal::new(0u64);
    let hosts_visible = RwSignal::new(true);
    let totals = RwSignal::new((0u64, 0u64, 0.0f64, 0.0f64));
    let active = RwSignal::new((0usize, 0u64));
    let max_dev = RwSignal::new(0.0f64);
    let max_host = RwSignal::new(0.0f64);
    let history = RwSignal::new(History::default());
    let hover = RwSignal::new(false);
    let card: NodeRef<leptos::html::Div> = NodeRef::new();
    let spark_w = RwSignal::new(spark_width() - 72.0);
    let dev = Rows::new();
    let hosts = Rows::new();
    let tops = RwSignal::new(true);
    let generation = StoredValue::new(0u32);
    let inflight = StoredValue::new(0u32);
    let pending = StoredValue::new(0u8); // 1 sorted, 2 drilled
    let alive = StoredValue::new(true);

    let set_state = move |new: UrlState, push: bool| {
        if st.get_untracked() == new {
            return;
        }
        write_url(&new, push);
        st.set(new);
    };

    // One poll: devices always (tiles, names, menu); hosts too in the hosts view.
    let app_f = app.clone();
    let fetch = Callback::new(move |force: bool| {
        if !force && inflight.get_value() > 0 {
            return;
        }
        let cur = st.get_untracked();
        let g = generation.get_value().wrapping_add(1);
        generation.set_value(g);
        inflight.update_value(|n| *n += 1);
        let app = app_f.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let c = ApiClient::new();
            let sort = cur.sort.as_str();
            let d = c.get_traffic("device", None, sort, LIMIT).await;
            let h = if cur.view == Mode::Hosts {
                Some(
                    c.get_traffic("host", cur.device.as_deref(), sort, LIMIT)
                        .await,
                )
            } else {
                None
            };
            inflight.try_update_value(|n| *n = n.saturating_sub(1));
            if !alive.try_get_value().unwrap_or(false) || generation.try_get_value() != Some(g) {
                return;
            }
            let interacting = hover.get_untracked() || focus_in(card);
            match d {
                Ok(r) => {
                    error.set(None);
                    reconnecting.set(false);
                    apply_devices(
                        &r,
                        force,
                        interacting,
                        dev,
                        at_ms,
                        since_ms,
                        interval,
                        hosts_visible,
                        tops,
                        totals,
                        active,
                        max_dev,
                        history,
                        cur.device.as_deref(),
                    );
                    loaded.set(true);
                }
                Err(e) => {
                    if loaded.get_untracked() {
                        reconnecting.set(true);
                    } else {
                        error.set(Some(error_text(&e.text())));
                    }
                    return;
                }
            }
            match h {
                Some(Ok(r)) => {
                    apply_rows(&r, force, interacting, hosts, max_host);
                    hosts_loaded.set(true);
                    let kind = pending.get_value();
                    if kind != 0 {
                        pending.set_value(0);
                        let n = r.rows.len();
                        announce.set(if kind == 2 {
                            let who = cur
                                .device
                                .as_deref()
                                .and_then(|id| dev.get(id))
                                .map(|s| {
                                    s.with_untracked(|r| {
                                        device_label(
                                            r.device_name.as_deref(),
                                            cur.device.as_deref().unwrap_or_default(),
                                        )
                                    })
                                })
                                .unwrap_or_else(|| "all devices".to_string());
                            format!("Showing {n} hosts of {who}")
                        } else {
                            format!("Sorted by {}", sort_name(cur.sort))
                        });
                    }
                }
                Some(Err(e)) => {
                    if e.code() == Some("insufficient_scope") {
                        app.error("Hosts need the logs:read permission.");
                        set_state(UrlState::default(), false);
                    } else if hosts_loaded.get_untracked() {
                        reconnecting.set(true);
                    } else {
                        error.set(Some(error_text(&e.text())));
                    }
                }
                None => {
                    let kind = pending.get_value();
                    if kind == 1 {
                        pending.set_value(0);
                        announce.set(format!("Sorted by {}", sort_name(cur.sort)));
                    }
                }
            }
        });
    });

    // A change of view, device or sort starts over at once.
    let prev = StoredValue::new(None::<UrlState>);
    Effect::new(move |_| {
        let now = st.get();
        let before = prev.get_value();
        if before.as_ref() != Some(&now) {
            if before.as_ref().map(|b| (b.view, &b.device)) != Some((now.view, &now.device)) {
                hosts.clear();
                hosts_loaded.set(false);
                history.update(|h| h.clear());
                max_host.set(0.0);
            }
            if before.as_ref().is_some_and(|b| b.sort != now.sort) {
                dev.last_resort.set_value(0);
            }
            prev.set_value(Some(now));
            // One fetch also while paused, so a new view is not left on placeholders.
            fetch.run(true);
        }
    });

    // Poll while visible and not paused.
    wasm_bindgen_futures::spawn_local(async move {
        loop {
            gloo_timers::future::TimeoutFuture::new(poll_ms(interval.get_untracked())).await;
            if !alive.try_get_value().unwrap_or(false) {
                break;
            }
            let hidden = web_sys::window()
                .and_then(|w| w.document())
                .map(|d| d.hidden())
                .unwrap_or(false);
            if !hidden && !paused.get_untracked() {
                fetch.run(false);
            }
        }
    });

    // Back and Forward restore the state; coming back to the tab refreshes at once.
    let pop = StoredValue::new_local(None::<Closure<dyn FnMut()>>);
    let vis = StoredValue::new_local(None::<Closure<dyn FnMut()>>);
    if let Some(w) = web_sys::window() {
        let cb = Closure::<dyn FnMut()>::new(move || {
            let mut s = UrlState::parse(&location_search());
            if s.view == Mode::Hosts && !logs_ok.get_untracked() {
                s = UrlState::default();
            }
            let was = st.get_untracked();
            if was.view == Mode::Hosts && s.view == Mode::Devices {
                if let Some(id) = was.device {
                    focus_row(id);
                }
            }
            st.set(s);
        });
        let _ = w.add_event_listener_with_callback("popstate", cb.as_ref().unchecked_ref());
        pop.set_value(Some(cb));
        if let Some(doc) = w.document() {
            let cb = Closure::<dyn FnMut()>::new(move || {
                let hidden = web_sys::window()
                    .and_then(|w| w.document())
                    .map(|d| d.hidden())
                    .unwrap_or(true);
                if !hidden && !paused.get_untracked() {
                    fetch.run(false);
                }
            });
            let _ = doc
                .add_event_listener_with_callback("visibilitychange", cb.as_ref().unchecked_ref());
            vis.set_value(Some(cb));
        }
    }
    let rsz = StoredValue::new_local(None::<Closure<dyn FnMut()>>);
    if let Some(w) = web_sys::window() {
        let cb = Closure::<dyn FnMut()>::new(move || measure_spark(wrap, spark_w));
        let _ = w.add_event_listener_with_callback("resize", cb.as_ref().unchecked_ref());
        rsz.set_value(Some(cb));
    }
    on_cleanup(move || {
        alive.set_value(false);
        if let Some(w) = web_sys::window() {
            rsz.try_with_value(|cb| {
                if let Some(cb) = cb {
                    let _ = w
                        .remove_event_listener_with_callback("resize", cb.as_ref().unchecked_ref());
                }
            });
        }
        if let Some(w) = web_sys::window() {
            pop.try_with_value(|cb| {
                if let Some(cb) = cb {
                    let _ = w.remove_event_listener_with_callback(
                        "popstate",
                        cb.as_ref().unchecked_ref(),
                    );
                }
            });
            vis.try_with_value(|cb| {
                if let (Some(cb), Some(d)) = (cb, w.document()) {
                    let _ = d.remove_event_listener_with_callback(
                        "visibilitychange",
                        cb.as_ref().unchecked_ref(),
                    );
                }
            });
        }
    });

    let set_paused = move |p: bool| {
        if p {
            paused_at.set(clock(js_sys::Date::now()));
        }
        paused.set(p);
        if !p {
            fetch.run(false);
        }
    };

    let drill = Callback::new(move |id: String| {
        pending.set_value(2);
        let cur = st.get_untracked();
        set_state(
            UrlState {
                view: Mode::Hosts,
                device: Some(id),
                sort: cur.sort,
            },
            true,
        );
        focus_later(".trp .trtb .chip");
    });
    let cx_dev = Cx {
        at_ms,
        max_rate: max_dev,
        can_drill: logs_ok.get_untracked(),
        tops,
        drill,
    };
    let cx_host = Cx {
        max_rate: max_host,
        ..cx_dev
    };

    let on_view = Callback::new(move |v: String| {
        let cur = st.get_untracked();
        let view = if v == "hosts" && logs_ok.get_untracked() {
            Mode::Hosts
        } else {
            Mode::Devices
        };
        set_state(
            UrlState {
                view,
                device: None,
                sort: cur.sort,
            },
            false,
        );
    });
    let on_sort = Callback::new(move |v: String| {
        if let Some(s) = Sort::parse(&v) {
            let mut cur = st.get_untracked();
            if cur.sort != s {
                pending.set_value(1);
            }
            cur.sort = s;
            set_state(cur, false);
        }
    });
    let clear_device = move || {
        let cur = st.get_untracked();
        set_state(
            UrlState {
                device: None,
                ..cur
            },
            false,
        );
        focus_later(".trp .trtb .menu-wrap button");
    };
    let pick_device = move |id: String| {
        pending.set_value(2);
        let cur = st.get_untracked();
        set_state(
            UrlState {
                view: Mode::Hosts,
                device: Some(id),
                sort: cur.sort,
            },
            false,
        );
        focus_later(".trp .trtb .chip");
    };
    let device_name = move |id: &str| -> String {
        dev.get(id)
            .map(|s| s.with(|r| device_label(r.device_name.as_deref(), id)))
            .unwrap_or_else(|| device_label(None, id))
    };

    let on_reset = Callback::new(move |()| {
        let app = app.clone();
        wasm_bindgen_futures::spawn_local(async move {
            match ApiClient::new().reset_traffic().await {
                Ok(_) => {
                    app.success("Counters reset");
                    // The page may be gone by now: its signals and callbacks are disposed.
                    if !alive.try_get_value().unwrap_or(false) {
                        return;
                    }
                    announce.set("Counters reset".to_string());
                    history.update(|h| h.clear());
                    fetch.run(true);
                }
                Err(e) => app.error(format!("Could not reset counters: {}", e.text())),
            }
        });
    });

    let view_value = Signal::derive(move || {
        if st.get().view == Mode::Hosts {
            "hosts".to_string()
        } else {
            "devices".to_string()
        }
    });
    let sort_value = Signal::derive(move || st.get().sort.as_str().to_string());
    let is_hosts = Memo::new(move |_| st.get().view == Mode::Hosts);
    let device_sel = Memo::new(move |_| st.get().device);
    let still_loading = move || {
        error.get().is_none()
            && !(if is_hosts.get() {
                hosts_loaded.get()
            } else {
                loaded.get()
            })
    };
    let status = move || {
        if paused.get() {
            format!("Paused at {}", paused_at.get())
        } else if reconnecting.get() || error.get().is_some() {
            "Reconnecting".to_string()
        } else if still_loading() {
            "Loading".to_string()
        } else {
            "Live".to_string()
        }
    };
    let is_live =
        move || !paused.get() && !reconnecting.get() && error.get().is_none() && !still_loading();
    let dash = "\u{2013}".to_string();
    let dash2 = dash.clone();
    let dash3 = dash.clone();
    let dash4 = dash.clone();
    let dash5 = dash.clone();
    let n_text = move || {
        if loaded.get() {
            format!("{} open connections", active.get().1)
        } else {
            dash5.clone()
        }
    };
    let hint = move || {
        let base = if since_ms.get() > 0 {
            format!(
                "Counted since {}, when Argus started or the counters were last reset.",
                clock(since_ms.get() as f64)
            )
        } else {
            "Counted since Argus started or the counters were last reset.".to_string()
        };
        let tail = if loaded.get() && !hosts_visible.get() {
            " Per-host figures need the logs:read permission."
        } else {
            ""
        };
        format!("{base} Includes TLS and HTTP overhead, so expect a few percent more than the speed test shows.{tail}")
    };
    let idle_banner = move || {
        is_hosts.get()
            && loaded.get()
            && device_sel.get().is_some_and(|id| {
                dev.get(&id)
                    .map(|s| s.with(|r| (r.down_rate + r.up_rate) * 8.0 < 1000.0))
                    .unwrap_or(true)
            })
    };
    let spark_on = Memo::new(move |_| {
        is_hosts.get()
            && device_sel.get().is_some()
            && error.get().is_none()
            && history.with(|h| h.max() > 0.0)
    });
    Effect::new(move |_| {
        history.track();
        spark_on.track();
        measure_spark(wrap, spark_w);
    });
    let caption = move || match device_sel.get() {
        Some(id) if is_hosts.get() => format!("Traffic per host of {}", device_name(&id)),
        _ if is_hosts.get() => "Traffic per host".to_string(),
        _ => "Traffic per device".to_string(),
    };
    let rows_empty = move || {
        if is_hosts.get() {
            hosts_loaded.get() && hosts.order.get().is_empty()
        } else {
            loaded.get() && dev.order.get().is_empty()
        }
    };
    let sort_th = move |s: Sort, label: &'static str| {
        view! {
            <th scope="col" class="r num" aria-sort=move || if st.get().sort == s { "descending" } else { "none" }>
                <button type="button" class=move || if st.get().sort == s { "thsort on" } else { "thsort" }
                    on:click=move |_| on_sort.run(s.as_str().to_string())>{label}</button>
            </th>
        }
    };
    let plain_th =
        |label: &'static str, cls: &'static str| view! { <th scope="col" class=cls>{label}</th> };

    view! {
        <div class="ph">
            <div class="t">
                <h1>"Traffic"</h1>
                <p class="muted">"Bytes and speed per device and host."</p>
                <p class="sr" aria-live="polite">{move || announce.get()}</p>
            </div>
            <div class="acts">
                <span class="streamstate" role="status" aria-live="polite">
                    <i class=move || if is_live() { "live-dot" } else { "live-dot off" }></i>
                    <span>{status}</span>
                </span>
                <button class="btn" type="button" aria-pressed=move || paused.get().to_string()
                    on:click=move |_| set_paused(!paused.get_untracked())>
                    {move || if paused.get() { view! { <Icon name="play" /><span>"Resume"</span> }.into_any() }
                        else { view! { <Icon name="pause" /><span>"Pause"</span> }.into_any() }}
                </button>
                <Show when=move || reset_ok.get()>
                    <span class="rstslot"><ConfirmButton large=true cancel=true icon="reset" label="Reset counters"
                        confirm_label="Reset all counters?" on_confirm=on_reset /></span>
                </Show>
            </div>
        </div>

        <div class="tiles trtiles">
            <Tile label="Downloaded" detail="to clients"
                value=Signal::derive(move || if loaded.get() { bytes_text(totals.get().0) } else { dash.clone() }) />
            <Tile label="Uploaded" detail="from clients"
                value=Signal::derive(move || if loaded.get() { bytes_text(totals.get().1) } else { dash2.clone() }) />
            <div class="tile">
                <span class="k">"Speed now"</span>
                <span class="v sp2">
                    <span>{move || if loaded.get() { format!("{} \u{2193}", rate_text(totals.get().2)) } else { dash3.clone() }}</span>
                    <span>{move || if loaded.get() { format!("{} \u{2191}", rate_text(totals.get().3)) } else { String::new() }}</span>
                </span>
                <span class="d">"all devices, 3 s average"</span>
            </div>
            <Tile label="Active" detail=Signal::derive(n_text)
                value=Signal::derive(move || if loaded.get() { active.get().0.to_string() } else { dash4.clone() }) />
        </div>
        <p class="form-help trhint">{hint}</p>

        <div class="toolbar trtb">
            <span class=move || if logs_ok.get() { "trview" } else { "trview nologs" }
                title=move || if logs_ok.get() { String::new() } else { "Needs the logs:read permission.".to_string() }>
                <Segmented label="View"
                    options=vec![("devices".to_string(), "Devices".to_string()), ("hosts".to_string(), "Hosts".to_string())]
                    value=view_value on_change=on_view disabled=Signal::derive(move || !logs_ok.get()) />
            </span>
            <Show when=move || is_hosts.get()>
                {move || match device_sel.get() {
                    Some(id) => {
                        let nm = device_name(&id);
                        let shown = clip(&nm, 32);
                        view! {
                            <button type="button" class="chip" title=nm.clone() aria-label=format!("Device: {nm}. Show hosts of all devices") on:click=move |_| clear_device()>
                                <span class="chiptx">{format!("Device: {shown}")}</span><Icon name="x" />
                            </button>
                        }.into_any()
                    }
                    None => view! {
                        <Menu label="All devices">
                            <MenuItem on_select=Callback::new(move |()| clear_device())>"All devices"</MenuItem>
                            {move || dev.order.get().into_iter().map(|id| {
                                let nm = device_name(&id);
                                let id2 = id.clone();
                                view! { <MenuItem on_select=Callback::new(move |()| pick_device(id2.clone()))>{clip(&nm, 40)}</MenuItem> }
                            }).collect_view()}
                        </Menu>
                    }.into_any(),
                }}
            </Show>
            <div class="trsort">
                <Segmented label="Sort"
                    options=vec![("rate".to_string(), "Speed".to_string()), ("down".to_string(), "Downloaded".to_string()), ("up".to_string(), "Uploaded".to_string())]
                    value=sort_value on_change=on_sort />
            </div>
        </div>


        <Show when=idle_banner>
            <div class="banner info" role="status">
                <Icon name="info" />
                <div class="bt">"No traffic from this device right now. Start the test on it, or check it uses Argus as its proxy."</div>
            </div>
        </Show>

        <div class="card trcard" node_ref=card
            on:pointerenter=move |ev: web_sys::PointerEvent| hover.set(ev.pointer_type() != "touch")
            on:pointerleave=move |_| hover.set(false)>
            <Show when=move || error.get().is_some()>
                <div class="empty trerr">
                    <span class="fmsg bad" role="alert">{move || format!("Could not load traffic: {}.", error.get().unwrap_or_default().trim_end_matches('.'))}</span>
                    <button type="button" class="btn sm" on:click=move |_| { error.set(None); fetch.run(true); }>"Retry"</button>
                </div>
            </Show>
            <Show when=move || spark_on.get()>
                <div class="spark-wrap trspark" node_ref=wrap>
                    <div class="trcap">
                        <span>"Last minute, from this page"</span>
                        <span class="legend"><span class="lg dn">"Download"</span><span class="lg up">"Upload"</span></span>
                    </div>
                    {move || {
                        let h = history.get();
                        let dn: Vec<f64> = h.down.iter().cloned().collect();
                        let up: Vec<f64> = h.up.iter().cloned().collect();
                        let max = nice_max(h.max(), 1_000_000.0);
                        let now = dn.last().copied().unwrap_or(0.0);
                        let label = format!("Download speed, last minute, now {}", rate_text(now / 8.0));
                        sparkline(
                            &[SparkSeries { points: &dn, color: "var(--accent)" }, SparkSeries { points: &up, color: "var(--pass)" }],
                            max, bits_axis, 72.0, spark_w.get(), label,
                        )
                    }}
                </div>
            </Show>
            <div class="tbl-wrap">
                <Show when=move || !is_hosts.get() && error.get().is_none()>
                    <table class="tbl trtbl dev">
                        <caption class="sr">{caption}</caption>
                        <colgroup><col /><col class="w160" /><col class="w110" /><col class="w120" /><col class="w120" /><col class="w136" /><col class="w124" /><col class="w80" /></colgroup>
                        <thead><tr>
                            {plain_th("Device", "")}
                            {sort_th(Sort::Rate, "Speed \u{2193}")}
                            {plain_th("Speed \u{2191}", "r")}
                            {sort_th(Sort::Down, "Downloaded")}
                            {sort_th(Sort::Up, "Uploaded")}
                            {plain_th("Connections", "r")}
                            {plain_th("Last active", "r")}
                            <th scope="col" class="r"><span class="sr">"Actions"</span></th>
                        </tr></thead>
                        <tbody>
                            <Show when=still_loading>{skeleton(8)}</Show>
                            <For each=move || dev.order.get() key=|k| k.clone() children=move |k| dev.get(&k).map(|row| view! { <DeviceRow row=row cx=cx_dev /> }) />
                        </tbody>
                    </table>
                </Show>
                <Show when=move || is_hosts.get() && error.get().is_none()>
                    <table class="tbl trtbl hst">
                        <caption class="sr">{caption}</caption>
                        <colgroup><col /><col class="w160" /><col class="w110" /><col class="w120" /><col class="w120" /><col class="w120" /><col class="w136" /><col class="w124" /></colgroup>
                        <thead><tr>
                            {plain_th("Host", "")}
                            {sort_th(Sort::Rate, "Speed \u{2193}")}
                            {plain_th("Speed \u{2191}", "r")}
                            {sort_th(Sort::Down, "Downloaded")}
                            {sort_th(Sort::Up, "Uploaded")}
                            {plain_th("Handling", "")}
                            {plain_th("Connections", "r")}
                            {plain_th("Last active", "r")}
                        </tr></thead>
                        <tbody>
                            <Show when=still_loading>{skeleton(8)}</Show>
                            <For each=move || hosts.order.get() key=|k| k.clone() children=move |k| hosts.get(&k).map(|row| view! { <HostRow row=row cx=cx_host /> }) />
                        </tbody>
                    </table>
                </Show>
            </div>
            <Show when=move || rows_empty() && error.get().is_none()>
                <div class="empty">
                    {move || if is_hosts.get() {
                        view! { <b>"No hosts for this device since the counters started."</b> }.into_any()
                    } else {
                        view! { <b>"No traffic yet."</b>"Point a device at Argus and browse, and it shows up here within a second." }.into_any()
                    }}
                </div>
            </Show>
        </div>
    }
}

fn sort_name(s: Sort) -> &'static str {
    match s {
        Sort::Rate => "Speed",
        Sort::Down => "Downloaded",
        Sort::Up => "Uploaded",
    }
}

fn apply_rows(r: &TrafficResponse, force: bool, interacting: bool, rows: Rows, max: RwSignal<f64>) {
    max.set(r.rows.iter().map(|x| x.down_rate).fold(0.0, f64::max));
    rows.apply(&r.rows, force, interacting);
}

#[allow(clippy::too_many_arguments)]
fn apply_devices(
    r: &TrafficResponse,
    force: bool,
    interacting: bool,
    dev: Rows,
    at_ms: RwSignal<u64>,
    since_ms: RwSignal<u64>,
    interval: RwSignal<u64>,
    hosts_visible: RwSignal<bool>,
    tops: RwSignal<bool>,
    totals: RwSignal<(u64, u64, f64, f64)>,
    active: RwSignal<(usize, u64)>,
    max: RwSignal<f64>,
    history: RwSignal<History>,
    device: Option<&str>,
) {
    at_ms.set(r.at_ms);
    since_ms.set(r.since_ms);
    interval.set(r.interval_ms);
    hosts_visible.set(r.hosts_visible);
    tops.set(r.hosts_visible);
    totals.set((
        r.totals.down,
        r.totals.up,
        r.totals.down_rate,
        r.totals.up_rate,
    ));
    active.set((
        r.rows.iter().filter(|x| x.connections_active > 0).count(),
        r.rows.iter().map(|x| x.connections_active as u64).sum(),
    ));
    if let Some(id) = device {
        let row = r.rows.iter().find(|x| x.device_id.as_deref() == Some(id));
        history.update(|h| {
            h.push(
                row.map(|x| x.down_rate * 8.0).unwrap_or(0.0),
                row.map(|x| x.up_rate * 8.0).unwrap_or(0.0),
            )
        });
    }
    apply_rows(r, force, interacting, dev, max);
}
