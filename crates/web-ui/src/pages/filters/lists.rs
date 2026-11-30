//! The Lists tab: catalogue strip, toolbar, one row per list (virtual list, A-Z rail) and the
//! build state.

use crate::components::select::{pair_options, plain_options, Select};
use std::rc::Rc;

use gloo_timers::callback::Timeout;
use leptos::prelude::*;
use leptos_router::hooks::use_navigate;
use uuid::Uuid;

use super::build::{nudge_build_poll, BuildIndicator, BuildWatch};
use super::catalogue::{CatalogueModal, CatalogueStore, CatalogueStrip};
use super::guard::NavGuard;
use super::logic::{
    count_noun, count_text, fetch_error_text, remove_effect, removed_toast, RowStatus,
};
use crate::api::filters::{ago_rfc3339, FilterList, FilterListCounts};
use crate::api::ApiClient;
use crate::components::{
    ConfirmButton, Icon, Menu, MenuDivider, MenuItem, Modal, Pill, Segmented, Switch, Tip,
};
use crate::pages::vlist::*;
use crate::state::{use_app_state, Toast};
use crate::utils::copy_text;

const PAGE_SIZE: u32 = 40;
/// The A-Z rail shows only for more lists than this (and never when the rows stack).
const RAIL_MIN: usize = 40;
/// List container width under which rows stack as cards (matches the CSS container query).
const NARROW_PX: i32 = 700;

/// Formats offered when adding a list by URL.
const FORMATS: &[&str] = &[
    "auto",
    "abp",
    "ubo",
    "adguard",
    "hosts",
    "domains",
    "dnsmasq",
    "unbound",
    "rpz",
    "pihole",
    "adguard-home",
    "little-snitch",
    "surge",
    "clash",
    "ip-list",
];

thread_local! {
    /// The list the user opened last, so coming back puts focus on it.
    static LAST_OPEN: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn remember_open(id: &str) {
    LAST_OPEN.with(|l| *l.borrow_mut() = Some(id.to_string()));
}

/// True when the list container would be under `NARROW_PX` wide.
fn list_narrow() -> bool {
    web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id("main"))
        .map(|m| m.client_width() - 48 < NARROW_PX)
        .unwrap_or(false)
}

#[derive(Clone, Copy)]
struct RowCtx {
    counts: RwSignal<Option<FilterListCounts>>,
    store: CatalogueStore,
    reload: RwSignal<u32>,
}

/// Re-add a removed list with its old settings (the id is free again once it is deleted). A
/// trusted list comes back trusted: the server logs that grant like any other trust change. A
/// second Undo finds it already back and says so.
pub(super) fn restore_list(app: crate::state::AppState, f: FilterList, after: Callback<()>) {
    wasm_bindgen_futures::spawn_local(async move {
        match ApiClient::new()
            .add_filter_list(
                &f.id,
                &f.name,
                &f.url,
                f.enabled,
                &f.format,
                f.allowlist,
                f.trusted,
            )
            .await
        {
            Ok(_) => {
                nudge_build_poll();
                after.run(());
                app.success(if f.trusted {
                    format!("Restored {}, and Trusted is on again.", f.name)
                } else {
                    format!("Restored {}", f.name)
                });
            }
            Err(e) if e.code() == Some("already_exists") => {
                after.run(());
                app.info(format!("{} is already back.", f.name));
            }
            Err(e) => app.error(format!("Could not restore {}: {}", f.name, e.text())),
        }
    });
}

/// Replace one row in place after an edit; drop it only if it no longer matches the status filter.
fn apply_update(feed: Feed<FilterList>, updated: FilterList) {
    let mode = query_get("fm").unwrap_or_default();
    let gone = (mode == "on" && !updated.enabled) || (mode == "off" && updated.enabled);
    if gone {
        feed.items.try_update(|v| v.retain(|x| x.id != updated.id));
        feed.total.try_update(|t| *t = t.saturating_sub(1));
    } else {
        feed.items.try_update(|v| {
            if let Some(x) = v.iter_mut().find(|x| x.id == updated.id) {
                *x = updated;
            }
        });
    }
}

/// One list: switch, name, one status, counts, updated time and the row menu.
#[component]
fn FilterRow(filter: FilterList, feed: Feed<FilterList>, ctx: RowCtx) -> impl IntoView {
    let app = use_app_state();
    let navigate = use_navigate();
    let id = filter.id.clone();
    let r = live_row(feed.items, filter, |f: &FilterList| f.id.as_str());
    let arm = RwSignal::new(false);

    let on_flag = {
        let (app, id) = (app.clone(), id.clone());
        Callback::new(move |v: bool| {
            let (app, id) = (app.clone(), id.clone());
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().set_list_flags(&id, Some(v), None).await {
                    Ok(updated) => {
                        apply_update(feed, updated);
                        nudge_build_poll();
                    }
                    Err(e) => app.error(format!("Failed to update list: {}", e.text())),
                }
            });
        })
    };
    let update_now = {
        let (app, id) = (app.clone(), id.clone());
        Callback::new(move |()| {
            let (app, id) = (app.clone(), id.clone());
            let name = r.with_untracked(|f| f.name.clone());
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().refresh_list(&id).await {
                    Ok(_) => {
                        nudge_build_poll();
                        app.success(format!("Fetching {name}"));
                    }
                    Err(e) => app.error(format!("Update failed: {}", e.text())),
                }
            });
        })
    };
    let view_contents = {
        let (navigate, id) = (navigate.clone(), id.clone());
        let guard = use_context::<NavGuard>();
        Callback::new(move |()| {
            remember_open(&id);
            let to = format!("/filters/{id}");
            let go = |p: &str| navigate(p, Default::default());
            match guard {
                Some(g) => {
                    g.go(&to, &go);
                }
                None => go(&to),
            }
        })
    };
    let copy_url = {
        let app = app.clone();
        Callback::new(move |()| {
            let url = r.with_untracked(|f| f.url.clone());
            if copy_text(&url) {
                app.success("URL copied");
            } else {
                app.error("Could not copy the URL");
            }
        })
    };
    let remove = {
        let (app, id) = (app.clone(), id.clone());
        Callback::new(move |()| {
            let (app, id) = (app.clone(), id.clone());
            let f = r.get_untracked();
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().delete_filter_list(&id).await {
                    Ok(_) => {
                        nudge_build_poll();
                        ctx.counts.try_update(|c| {
                            if let Some(c) = c {
                                c.all = c.all.saturating_sub(1);
                                if f.enabled {
                                    c.on = c.on.saturating_sub(1)
                                } else {
                                    c.off = c.off.saturating_sub(1)
                                }
                            }
                        });
                        feed.items.try_update(|v| v.retain(|x| x.id != f.id));
                        feed.total.try_update(|t| *t = t.saturating_sub(1));
                        let msg = removed_toast(&f.name, ctx.store.has_entry(&f.id));
                        let (app2, f2) = (app.clone(), f.clone());
                        app.show_toast(Toast::success(msg).with_action(
                            "Undo",
                            Callback::new(move |()| {
                                restore_list(
                                    app2.clone(),
                                    f2.clone(),
                                    Callback::new(move |()| {
                                        ctx.reload.try_update(|n| *n += 1);
                                    }),
                                )
                            }),
                        ));
                        focus_list();
                    }
                    Err(e) => app.error(format!("Failed to remove the list: {}", e.text())),
                }
            });
        })
    };

    let (href_id, name_id) = (id.clone(), id.clone());
    let menu_label = format!("More actions for {}", r.with_untracked(|f| f.name.clone()));
    let sw_label = format!("Enable {}", r.with_untracked(|f| f.name.clone()));
    // Backing out of the inline confirm hides its button; keyboard focus goes back to the row menu
    // unless it already moved on to another control.
    let row: NodeRef<leptos::html::Li> = NodeRef::new();
    Effect::new(move |was: Option<bool>| {
        let now = arm.get();
        if was == Some(true) && !now {
            Timeout::new(0, move || {
                use wasm_bindgen::JsCast;
                // Focus on nothing, or on the confirm button that was just hidden.
                let lost = web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| d.active_element())
                    .is_none_or(|a| {
                        a.dyn_ref::<web_sys::HtmlElement>()
                            .is_none_or(|e| e.offset_parent().is_none())
                    });
                let menu = row
                    .try_get_untracked()
                    .flatten()
                    .and_then(|li| li.query_selector(".menu-wrap > button").ok().flatten())
                    .and_then(|b| b.dyn_into::<web_sys::HtmlElement>().ok());
                if let (true, Some(b)) = (lost, menu) {
                    let _ = b.focus();
                }
            })
            .forget();
        }
        now
    });

    view! {
        <li class="flr" class:fl-arm=move || arm.get() data-id=name_id node_ref=row>
            <Switch checked=Signal::derive(move || r.with(|f| f.enabled)) label=sw_label on_change=on_flag />
            <div class="flr-n">
                <a class="lnk flr-nm" href=format!("/filters/{href_id}") title=move || r.with(|f| f.name.clone())
                    on:click=move |_| remember_open(&id)>{move || r.with(|f| f.name.clone())}</a>
                {move || r.with(|f| f.trusted).then(|| view! { <Tip badge="Trusted" text="Can rewrite pages and run scripts." /> })}
                {move || r.with(|f| f.allowlist).then(|| view! { <span class="badge">"Allowlist"</span> })}
            </div>
            <div class="flr-s">
                {move || { let s = r.with(RowStatus::of); view! { <Pill kind=s.kind() text=s.text() /> } }}
            </div>
            <div class="flr-c" title=move || r.with(|f| f.last_error.clone().unwrap_or_default())>
                {move || if arm.get() {
                    view! { <span class="flr-warn">{r.with(remove_effect)}</span> }.into_any()
                } else {
                    let t = r.with(count_text);
                    let err = r.with(|f| f.last_error.clone());
                    view! {
                        {err.map(|e| view! { <span class="flr-warn">{fetch_error_text(&e)}</span>" \u{b7} " })}
                        <span>{t.main}</span>
                        {t.invalid.map(|x| view! { " \u{b7} "<span>{x}</span> })}
                        {t.needs_trust.map(|x| view! { " \u{b7} "<span class="flr-m">{x}</span> })}
                        {t.scriptlets.map(|x| view! { " \u{b7} "<span class="flr-m">{x}</span> })}
                    }.into_any()
                }}
            </div>
            <div class="flr-u dim num">{move || ago_rfc3339(r.with(|f| f.last_updated.clone()).as_deref())}</div>
            <div class="flr-a">
                <span class="flr-rv">
                    <ConfirmButton armed=arm label="Remove list" confirm_label="Remove list?" on_confirm=remove />
                </span>
                <Menu label=menu_label icon="dots" fixed=true>
                    <MenuItem on_select=update_now>"Update now"</MenuItem>
                    <MenuItem on_select=view_contents>"View contents"</MenuItem>
                    <MenuItem on_select=copy_url>"Copy URL"</MenuItem>
                    <MenuDivider />
                    <MenuItem on_select=Callback::new(move |()| arm.set(true))>"Remove list"</MenuItem>
                </Menu>
            </div>
        </li>
    }
}

/// Move focus to the list region (after a row was removed).
fn focus_list() {
    Timeout::new(0, || {
        use wasm_bindgen::JsCast;
        if let Some(el) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.query_selector(".fl-box .vlist").ok().flatten())
            .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = el.focus();
        }
    })
    .forget();
}

/// Add a list by URL (the catalogue holds the well-known ones).
#[component]
fn AddListModal(open: RwSignal<bool>, on_added: Callback<()>) -> impl IntoView {
    let app = use_app_state();
    let url = RwSignal::new(String::new());
    let name = RwSignal::new(String::new());
    let format = RwSignal::new("auto".to_string());
    let allow = RwSignal::new(false);
    let trusted = RwSignal::new(false);
    let error = RwSignal::new(Option::<String>::None);
    let busy = RwSignal::new(false);
    let add = move |_| {
        let (u, n) = (url.get_untracked(), name.get_untracked());
        if u.trim().is_empty() {
            error.set(Some("Enter the list's URL.".into()));
            return;
        }
        let n = if n.trim().is_empty() {
            crate::utils::url_host(u.trim())
        } else {
            n.trim().to_string()
        };
        busy.set(true);
        error.set(None);
        let (f, a, t) = (
            format.get_untracked(),
            allow.get_untracked(),
            trusted.get_untracked(),
        );
        let app = app.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let id = Uuid::new_v4().to_string();
            match ApiClient::new()
                .add_filter_list(&id, &n, u.trim(), true, &f, a, t)
                .await
            {
                Ok(_) => {
                    nudge_build_poll();
                    app.success(format!("Added {n}"));
                    url.try_set(String::new());
                    name.try_set(String::new());
                    allow.try_set(false);
                    trusted.try_set(false);
                    open.try_set(false);
                    on_added.run(());
                }
                Err(e) => {
                    error.try_set(Some(e.text()));
                }
            }
            busy.try_set(false);
        });
    };
    view! {
        <Modal title="Add a list by URL" open=open>
            <div class="field">
                <label for="al-url">"URL"</label>
                <input id="al-url" class="input mono" placeholder="https://example.com/filters.txt"
                    prop:value=move || url.get() on:input=move |ev| url.set(event_target_value(&ev)) />
            </div>
            <div class="field">
                <label for="al-name">"Name"</label>
                <input id="al-name" class="input" placeholder="Optional; the host name is used when empty"
                    prop:value=move || name.get() on:input=move |ev| name.set(event_target_value(&ev)) />
            </div>
            <div class="field">
                <label for="al-fmt">"Format"</label>
                <Select id="al-fmt" options=plain_options(FORMATS) value=format
                    on_change=Callback::new(move |v: String| format.set(v)) />
                <span class="hint">"auto detects the format from the content."</span>
            </div>
            <div class="srow">
                <Switch checked=allow label="Allowlist" on_change=Callback::new(move |v: bool| allow.set(v)) />
                <div class="txt"><b>"Allowlist"</b><small>"Every rule becomes an exception."</small></div>
            </div>
            <div class="srow">
                <Switch checked=trusted label="Trusted" on_change=Callback::new(move |v: bool| trusted.set(v)) />
                <div class="txt"><b>"Trusted"</b><small>"Lets this list rewrite pages and run scripts. Turn on only for lists you trust."</small></div>
            </div>
            {move || error.get().map(|e| view! { <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{e}</span></div> })}
            <div class="card-footer fl-mf">
                <button type="button" class="btn" on:click=move |_| open.set(false)>"Cancel"</button>
                <button type="button" class="btn primary" disabled=move || busy.get() on:click=add>"Add list"</button>
            </div>
        </Modal>
    }
}

#[component]
pub fn ListsTab(watch: BuildWatch) -> impl IntoView {
    let app = use_app_state();
    let counts = RwSignal::new(Option::<FilterListCounts>::None);
    let q = RwSignal::new(query_get("fq").unwrap_or_default());
    let mode = RwSignal::new(query_get("fm").unwrap_or_default());
    let sort = RwSignal::new(query_get("fs").unwrap_or_else(|| "name".into()));
    let anchor0 = query_get("fa");
    let reload = RwSignal::new(0u32);
    let debounce = StoredValue::new_local(None::<Timeout>);
    let anchor_t = StoredValue::new_local(None::<Timeout>);
    let dead = RwSignal::new(Vec::<char>::new());
    let narrow = RwSignal::new(list_narrow());
    let row_h = Signal::derive(move || if narrow.get() { 124.0 } else { 48.0 });
    let show_catalogue = RwSignal::new(false);
    let show_add = RwSignal::new(false);

    let store = CatalogueStore::new();
    store.load();
    let ctx = RowCtx {
        counts,
        store,
        reload,
    };

    // Rows stack when the container is narrow (window resize or the sidebar collapsing).
    let resize = window_event_listener(leptos::ev::resize, move |_| narrow.set(list_narrow()));
    let handle = StoredValue::new_local(Some(resize));
    on_cleanup(move || {
        handle.try_update_value(|h| {
            if let Some(h) = h.take() {
                h.remove();
            }
        });
    });
    let collapsed = app.collapsed;
    Effect::new(move |_| {
        collapsed.track();
        Timeout::new(250, move || {
            narrow.try_set(list_narrow());
        })
        .forget();
    });

    // Cursor-paged feed of lists.
    let fetch: Fetcher<FilterList> = Rc::new(move |cursor, from| {
        let (qv, m, s) = (
            q.get_untracked(),
            mode.get_untracked(),
            sort.get_untracked(),
        );
        Box::pin(async move {
            match ApiClient::new()
                .list_filter_lists_paged(&qv, &m, &s, cursor.as_deref(), from.as_deref(), PAGE_SIZE)
                .await
            {
                Ok(r) => {
                    let _ = dead.try_set(dead_letters(&r.counts.letters));
                    let _ = counts.try_set(Some(r.counts));
                    Ok((r.items, r.next_cursor, r.total))
                }
                Err(e) => Err(e),
            }
        })
    });
    let feed = Feed::new(fetch);
    let first = StoredValue::new_local(true);
    Effect::new(move |_| {
        reload.track();
        q.track();
        mode.track();
        sort.track();
        let from = if first.get_value() {
            first.set_value(false);
            if sort.get_untracked() == "name" {
                anchor0.clone()
            } else {
                None
            }
        } else {
            None
        };
        dead.set(Vec::new());
        feed.reload(from, false, None);
    });
    Effect::new(move |_| {
        let s = sort.get();
        query_set(&[
            ("fq", Some(q.get())),
            ("fm", Some(mode.get())),
            ("fs", (s != "name").then_some(s)),
            ("fa", None),
        ]);
    });
    let on_anchor = Callback::new(move |i: usize| {
        if sort.get_untracked() != "name" {
            return;
        }
        let label = feed
            .items
            .with_untracked(|v| v.get(i).filter(|_| i > 0).map(|r| r.name.clone()));
        anchor_t.set_value(Some(Timeout::new(250, move || query_set(&[("fa", label)]))));
    });

    // A build finished: refresh rows in place (scroll kept) and look at the catalogue again.
    Effect::new(move |was: Option<u32>| {
        let n = watch.finished.get();
        if was.is_some_and(|w| w != n) {
            feed.refresh_loaded();
            store.load();
        }
        n
    });

    // Coming back from a list page: focus that list's name.
    Effect::new(move |done: Option<bool>| {
        if done == Some(true) || feed.items.with(|v| v.is_empty()) {
            return done.unwrap_or(false);
        }
        if let Some(id) = LAST_OPEN.with(|l| l.borrow_mut().take()) {
            Timeout::new(60, move || {
                use wasm_bindgen::JsCast;
                if let Some(el) = web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| {
                        d.query_selector(&format!("li[data-id=\"{id}\"] a.flr-nm"))
                            .ok()
                            .flatten()
                    })
                    .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
                {
                    let _ = el.focus();
                }
            })
            .forget();
        }
        true
    });

    let show_rail =
        Memo::new(move |_| sort.get() == "name" && feed.total.get() > RAIL_MIN && !narrow.get());
    let jump_letter = {
        let app = app.clone();
        Callback::new(move |l: char| {
            let app = app.clone();
            feed.reload(
                Some(l.to_string()),
                true,
                Some(Callback::new(move |n: usize| {
                    if n == 0 {
                        dead.update(|d| d.push(l));
                        app.info(format!("No lists starting with {}", l.to_ascii_uppercase()));
                    }
                })),
            );
        })
    };
    let update_all = {
        let app = app.clone();
        move |_| {
            let app = app.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().refresh_all_lists().await {
                    Ok(_) => {
                        nudge_build_poll();
                        app.success("Updating enabled lists")
                    }
                    Err(e) => app.error(format!("Update failed: {}", e.text())),
                }
            });
        }
    };
    let status_options = vec![
        (String::new(), "All".to_string()),
        ("on".to_string(), "On".to_string()),
        ("off".to_string(), "Off".to_string()),
        ("attn".to_string(), "Needs attention".to_string()),
    ];
    let status_counts = Signal::derive(move || {
        counts
            .get()
            .map(|c| vec![c.all, c.on, c.off, c.attn])
            .unwrap_or_default()
    });

    view! {
        <CatalogueStrip store=store />
        <div class="toolbar">
            <div class="search grow">
                <Icon name="search" />
                <label class="sr" for="flQ">"Search lists"</label>
                <input
                    id="flQ"
                    class="input"
                    placeholder="Search lists by name or URL"
                    autocomplete="off"
                    value=q.get_untracked()
                    on:input=move |ev| {
                        let v = event_target_value(&ev);
                        debounce.set_value(Some(Timeout::new(150, move || {
                            q.try_set(v);
                        })));
                    }
                />
            </div>
            <Segmented
                class="flt"
                label="Filter by status"
                options=status_options
                value=Signal::derive(move || mode.get())
                counts=status_counts
                on_change=Callback::new(move |v: String| mode.set(v))
            />
            <Select label="Sort" options=pair_options(&[("name", "Sort: Name"), ("rules", "Sort: Most rules"), ("updated", "Sort: Last updated")]) value=sort on_change=Callback::new(move |v: String| sort.set(v)) />
            <span class="tbr">
                <button type="button" class="btn" on:click=update_all>"Update all"</button>
                <button type="button" class="btn" on:click=move |_| show_add.set(true)>"Add by URL"</button>
                <button type="button" class="btn primary" on:click=move |_| { store.load(); show_catalogue.set(true); }>"Catalogue"</button>
            </span>
        </div>
        <div class="fl-cq">
            <div class="fl-box" class:narrow=move || narrow.get()>
                <Show
                    when=move || !feed.items.with(|v| v.is_empty()) || feed.error.get().is_some()
                    fallback=move || view! {
                        {move || if feed.loading.get() {
                            view! {
                                <ul class="flist sk" aria-hidden="true">
                                    {(0..6).map(|_| view! { <li class="flr sk"><span class="sw-sk"></span><div class="flr-n"><i></i></div><div class="flr-s"><i></i></div><div class="flr-c"><i></i></div><div class="flr-u"><i></i></div><div class="flr-a"></div></li> }).collect_view()}
                                </ul>
                            }.into_any()
                        } else {
                            view! {
                                <div class="empty">
                                    <b>{if !q.get().is_empty() || !mode.get().is_empty() { "No lists match" } else { "No lists yet" }}</b>
                                    {(!q.get().is_empty() || !mode.get().is_empty()).then(|| view! {
                                        <button type="button" class="btn" style="margin-top:8px" on:click=move |_| {
                                            q.set(String::new());
                                            mode.set(String::new());
                                        }>"Clear filters"</button>
                                    })}
                                </div>
                            }.into_any()
                        }}
                    }
                >
                    <div class="vwrap" id="fl-list-wrap">
                        <VList
                            items=feed.items
                            row_h=row_h
                            key=|f: &FilterList| f.id.clone()
                            render=Callback::new(move |f: FilterList| view! { <FilterRow filter=f feed=feed ctx=ctx /> }.into_any())
                            on_end=Callback::new(move |()| feed.more())
                            error=feed.error
                            on_retry=Callback::new(move |()| feed.retry())
                            on_anchor=on_anchor
                            reset=feed.tok
                            label="Filter lists"
                            as_list=true
                        />
                        <Show when=move || show_rail.get()>
                        <nav class="azrail" aria-label="Jump to letter">
                            {LETTERS.iter().map(|&l| view! {
                                <button type="button" disabled=move || dead.get().contains(&l)
                                    on:click=move |_| jump_letter.run(l)>{l.to_ascii_uppercase().to_string()}</button>
                            }).collect_view()}
                        </nav>
                        </Show>
                    </div>
                </Show>
                <div class="vfoot" aria-live="polite">
                    <span>{move || {
                        let t = feed.total.get();
                        if !q.get().is_empty() || !mode.get().is_empty() { count_noun(t, "match", "matches") } else { count_noun(t, "list", "lists") }
                    }}</span>
                    <BuildIndicator watch=watch />
                </div>
            </div>
        </div>
        <CatalogueModal open=show_catalogue store=store on_changed=Callback::new(move |()| reload.update(|n| *n += 1)) />
        <AddListModal open=show_add on_added=Callback::new(move |()| reload.update(|n| *n += 1)) />
    }
}
