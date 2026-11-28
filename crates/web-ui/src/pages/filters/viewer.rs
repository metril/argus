//! One list's page (`/filters/:id`): header, settings line, summary bar and every source line
//! with what the build made of it.

use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use api_types::ListLine;
use gloo_timers::callback::Timeout;
use leptos::prelude::*;
use leptos_router::hooks::{use_navigate, use_params_map};

use super::build::{nudge_build_poll, watch_build, BuildWatch};
use super::logic::{
    anchor_step, parse_line_anchor, pill_kind, segment_counts, showing_text, summary_bar,
    toggle_filter, verdict, waiting_text, AnchorStep, LineFilter, RowStatus, Tone, ViewerKey,
};
use super::{focus_soon, lists::remember_open};
use crate::api::filters::FilterList;
use crate::api::ApiClient;
use crate::components::{ConfirmButton, Icon, Layout, Pill, Segmented, Switch, Tip};
use crate::pages::vlist::*;
use crate::state::{use_app_state, Toast};
use crate::utils::{copy_text, format_number};

const LINE_PAGE: u32 = 100;

/// `/filters/:id`. Switching to another list remounts the page, so nothing carries over.
#[component]
pub fn FilterViewPage() -> impl IntoView {
    let params = use_params_map();
    let id = Memo::new(move |_| params.read().get("id").unwrap_or_default());
    view! {
        <Layout class="tkp flp">
            {move || view! { <ListPage id=id.get() /> }}
        </Layout>
    }
}

/// Fetch the names of the lists a page of lines points at ("Also in <name>").
fn track_names(items: RwSignal<Vec<ListLine>>, names: RwSignal<HashMap<String, String>>) {
    Effect::new(move |_| {
        let mut ids: Vec<String> =
            items.with(|v| v.iter().filter_map(|l| l.list.clone()).collect());
        ids.sort();
        ids.dedup();
        for id in ids {
            if names.with_untracked(|m| m.contains_key(&id)) {
                continue;
            }
            names.update(|m| {
                m.insert(id.clone(), id.clone());
            });
            wasm_bindgen_futures::spawn_local(async move {
                if let Ok(l) = ApiClient::new().get_filter_list(&id).await {
                    let _ = names.try_update(|m| {
                        m.insert(id, l.name);
                    });
                }
            });
        }
    });
}

#[component]
fn LineRow(
    line: ListLine,
    allowlist: bool,
    hl: RwSignal<Option<usize>>,
    names: RwSignal<HashMap<String, String>>,
) -> impl IntoView {
    let v = verdict(&line, allowlist);
    let open = RwSignal::new(false);
    let n = line.line;
    let rule = line.rule.clone();
    let rule_title = line.rule.clone();
    let also = v.also_in.clone();
    let text = v.text.clone();
    let title_text = v.text.clone();
    let tone = v.tone;
    view! {
        <div class="lrow" class:is-bad=move || tone == Tone::Bad class:is-warn=move || tone == Tone::Warn
            class:open=move || open.get() class:hl=move || hl.get() == Some(n) data-line=n.to_string()>
            <span class="ln mono">{n}</span>
            <code title=rule_title tabindex="0" role="button" aria-expanded=move || open.get().to_string()
                on:click=move |_| open.update(|o| *o = !*o)
                on:keydown=move |ev: web_sys::KeyboardEvent| {
                    if ev.key() == "Enter" || ev.key() == " " {
                        ev.prevent_default();
                        open.update(|o| *o = !*o);
                    }
                }>{rule}</code>
            <span class="ls"><Pill kind=pill_kind(v.pill) text=v.pill /></span>
            <span class="why muted" title=title_text>
                {match also {
                    Some(lid) => {
                        let href = format!("/filters/{lid}");
                        let lid2 = lid.clone();
                        view! {
                            {if line.status == "covered" { "Also covered by " } else { "Also in " }}
                            <a class="lnk" href=href on:click=move |_| remember_open(&lid2)>{move || names.with(|m| m.get(&lid).cloned().unwrap_or_else(|| lid.clone()))}</a>
                        }.into_any()
                    }
                    None => view! { {text} }.into_any(),
                }}
            </span>
        </div>
    }
}

#[component]
fn ListPage(id: String) -> impl IntoView {
    let app = use_app_state();
    let navigate = use_navigate();
    let watch: BuildWatch = watch_build();

    let list = RwSignal::new(Option::<FilterList>::None);
    let load_err = RwSignal::new(Option::<String>::None);
    let filter = RwSignal::new(LineFilter::from_key(&query_get("f").unwrap_or_default()));
    let q = RwSignal::new(query_get("q").unwrap_or_default());
    let comments = RwSignal::new(query_get("c").is_some());
    let counts = RwSignal::new(BTreeMap::<String, usize>::new());
    let in_build = RwSignal::new(Option::<bool>::None);
    let notice = RwSignal::new(Option::<String>::None);
    let restarts = RwSignal::new(0u32);
    let names = RwSignal::new(HashMap::<String, String>::new());
    let hl = RwSignal::new(Option::<usize>::None);
    let pending_rebuild = RwSignal::new(false);
    let debounce = StoredValue::new_local(None::<Timeout>);
    let notice_t = StoredValue::new_local(None::<Timeout>);
    let retried = StoredValue::new_local(false);
    let target = RwSignal::new(
        web_sys::window()
            .and_then(|w| w.location().hash().ok())
            .and_then(|h| parse_line_anchor(&h)),
    );

    let load_list = {
        let id = id.clone();
        move || {
            let id = id.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().get_filter_list(&id).await {
                    Ok(l) => {
                        let _ = list.try_set(Some(l));
                        let _ = load_err.try_set(None);
                    }
                    Err(e) => {
                        let _ = load_err.try_set(Some(e.text()));
                    }
                }
            });
        }
    };
    load_list();

    // The lines. The feed restarts only when the key changes; a lists refresh or a build poll
    // never touches it.
    let feed_cell = StoredValue::new_local(None::<Feed<ListLine>>);
    let key = {
        let id = id.clone();
        Memo::new(move |_| {
            ViewerKey::new(&id, filter.get(), comments.get(), &q.get(), restarts.get())
        })
    };
    let fetch: Fetcher<ListLine> = {
        let id = id.clone();
        Rc::new(move |cursor, _| {
            let k = key.get_untracked();
            let id = id.clone();
            Box::pin(async move {
                match ApiClient::new()
                    .list_lines(&id, &k.status, &k.q, cursor.as_deref(), LINE_PAGE)
                    .await
                {
                    Ok(p) => {
                        let _ = counts.try_set(p.counts);
                        let _ = in_build.try_set(Some(p.in_build));
                        Ok((p.items, p.next_cursor, p.total))
                    }
                    Err(e) if e.code() == Some("lines_changed") => {
                        // The build moved on under the cursor: start again from the top.
                        let _ = notice.try_set(Some(
                            "The list was rebuilt, so the lines start again from the top.".into(),
                        ));
                        notice_t.set_value(Some(Timeout::new(8000, move || {
                            let _ = notice.try_set(None);
                        })));
                        if let Some(f) = feed_cell.get_value() {
                            f.reload(None, false, None);
                        }
                        Err(e)
                    }
                    Err(e) => Err(e),
                }
            })
        })
    };
    let feed = Feed::new(fetch);
    feed_cell.set_value(Some(feed));
    Effect::new(move |_| {
        let _ = key.get();
        feed.reload(None, false, None);
    });
    track_names(feed.items, names);

    // URL state: ?f=&q=&c=1 (the #L anchor stays).
    Effect::new(move |_| {
        let f = filter.get();
        query_set(&[
            ("f", (f != LineFilter::All).then(|| f.key().to_string())),
            ("q", Some(q.get())),
            ("c", comments.get().then(|| "1".to_string())),
        ]);
    });

    // Deep link: page in until the line shows. Hidden by the filter? Clear it and look once more.
    Effect::new(move |_| {
        let loading = feed.loading.get();
        let n_items = feed.items.with(|v| v.len());
        let has_more = feed.next.get().is_some();
        let err = feed.error.get().is_some();
        let Some(t) = target.get() else { return };
        if loading || err {
            return;
        }
        let _ = n_items;
        match feed.items.with(|v| anchor_step(v, t, has_more)) {
            AnchorStep::Found(_) => {
                target.set(None);
                hl.set(Some(t));
                Timeout::new(60, move || scroll_to_line(t)).forget();
            }
            AnchorStep::FetchMore => feed.more(),
            AnchorStep::NotHere => {
                let narrowed = filter.get_untracked() != LineFilter::All
                    || !comments.get_untracked()
                    || !q.get_untracked().is_empty();
                if narrowed && !retried.get_value() {
                    retried.set_value(true);
                    filter.set(LineFilter::All);
                    comments.set(true);
                    q.set(String::new());
                } else {
                    target.set(None);
                    notice.set(Some(format!("Line {t} is not in this list.")));
                }
            }
        }
    });

    // A new #L anchor in the address bar (same page).
    let hash_h = window_event_listener(leptos::ev::hashchange, move |_| {
        if let Some(n) = web_sys::window()
            .and_then(|w| w.location().hash().ok())
            .and_then(|h| parse_line_anchor(&h))
        {
            retried.set_value(false);
            target.set(Some(n));
        }
    });
    let hash_h = StoredValue::new_local(Some(hash_h));
    on_cleanup(move || {
        hash_h.try_update_value(|h| {
            if let Some(h) = h.take() {
                h.remove();
            }
        });
    });

    // A build finished: refresh the list's own data; the lines restart only if this page changed
    // the list (Trusted or Type) and so expects different verdicts.
    Effect::new(move |was: Option<u32>| {
        let n = watch.finished.get();
        if was.is_some_and(|w| w != n) {
            load_list();
            if pending_rebuild.get_untracked() {
                pending_rebuild.set(false);
                restarts.update(|r| *r += 1);
            }
        }
        n
    });

    let set_flag = {
        let (app, id) = (app.clone(), id.clone());
        Callback::new(move |(trust, v): (bool, bool)| {
            let (app, id) = (app.clone(), id.clone());
            wasm_bindgen_futures::spawn_local(async move {
                let r = if trust {
                    ApiClient::new().set_list_trusted(&id, v).await
                } else {
                    ApiClient::new().set_list_flags(&id, None, Some(v)).await
                };
                match r {
                    Ok(updated) => {
                        let _ = list.try_set(Some(updated));
                        pending_rebuild.set(true);
                        nudge_build_poll();
                    }
                    Err(e) => app.error(format!("Failed to update the list: {}", e.text())),
                }
            });
        })
    };
    let update = {
        let (app, id) = (app.clone(), id.clone());
        move |_| {
            let (app, id) = (app.clone(), id.clone());
            let name =
                list.with_untracked(|l| l.as_ref().map(|l| l.name.clone()).unwrap_or_default());
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().refresh_list(&id).await {
                    Ok(_) => {
                        nudge_build_poll();
                        app.success(format!("Fetching {name}"));
                    }
                    Err(e) => app.error(format!("Update failed: {}", e.text())),
                }
            });
        }
    };
    let remove = {
        let (app, id, navigate) = (app.clone(), id.clone(), navigate.clone());
        Callback::new(move |()| {
            let (app, id, navigate) = (app.clone(), id.clone(), navigate.clone());
            let Some(f) = list.get_untracked() else {
                return;
            };
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().delete_filter_list(&id).await {
                    Ok(_) => {
                        nudge_build_poll();
                        let in_catalogue = ApiClient::new()
                            .get_catalogue()
                            .await
                            .map(|c| c.entries.iter().any(|e| e.id == f.id))
                            .unwrap_or(false);
                        let (app2, f2) = (app.clone(), f.clone());
                        app.show_toast(
                            Toast::success(super::logic::removed_toast(&f.name, in_catalogue))
                                .with_action(
                                    "Undo",
                                    Callback::new(move |()| {
                                        let (app3, f3) = (app2.clone(), f2.clone());
                                        wasm_bindgen_futures::spawn_local(async move {
                                            match ApiClient::new()
                                                .add_filter_list(
                                                    &f3.id,
                                                    &f3.name,
                                                    &f3.url,
                                                    f3.enabled,
                                                    &f3.format,
                                                    f3.allowlist,
                                                    f3.trusted,
                                                )
                                                .await
                                            {
                                                Ok(_) => {
                                                    nudge_build_poll();
                                                    app3.success(format!("Restored {}", f3.name));
                                                }
                                                Err(e) => app3.error(format!(
                                                    "Could not restore {}: {}",
                                                    f3.name,
                                                    e.text()
                                                )),
                                            }
                                        });
                                    }),
                                ),
                        );
                        navigate("/filters", Default::default());
                    }
                    Err(e) => app.error(format!("Failed to remove the list: {}", e.text())),
                }
            });
        })
    };
    let copy_url = {
        let app = app.clone();
        move |_| {
            let u = list.with_untracked(|l| l.as_ref().map(|l| l.url.clone()).unwrap_or_default());
            if copy_text(&u) {
                app.success("URL copied");
            } else {
                app.error("Could not copy the URL");
            }
        }
    };

    if target.get_untracked().is_none() {
        focus_soon("fl-title".to_string());
    }

    let type_options = vec![
        ("block".to_string(), "Blocklist".to_string()),
        ("allow".to_string(), "Allowlist".to_string()),
    ];
    let line_options: Vec<(String, String)> = LineFilter::SEGMENTS
        .iter()
        .map(|f| (f.key().to_string(), f.label().to_string()))
        .collect();
    let seg_counts = Signal::derive(move || counts.with(|c| segment_counts(c, comments.get())));
    let waiting = Memo::new(move |_| counts.with(|c| c.get("needs_trust").copied().unwrap_or(0)));
    let allowlist = move || list.with(|l| l.as_ref().is_some_and(|l| l.allowlist));
    // Equal line numbers (one source line can make several rules) stay apart by position.
    let numbered = Signal::derive(move || {
        feed.items
            .get()
            .into_iter()
            .enumerate()
            .collect::<Vec<(usize, ListLine)>>()
    });

    view! {
        <a class="lnk tk-back" href="/filters"><Icon name="chev-l" />"Filters"</a>
        {move || load_err.get().filter(|_| list.with(|l| l.is_none())).map(|e| view! {
            <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{format!("This list could not be loaded: {e}")}</span>
                <span class="ba"><a class="btn" href="/filters">"Back to the lists"</a></span></div>
        })}
        <div class="ph">
            <div class="t">
                <div class="row">
                    <h1 id="fl-title" tabindex="-1">{move || list.with(|l| l.as_ref().map(|l| l.name.clone()).unwrap_or_default())}</h1>
                    {move || list.with(|l| l.as_ref().map(|l| { let s = RowStatus::of(l); view! { <Pill kind=s.kind() text=s.text() /> } }))}
                    {move || list.with(|l| l.as_ref().is_some_and(|l| l.trusted)).then(|| view! { <Tip badge="trusted" text="Can rewrite pages and run scripts." /> })}
                    {move || list.with(|l| l.as_ref().is_some_and(|l| l.allowlist)).then(|| view! { <span class="badge">"allowlist"</span> })}
                </div>
                <div class="row fl-url">
                    <span class="mono muted url" title=move || list.with(|l| l.as_ref().map(|l| l.url.clone()).unwrap_or_default())>
                        {move || list.with(|l| l.as_ref().map(|l| l.url.clone()).unwrap_or_default())}
                    </span>
                    <button type="button" class="icon-btn sm" aria-label="Copy the list's URL" on:click=copy_url><Icon name="copy" /></button>
                </div>
            </div>
            <div class="acts">
                <ConfirmButton large=true cancel=true label="Remove list" confirm_label="Remove list?" on_confirm=remove />
                <button type="button" class="btn" on:click=update>"Update"</button>
            </div>
        </div>
        {move || list.with(|l| l.as_ref().and_then(|l| l.last_error.clone())).map(|e| view! {
            <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{format!("The last update failed: {e}. The previous copy is still used.")}</span></div>
        })}
        <div class="row fl-hline">
            <span class="row">
                <Switch label="Trusted" text=Signal::derive(|| "Trusted".to_string())
                    checked=Signal::derive(move || list.with(|l| l.as_ref().is_some_and(|l| l.trusted)))
                    disabled=Signal::derive(move || list.with(|l| l.is_none()))
                    on_change=Callback::new(move |v: bool| set_flag.run((true, v))) />
                <Tip text="Lets this list rewrite pages and run scripts. Turn on only for lists you trust." label="About Trusted" />
            </span>
            <span class="row">
                <span class="muted">"Type"</span>
                <Segmented label="Type" class="sm" options=type_options
                    value=Signal::derive(move || if allowlist() { "allow".to_string() } else { "block".to_string() })
                    disabled=Signal::derive(move || list.with(|l| l.is_none()))
                    on_change=Callback::new(move |v: String| set_flag.run((false, v == "allow"))) />
                <Tip text="Blocklist: blocks what it lists. Allowlist: never blocks what it lists." label="About the list type" />
            </span>
        </div>
        {move || (waiting.get() > 0 && !list.with(|l| l.as_ref().is_some_and(|l| l.trusted))).then(|| view! {
            <div class="muted">
                <button type="button" class="lnk" on:click=move |_| { filter.set(LineFilter::NeedsTrust); comments.set(false); q.set(String::new()); }>
                    {waiting_text(waiting.get())}
                </button>
            </div>
        })}
        {move || (in_build.get() == Some(false) && list.with(|l| l.is_some())).then(|| {
            let off = list.with(|l| l.as_ref().is_some_and(|l| !l.enabled));
            view! {
                <div class="banner info" role="status"><Icon name="info" /><span class="bt">
                    {if off {
                        "This list is off. It is judged on its own, not in the current build, so nothing is marked as also in another list."
                    } else {
                        "This list changed since the last build. It is judged on its own, not in the current build, until the next build finishes."
                    }}
                </span></div>
            }
        })}
        {move || watch.building().then(|| view! {
            <div class="banner info" role="status"><Icon name="info" /><span class="bt">"A build is running. The counts below may change when it finishes."</span></div>
        })}
        {move || notice.get().map(|n| view! {
            <div class="banner info" role="status"><Icon name="info" /><span class="bt">{n}</span></div>
        })}
        <div class="card tk-card fl-sum">
            <div class="sumbar" role="group" aria-label="Rule outcomes">
                {move || counts.with(summary_bar).into_iter().map(|s| {
                    let (f, label, count) = (s.filter, s.label, s.count);
                    view! {
                        <button type="button" class=format!("c-{}", s.key) style=format!("flex:{} 1 0", s.weight)
                            aria-label=format!("{label}: {}. Filter", format_number(count as u64))
                            title=format!("{label}: {}", format_number(count as u64))
                            on:click=move |_| filter.update(|cur| *cur = toggle_filter(*cur, f))></button>
                    }
                }).collect_view()}
            </div>
            <div class="sumleg">
                {move || counts.with(summary_bar).into_iter().map(|s| {
                    let (f, label, count) = (s.filter, s.label, s.count);
                    view! {
                        <button type="button" aria-pressed=move || (filter.get() == f).to_string()
                            on:click=move |_| filter.update(|cur| *cur = toggle_filter(*cur, f))>
                            <i class=format!("c-{}", s.key)></i>{label}" "<b class="num">{format_number(count as u64)}</b>
                        </button>
                    }
                }).collect_view()}
            </div>
        </div>
        <div class="toolbar">
            <div class="search grow">
                <Icon name="search" />
                <label class="sr" for="lpq">"Search the list's rules"</label>
                <input id="lpq" class="input" placeholder="Search rules" autocomplete="off" maxlength="256"
                    value=q.get_untracked()
                    on:input=move |ev| {
                        let v = event_target_value(&ev);
                        debounce.set_value(Some(Timeout::new(250, move || q.set(v))));
                    } />
            </div>
            <Segmented class="flt lf" label="Show lines" options=line_options
                value=Signal::derive(move || filter.get().segment_value())
                counts=seg_counts
                on_change=Callback::new(move |v: String| filter.set(LineFilter::from_key(&v))) />
            <span class="tbr">
                <Switch label="Show comments" text=Signal::derive(|| "Show comments".to_string())
                    checked=comments on_change=Callback::new(move |v: bool| comments.set(v)) />
            </span>
        </div>
        <div class="fl-cq">
            <div class="lbox" id="fl-lbox">
                <div class="lrow lh" aria-hidden="true"><span>"Line"</span><span>"Rule"</span><span>"Status"</span><span>"Reason"</span></div>
                <Scroller feed=feed class="lscroll" id="fl-lines" label="List lines" no_foot=true>
                    {move || (feed.items.with(|v| v.is_empty()) && !feed.loading.get() && feed.error.get().is_none())
                        .then(|| view! { <div class="empty">"No lines match."</div> })}
                    <For each=move || numbered.get() key=|(i, l)| (*i, l.line)
                        children=move |(_, l)| view! { <LineRow line=l allowlist=allowlist() hl=hl names=names /> } />
                </Scroller>
            </div>
            <div class="vfoot fl-vfoot" aria-live="polite">
                <span>{move || showing_text(feed.items.with(|v| v.len()), feed.total.get())}</span>
                <span class="dim">{move || if feed.loading.get() { "Loading…" } else if feed.next.get().is_some() { "Scroll for more" } else { "End of list" }}</span>
            </div>
        </div>
    }
}

/// Scroll the lines box so that the row of source line `n` is in view (and the box on the page).
fn scroll_to_line(n: usize) {
    use wasm_bindgen::JsCast;
    let Some(doc) = web_sys::window().and_then(|w| w.document()) else {
        return;
    };
    let (Some(row), Some(scroll)) = (
        doc.query_selector(&format!("#fl-lines [data-line=\"{n}\"]"))
            .ok()
            .flatten(),
        doc.get_element_by_id("fl-lines"),
    ) else {
        return;
    };
    if let (Ok(row), Ok(scroll)) = (
        row.dyn_into::<web_sys::HtmlElement>(),
        scroll.clone().dyn_into::<web_sys::HtmlElement>(),
    ) {
        scroll.set_scroll_top((row.offset_top() - 40).max(0));
    }
    if let Some(b) = doc.get_element_by_id("fl-lbox") {
        b.scroll_into_view();
    }
}
