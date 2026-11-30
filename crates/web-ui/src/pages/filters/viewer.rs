//! One list's page (`/filters/:id`): header, settings line, summary bar and every source line
//! with what the build made of it.

use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use api_types::{ListLine, ListLinesPage};
use gloo_timers::callback::Timeout;
use leptos::prelude::*;
use leptos_router::hooks::{use_navigate, use_params_map};

use super::build::{nudge_build_poll, watch_build, BuildWatch};
use super::logic::{
    cap_q, digits_only, fetch_error_text, parse_line_anchor, pill_kind, segment_counts,
    summary_bar, toggle_filter, verdict, waiting_text, LineFilter, RowStatus, Tone, ViewerKey,
};
use super::window::{box_height, cap_for_window, wanted, Chunk, Geometry, Need, Window, PAGE};
use super::{
    focus_soon,
    lists::{remember_open, restore_list},
};
use crate::api::filters::{FilterList, LineSeek};
use crate::api::{ApiClient, ApiError};
use crate::components::{ConfirmButton, Icon, Layout, Pill, Segmented, Switch, Tip, TipLabel};
use crate::pages::vlist::{query_get, query_set};
use crate::state::{use_app_state, Toast};
use crate::utils::{copy_text, format_number};

const ROW_WIDE: f64 = 36.0;
const ROW_NARROW: f64 = 88.0;
/// Width of the lines box under which rows stack (matches the CSS container query).
const NARROW_PX: i32 = 640;
const SKELETON_ROWS: usize = 10;

/// The tallest the lines box may be in this window.
fn window_cap() -> f64 {
    web_sys::window()
        .and_then(|w| w.inner_height().ok())
        .and_then(|h| h.as_f64())
        .map_or(560.0, cap_for_window)
}

/// Why a page is being fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Intent {
    /// The list, the filter or the search changed: start over.
    Restart,
    /// Go to a source line (a deep link, the Go to line box, a "Same as line N" link).
    Seek,
    /// The view moved far from the loaded pages.
    Jump,
    Next,
    Prev,
}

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

/// Fetch the name of a list a line points at ("Also in <name>"), once.
fn ensure_name(names: RwSignal<HashMap<String, String>>, id: &str) {
    if names.with_untracked(|m| m.contains_key(id)) {
        return;
    }
    let id = id.to_string();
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

/// One line of the list, or a placeholder while its page loads.
#[component]
fn LineRow(
    line: Option<ListLine>,
    own_id: String,
    allowlist: bool,
    hl: RwSignal<Option<usize>>,
    names: RwSignal<HashMap<String, String>>,
    goto: Callback<usize>,
) -> impl IntoView {
    let Some(line) = line else {
        return view! {
            <div class="lrow sk" aria-hidden="true">
                <span class="ln"><i></i></span><code><i></i></code><span class="ls"><i></i></span><span class="why"><i></i></span>
            </div>
        }
        .into_any();
    };
    let v = verdict(&line, allowlist, &own_id);
    let open = RwSignal::new(false);
    let n = line.line;
    let rule = line.rule.clone();
    let rule_title = line.rule.clone();
    let also = v.also_in.clone();
    let same = v.same_as;
    let text = v.text.clone();
    let title_text = v.raw.clone();
    let tone = v.tone;
    let covered = line.status == "covered";
    if let Some(id) = &also {
        ensure_name(names, id);
    }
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
                {match (also, same) {
                    (_, Some(first)) => view! {
                        <a class="lnk" href=format!("#L{first}") on:click=move |ev: web_sys::MouseEvent| {
                            ev.prevent_default();
                            goto.run(first);
                        }>{format!("Same as line {first}")}</a>
                    }.into_any(),
                    (Some(lid), None) => {
                        let href = format!("/filters/{lid}");
                        let lid2 = lid.clone();
                        view! {
                            {if covered { "Also covered by " } else { "Also in " }}
                            <a class="lnk" href=href on:click=move |_| remember_open(&lid2)>{move || names.with(|m| m.get(&lid).cloned().unwrap_or_else(|| lid.clone()))}</a>
                        }.into_any()
                    }
                    (None, None) => view! { {text} }.into_any(),
                }}
            </span>
        </div>
    }
    .into_any()
}

/// Put `#L<n>` in the address bar without adding a history entry.
fn set_hash(n: Option<usize>) {
    let Some(w) = web_sys::window() else { return };
    let loc = w.location();
    let (Ok(path), Ok(search)) = (loc.pathname(), loc.search()) else {
        return;
    };
    let url = match n {
        Some(n) => format!("{path}{search}#L{n}"),
        None => format!("{path}{search}"),
    };
    if let Ok(h) = w.history() {
        let _ = h.replace_state_with_url(&wasm_bindgen::JsValue::NULL, "", Some(&url));
        crate::components::tabs::remember_url(&url);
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
    let q0 = cap_q(&query_get("q").unwrap_or_default());
    let q = RwSignal::new(q0.clone());
    let q_text = RwSignal::new(q0);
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
    let keep_target = StoredValue::new_local(false);
    let first_key = StoredValue::new_local(true);
    let target = RwSignal::new(
        web_sys::window()
            .and_then(|w| w.location().hash().ok())
            .and_then(|h| parse_line_anchor(&h)),
    );
    // Trusted / Type: one change at a time; Type waits for a confirmation.
    let flag_busy = RwSignal::new(false);
    let pending_type = RwSignal::new(Option::<bool>::None);

    // The window onto the lines.
    let win = RwSignal::new(Window::default());
    let first = RwSignal::new((0usize, 0.0f64));
    let view_h = RwSignal::new(560.0f64);
    // The tallest the lines box may be; its real height is its rows up to this.
    let cap_h = RwSignal::new(window_cap());
    let narrow = RwSignal::new(false);
    let inflight = RwSignal::new(false);
    let err = RwSignal::new(Option::<String>::None);
    let no_text = RwSignal::new(false);
    let gen = StoredValue::new_local(0u64);
    let failed = StoredValue::new_local(None::<(LineSeek, Intent)>);
    let prog_top = StoredValue::new_local(-100.0f64);
    let jump_t = StoredValue::new_local(None::<Timeout>);
    let scroll_ref: NodeRef<leptos::html::Div> = NodeRef::new();
    let box_ref: NodeRef<leptos::html::Div> = NodeRef::new();

    let row_h = Signal::derive(move || if narrow.get() { ROW_NARROW } else { ROW_WIDE });
    let geom = move |total: usize| Geometry {
        total,
        row_h: row_h.get_untracked(),
        view_h: view_h.get_untracked(),
    };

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

    let key = {
        let id = id.clone();
        Memo::new(move |_| {
            ViewerKey::new(&id, filter.get(), comments.get(), &q.get(), restarts.get())
        })
    };

    let say = move |msg: String| {
        notice.set(Some(msg));
        notice_t.set_value(Some(Timeout::new(8000, move || {
            let _ = notice.try_set(None);
        })));
    };

    // Put the top of the view on row `pos` (programmatic: not a user scroll).
    let scroll_to = move |pos: usize, total: usize, reveal: bool| {
        let g = geom(total);
        let top = g.scroll_for(pos);
        prog_top.set_value(top);
        first.set(g.top_row(top));
        // The scroll space grows when the new total is rendered: set the position after that.
        Timeout::new(40, move || {
            if let Some(el) = scroll_ref.get_untracked() {
                let el: web_sys::HtmlElement = el.into();
                el.set_scroll_top(top as i32);
            }
            if let Some(b) = box_ref.get_untracked().filter(|_| reveal) {
                let b: web_sys::HtmlElement = b.into();
                b.scroll_into_view();
            }
        })
        .forget();
    };

    type RunFn = Rc<dyn Fn(LineSeek, Intent)>;
    let run_cell: StoredValue<Option<RunFn>, LocalStorage> = StoredValue::new_local(None);
    let run: RunFn = {
        let id = id.clone();
        Rc::new(move |seek: LineSeek, intent: Intent| {
            if inflight.get_untracked() && matches!(intent, Intent::Next | Intent::Prev) {
                return;
            }
            if !matches!(intent, Intent::Next | Intent::Prev) {
                gen.update_value(|g| *g += 1);
            }
            let g = gen.get_value();
            inflight.set(true);
            err.set(None);
            let (k, id, seek2) = (key.get_untracked(), id.clone(), seek.clone());
            wasm_bindgen_futures::spawn_local(async move {
                let r = ApiClient::new()
                    .list_lines(&id, &k.status, &k.q, &seek2, PAGE as u32)
                    .await;
                if gen.try_get_value() != Some(g) {
                    return;
                }
                let _ = inflight.try_set(false);
                match r {
                    Ok(p) => {
                        let _ = failed.try_set_value(None);
                        let ListLinesPage {
                            items,
                            total,
                            offset,
                            prev_cursor,
                            next_cursor,
                            counts: c,
                            in_build: ib,
                            ..
                        } = p;
                        let _ = counts.try_set(c);
                        let _ = in_build.try_set(Some(ib));
                        let chunk = Chunk {
                            start: offset,
                            items,
                            prev: prev_cursor,
                            next: next_cursor,
                        };
                        match intent {
                            Intent::Restart | Intent::Seek | Intent::Jump => {
                                let line = match seek2 {
                                    LineSeek::FromLine(t) => Some(t),
                                    _ => None,
                                };
                                let hit = line.is_some_and(|t| {
                                    chunk.items.first().is_some_and(|l| l.line == t)
                                });
                                let pos = chunk.start;
                                let _ = win.try_update(|w| w.replace(chunk, total));
                                match line {
                                    Some(t) if hit => {
                                        target.set(None);
                                        hl.set(Some(t));
                                        scroll_to(pos.saturating_sub(1), total, true);
                                    }
                                    Some(t) => {
                                        // Not there under this filter: show everything once.
                                        let narrowed = filter.get_untracked() != LineFilter::All
                                            || !comments.get_untracked()
                                            || !q.get_untracked().is_empty();
                                        if narrowed && !retried.get_value() {
                                            retried.set_value(true);
                                            keep_target.set_value(true);
                                            target.set(Some(t));
                                            filter.set(LineFilter::All);
                                            comments.set(true);
                                            q.set(String::new());
                                            q_text.set(String::new());
                                        } else {
                                            target.set(None);
                                            say(format!("Line {t} is not in this list."));
                                            scroll_to(pos, total, false);
                                        }
                                    }
                                    None if intent == Intent::Restart => scroll_to(0, total, false),
                                    None => {}
                                }
                            }
                            Intent::Next | Intent::Prev => {
                                let focus = first.get_untracked().0;
                                let joined = win
                                    .try_update(|w| {
                                        if intent == Intent::Next {
                                            w.append(chunk, total, focus)
                                        } else {
                                            w.prepend(chunk, total, focus)
                                        }
                                    })
                                    .unwrap_or(true);
                                if !joined {
                                    // The list moved under us: take the view's position afresh.
                                    if let Some(f) = run_cell.get_value() {
                                        f(LineSeek::Offset(focus), Intent::Jump);
                                    }
                                }
                            }
                        }
                    }
                    Err(e) if e.code() == Some("lines_changed") => {
                        let _ = notice.try_set(Some(
                            "The list was rebuilt, so the lines were loaded again.".into(),
                        ));
                        let at = first.get_untracked().0;
                        if let Some(f) = run_cell.get_value() {
                            f(LineSeek::Offset(at.saturating_sub(10)), Intent::Jump);
                        }
                    }
                    Err(ApiError::NotFound(_)) if intent == Intent::Restart => {
                        let _ = no_text.try_set(true);
                        let _ = win.try_set(Window::default());
                    }
                    Err(e) => {
                        let _ = failed.try_set_value(Some((seek, intent)));
                        let _ = err.try_set(Some(e.text()));
                    }
                }
            });
        })
    };
    run_cell.set_value(Some(run.clone()));
    let run_now = move |seek: LineSeek, intent: Intent| {
        if let Some(f) = run_cell.get_value() {
            f(seek, intent);
        }
    };

    // Start over when the list, filter, search or comments switch change. A deep link survives
    // only the one change this page makes itself (clearing a filter that hides the line).
    Effect::new(move |_| {
        let _ = key.get();
        let keep = keep_target.get_value();
        keep_target.set_value(false);
        if !first_key.get_value() && !keep {
            target.set(None);
            hl.set(None);
        }
        first_key.set_value(false);
        gen.update_value(|g| *g += 1);
        win.set(Window::default());
        first.set((0, 0.0));
        err.set(None);
        no_text.set(false);
        let seek = target
            .get_untracked()
            .map_or(LineSeek::First, LineSeek::FromLine);
        run_now(seek, Intent::Restart);
    });

    // Fetch what the view needs: the next or previous page, or a seek when it is far away.
    Effect::new(move |_| {
        let (f, _) = first.get();
        let _ = (view_h.get(), row_h.get());
        if inflight.get() || err.with(|e| e.is_some()) {
            return;
        }
        let vis = geom(0).visible();
        let (a, b) = wanted(f, vis);
        match win.with(|w| w.need(a, b)) {
            Need::Nothing => jump_t.set_value(None),
            Need::Next(c) => run_now(LineSeek::Cursor(c), Intent::Next),
            Need::Prev(c) => run_now(LineSeek::Cursor(c), Intent::Prev),
            Need::Jump(p) => {
                // The view is still being dragged: ask once it settles.
                jump_t.set_value(Some(Timeout::new(120, move || {
                    if !inflight.get_untracked() {
                        run_now(LineSeek::Offset(p), Intent::Jump);
                    }
                })));
            }
        }
    });

    let on_scroll = move |_| {
        let Some(el) = scroll_ref.get_untracked() else {
            return;
        };
        let el: web_sys::HtmlElement = el.into();
        let top = el.scroll_top() as f64;
        if (top - prog_top.get_value()).abs() > 2.0 && target.get_untracked().is_some() {
            target.set(None);
        }
        let total = win.with_untracked(|w| w.total);
        first.set(geom(total).top_row(top));
    };
    let measure = move || {
        if let Some(b) = box_ref.get_untracked() {
            let b: web_sys::HtmlElement = b.into();
            // The box sits inside a 1px border; the container query sees the width without it.
            narrow.set(b.client_width() + 2 <= NARROW_PX);
        }
        cap_h.set(window_cap());
    };
    let resize = window_event_listener(leptos::ev::resize, move |_| measure());
    let resize = StoredValue::new_local(Some(resize));
    Timeout::new(0, measure).forget();
    let collapsed = app.collapsed;
    Effect::new(move |_| {
        collapsed.track();
        Timeout::new(250, measure).forget();
    });

    // Go to a source line: one request, then scroll and highlight.
    let goto = Callback::new(move |n: usize| {
        if n == 0 {
            return;
        }
        retried.set_value(false);
        hl.set(None);
        target.set(Some(n));
        set_hash(Some(n));
        run_now(LineSeek::FromLine(n), Intent::Seek);
    });
    let goto_text = RwSignal::new(String::new());
    let submit_goto = move || {
        if let Ok(n) = goto_text.get_untracked().trim().parse::<usize>() {
            goto.run(n);
        }
    };

    // A new #L anchor in the address bar (same page).
    let hash_h = window_event_listener(leptos::ev::hashchange, move |_| {
        if let Some(n) = web_sys::window()
            .and_then(|w| w.location().hash().ok())
            .and_then(|h| parse_line_anchor(&h))
        {
            goto.run(n);
        }
    });
    let hash_h = StoredValue::new_local(Some(hash_h));
    on_cleanup(move || {
        hash_h.try_update_value(|h| {
            if let Some(h) = h.take() {
                h.remove();
            }
        });
        resize.try_update_value(|h| {
            if let Some(h) = h.take() {
                h.remove();
            }
        });
        gen.try_update_value(|g| *g += 1);
    });

    // URL state: ?f=&q=&c=1 (the #L anchor stays).
    Effect::new(move |_| {
        let f = filter.get();
        query_set(&[
            ("f", (f != LineFilter::All).then(|| f.key().to_string())),
            ("q", Some(q.get())),
            ("c", comments.get().then(|| "1".to_string())),
        ]);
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
        let app = app.clone();
        let id = id.clone();
        Callback::new(move |(trust, v): (bool, bool)| {
            if flag_busy.get_untracked() {
                return;
            }
            flag_busy.set(true);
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
                        let _ = pending_rebuild.try_set(true);
                        nudge_build_poll();
                    }
                    Err(e) => app.error(format!("Failed to update the list: {}", e.text())),
                }
                let _ = flag_busy.try_set(false);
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
                                        restore_list(
                                            app2.clone(),
                                            f2.clone(),
                                            Callback::new(|()| {}),
                                        )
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
    let seg_counts = Signal::derive(move || {
        counts.with(|c| {
            if c.is_empty() {
                Vec::new()
            } else {
                segment_counts(c, comments.get())
            }
        })
    });
    let waiting = Memo::new(move |_| counts.with(|c| c.get("needs_trust").copied().unwrap_or(0)));
    let allowlist = move || list.with(|l| l.as_ref().is_some_and(|l| l.allowlist));
    let type_now = move || if allowlist() { "allow" } else { "block" };
    let counted = Memo::new(move |_| counts.with(|c| !c.is_empty()));

    // The rows in view: loaded lines, or placeholders for pages still on the way.
    let top_row = Memo::new(move |_| first.get().0);
    let rows = move || {
        let f = top_row.get();
        let total = win.with(|w| w.total);
        let vis = Geometry {
            total,
            row_h: row_h.get(),
            view_h: view_h.get(),
        }
        .visible();
        (f..(f + vis).min(total))
            .map(|pos| (pos, win.with(|w| w.get(pos).cloned())))
            .collect::<Vec<_>>()
    };
    let space_px = move || {
        let total = win.with(|w| w.total);
        Geometry {
            total,
            row_h: row_h.get(),
            view_h: view_h.get(),
        }
        .space_px()
    };
    let show_skeleton =
        move || win.with(|w| w.is_empty()) && err.with(|e| e.is_none()) && !no_text.get();
    // The box is as tall as its rows (placeholders while loading), up to the cap.
    Effect::new(move |_| {
        let total = win.with(|w| w.total);
        let rows = if total == 0 && show_skeleton() {
            SKELETON_ROWS
        } else {
            total
        };
        view_h.set(box_height(rows, row_h.get(), cap_h.get()));
    });
    // Back from the hidden "never downloaded" state the box has to be measured again.
    Effect::new(move |_| {
        if !no_text.get() {
            Timeout::new(0, measure).forget();
        }
    });
    let empty_msg = move || {
        if no_text.get() {
            Some("There are no lines yet: the list has not been downloaded.")
        } else if win.with(|w| w.is_empty() && w.total == 0)
            && !inflight.get()
            && err.with(|e| e.is_none())
        {
            Some("No lines match.")
        } else {
            None
        }
    };
    let own_id = id.clone();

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
                    {move || list.with(|l| l.as_ref().is_some_and(|l| l.trusted)).then(|| view! { <Tip badge="Trusted" text="Can rewrite pages and run scripts." /> })}
                    {move || list.with(|l| l.as_ref().is_some_and(|l| l.allowlist)).then(|| view! { <span class="badge">"Allowlist"</span> })}
                </div>
                <div class="row fl-url">
                    <span class="mono muted url" title=move || list.with(|l| l.as_ref().map(|l| l.url.clone()).unwrap_or_default())>
                        {move || list.with(|l| l.as_ref().map(|l| l.url.clone()).unwrap_or_default())}
                    </span>
                    <button type="button" class="icon-btn sm" aria-label="Copy the list's URL" on:click=copy_url><Icon name="copy" /></button>
                </div>
            </div>
            <div class="acts">
                <ConfirmButton large=true label="Remove list" confirm_label="Remove list?" on_confirm=remove />
                <button type="button" class="btn" on:click=update>"Update"</button>
            </div>
        </div>
        <div class="fl-hline">
            <span class="tl">
                <Switch label="Trusted" text=Signal::derive(|| "Trusted".to_string())
                    checked=Signal::derive(move || list.with(|l| l.as_ref().is_some_and(|l| l.trusted)))
                    disabled=Signal::derive(move || flag_busy.get() || list.with(|l| l.is_none()))
                    on_change=Callback::new(move |v: bool| set_flag.run((true, v))) />
                <Tip text="Turn on only for lists you trust: they can rewrite pages and run scripts." label="About Trusted" />
            </span>
            <span class="fl-grp">
                <TipLabel text="Type" tip="A blocklist blocks what it lists; an allowlist always lets it through." tip_label="About the list type" />
                <Segmented label="Type" class="sm" options=type_options
                    value=Signal::derive(move || match pending_type.get() {
                        Some(true) => "allow".to_string(),
                        Some(false) => "block".to_string(),
                        None => type_now().to_string(),
                    })
                    disabled=Signal::derive(move || flag_busy.get() || list.with(|l| l.is_none()))
                    on_change=Callback::new(move |v: String| {
                        // Choosing only proposes the change; nothing is saved until it is confirmed.
                        let want = v == "allow";
                        pending_type.set((want != allowlist()).then_some(want));
                    }) />
            </span>
        </div>
        {move || pending_type.get().map(|to_allow| view! {
            <div class="banner warn" role="alertdialog" aria-label="Change the list type">
                <Icon name="alert" />
                <span class="bt">{if to_allow {
                    "Every rule in this list becomes an exception: it will stop blocking and start allowing."
                } else {
                    "Every exception in this list becomes a blocking rule: it will stop allowing and start blocking."
                }}</span>
                <span class="ba">
                    <button type="button" class="btn" on:click=move |_| pending_type.set(None)>"Cancel"</button>
                    <button type="button" class="btn primary" disabled=move || flag_busy.get() on:click=move |_| {
                        pending_type.set(None);
                        set_flag.run((false, to_allow));
                    }>{if to_allow { "Change to Allowlist" } else { "Change to Blocklist" }}</button>
                </span>
            </div>
        })}
        {move || list.with(|l| l.as_ref().and_then(|l| l.last_error.clone().map(|e| (e, l.last_updated.is_some())))).map(|(e, had_copy)| view! {
            <div class="banner err" role="alert" title=e.clone()><Icon name="alert" /><span class="bt">
                {format!("{} {}", fetch_error_text(&e), if had_copy { "The previous copy is still used." } else { "Never downloaded." })}
            </span></div>
        })}
        {move || (waiting.get() > 0 && !list.with(|l| l.as_ref().is_some_and(|l| l.trusted))).then(|| view! {
            <div class="muted">
                <button type="button" class="lnk" on:click=move |_| { filter.set(LineFilter::NeedsTrust); comments.set(false); q.set(String::new()); q_text.set(String::new()); }>
                    {waiting_text(waiting.get())}
                </button>
            </div>
        })}
        {move || list.with(|l| l.as_ref().and_then(super::logic::scriptlets_missing_text)).map(|t| view! {
            <div class="muted">{t}" "<span class="dim">"Their rules are left out until the scriptlet library has them."</span></div>
        })}
        {move || (in_build.get() == Some(false) && list.with(|l| l.is_some())).then(|| {
            let off = list.with(|l| l.as_ref().is_some_and(|l| !l.enabled));
            view! {
                <div class="banner info" role="status"><Icon name="info" /><span class="bt">
                    {if off {
                        "This list is off. It is judged on its own, not in the current build, so nothing is marked as a duplicate."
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
        {move || no_text.get().then(|| view! {
            <div class="card tk-card fl-never" role="status">
                <b>"No rules yet."</b>
                <span class="muted">"This list has never downloaded. Update tries again."</span>
            </div>
        })}
        <div class="fl-body" hidden=move || no_text.get()>
        <div class="card tk-card fl-sum">
            <div class="sumbar" role="group" aria-label="Rule outcomes">
                {move || counts.with(summary_bar).into_iter().filter(|s| s.count > 0).map(|s| {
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
                            <i class=format!("c-{}", s.key)></i>{label}" "<b class="num">{move || if counted.get() { format_number(count as u64) } else { "\u{2013}".to_string() }}</b>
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
                    prop:value=move || q_text.get()
                    on:input=move |ev| {
                        let v = event_target_value(&ev);
                        q_text.set(v.clone());
                        debounce.set_value(Some(Timeout::new(250, move || q.set(cap_q(&v)))));
                    } />
            </div>
            <Segmented class="flt" label="Show lines" options=line_options
                value=Signal::derive(move || filter.get().segment_value())
                counts=seg_counts
                on_change=Callback::new(move |v: String| filter.set(LineFilter::from_key(&v))) />
            <span class="tbr fl-tbr">
                <div class="goto">
                    <label class="sr" for="lgoto">"Go to line"</label>
                    <input id="lgoto" class="input mono" type="text" inputmode="numeric" autocomplete="off" placeholder="Go to line"
                        prop:value=move || goto_text.get()
                        on:input=move |ev| goto_text.set(digits_only(&event_target_value(&ev)))
                        on:keydown=move |ev: web_sys::KeyboardEvent| if ev.key() == "Enter" { ev.prevent_default(); submit_goto() } />
                </div>
                <Switch label="Show comments" text=Signal::derive(|| "Show comments".to_string())
                    checked=comments on_change=Callback::new(move |v: bool| comments.set(v)) />
            </span>
        </div>
        <div class="fl-cq">
            <div class="lbox" id="fl-lbox" node_ref=box_ref>
                <div class="lrow lh" aria-hidden="true"><span>"Line"</span><span>"Rule"</span><span>"Status"</span><span>"Reason"</span></div>
                <div class="lscroll" id="fl-lines" node_ref=scroll_ref tabindex="0" role="region" aria-label="List lines"
                    style=move || format!("height:{}px", view_h.get())
                    on:scroll=on_scroll>
                    <div class="lspace" style=move || format!("height:{}px", space_px())>
                        <div class="lview" style=move || format!("height:{}px;--lh:{}px", space_px().min(view_h.get()), row_h.get())>
                            <div class="lrows" style=move || format!("transform:translateY(-{}px)", first.get().1 * row_h.get())>
                                {move || show_skeleton().then(|| (0..SKELETON_ROWS).map(|_| view! {
                                    <LineRow line=None own_id=String::new() allowlist=false hl=hl names=names goto=goto />
                                }).collect_view())}
                                <For each=rows key=|(pos, l)| (*pos, l.as_ref().map(|l| (l.line, l.status.clone())))
                                    children={
                                        let own_id = own_id.clone();
                                        move |(_, l)| view! { <LineRow line=l own_id=own_id.clone() allowlist=allowlist() hl=hl names=names goto=goto /> }
                                    } />
                            </div>
                        </div>
                    </div>
                </div>
                {move || empty_msg().map(|m| view! { <div class="empty">{m}</div> })}
                {move || err.get().map(|msg| view! {
                    <div class="lerr" role="alert">
                        <Icon name="alert" />
                        <span class="bt">{format!("Couldn't load the lines: {msg}")}</span>
                        <button type="button" class="btn sm" on:click=move |_| {
                            err.set(None);
                            if let Some((seek, intent)) = failed.get_value() {
                                run_now(seek, intent);
                            }
                        }>"Retry"</button>
                    </div>
                })}
            </div>
            {move || err.with(|e| e.is_none()).then(|| view! {
            <div class="vfoot fl-vfoot" aria-live="polite">
                <span>{move || {
                    let total = win.with(|w| w.total);
                    let f = top_row.get();
                    let vis = Geometry { total, row_h: row_h.get(), view_h: view_h.get() }.visible();
                    super::logic::range_text(f, (f + vis).min(total), total)
                }}</span>
                <span class="dim">{move || {
                    let total = win.with(|w| w.total);
                    let end = top_row.get() + Geometry { total, row_h: row_h.get(), view_h: view_h.get() }.visible() >= total;
                    if total > 0 && end { "End of list" } else if total > 0 { "Scroll for more" } else { "" }
                }}</span>
            </div>
            })}
        </div>
        </div>
    }
}
