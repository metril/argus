//! My rules: the editor, Save in the card footer, and the per-line report from the classifier.

use api_types::ValidateRulesResponse;
use gloo_timers::callback::Timeout;
use leptos::prelude::*;
use leptos_router::hooks::use_navigate;
use wasm_bindgen::{closure::Closure, JsCast};

use super::build::nudge_build_poll;
use super::logic::{editor_status, is_problem, line_from_validate, pill_kind, rule_count, verdict};
use crate::api::ApiClient;
use crate::components::{Icon, Pill, Segmented};
use crate::state::use_app_state;

const LINE_PX: i32 = 19;

/// Ask before leaving the page while `dirty`: closing or reloading the tab (the browser's own
/// prompt) and in-app links (a banner with Leave / Keep editing).
#[component]
fn LeaveGuard(dirty: RwSignal<bool>) -> impl IntoView {
    let navigate = use_navigate();
    let pending = RwSignal::new(Option::<String>::None);
    let unload = window_event_listener_untyped("beforeunload", move |ev: web_sys::Event| {
        if dirty.try_get_untracked().unwrap_or(false) {
            ev.prevent_default();
        }
    });
    // Capture phase, so it runs before the router follows the link.
    let click = Closure::<dyn FnMut(web_sys::MouseEvent)>::new(move |ev: web_sys::MouseEvent| {
        if !dirty.try_get_untracked().unwrap_or(false) || ev.default_prevented() {
            return;
        }
        let href = ev
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
            .and_then(|e| e.closest("a[href]").ok().flatten())
            .and_then(|a| a.get_attribute("href"));
        if let Some(h) = href.filter(|h| h.starts_with('/') && !h.starts_with("//")) {
            ev.prevent_default();
            ev.stop_propagation();
            pending.set(Some(h));
        }
    });
    if let Some(w) = web_sys::window() {
        let _ = w.add_event_listener_with_callback_and_bool(
            "click",
            click.as_ref().unchecked_ref(),
            true,
        );
    }
    let holder = StoredValue::new_local(Some((unload, click)));
    on_cleanup(move || {
        holder.try_update_value(|h| {
            if let Some((u, c)) = h.take() {
                u.remove();
                if let Some(w) = web_sys::window() {
                    let _ = w.remove_event_listener_with_callback_and_bool(
                        "click",
                        c.as_ref().unchecked_ref(),
                        true,
                    );
                }
            }
        });
    });
    view! {
        {move || pending.get().map(|to| {
            let navigate = navigate.clone();
            view! {
                <div class="banner warn" role="alertdialog" aria-label="Unsaved rules">
                    <Icon name="alert" />
                    <span class="bt"><b>"You have unsaved rules."</b>" Leave without saving them?"</span>
                    <span class="ba">
                        <button type="button" class="btn" on:click=move |_| pending.set(None)>"Keep editing"</button>
                        <button type="button" class="btn danger" on:click=move |_| {
                            dirty.set(false);
                            pending.set(None);
                            navigate(&to, Default::default());
                        }>"Leave"</button>
                    </span>
                </div>
            }
        })}
    }
}

#[component]
pub fn MyRulesTab(dirty: RwSignal<bool>) -> impl IntoView {
    let app = use_app_state();
    let text = RwSignal::new(String::new());
    let saved = RwSignal::new(String::new());
    let etag = RwSignal::new(Option::<String>::None);
    let load_err = RwSignal::new(Option::<String>::None);
    let save_err = RwSignal::new(Option::<String>::None);
    let conflict = RwSignal::new(false);
    let saving = RwSignal::new(false);
    let loaded = RwSignal::new(false);
    let report = RwSignal::new(Option::<ValidateRulesResponse>::None);
    let report_err = RwSignal::new(Option::<String>::None);
    let only_issues = RwSignal::new(false);
    let ta: NodeRef<leptos::html::Textarea> = NodeRef::new();
    let debounce = StoredValue::new_local(None::<Timeout>);
    let seq = StoredValue::new(0u32);

    Effect::new(move |_| dirty.set(text.get() != saved.get()));

    let check = move || {
        let t = text.get_untracked();
        let n = seq.get_value() + 1;
        seq.set_value(n);
        if t.trim().is_empty() {
            report.set(None);
            report_err.set(None);
            return;
        }
        wasm_bindgen_futures::spawn_local(async move {
            let r = ApiClient::new().validate_my_rules(&t).await;
            if seq.get_value() != n {
                return;
            }
            match r {
                Ok(r) => {
                    let _ = report.try_set(Some(r));
                    let _ = report_err.try_set(None);
                }
                Err(e) => {
                    let _ = report_err.try_set(Some(format!(
                        "The rules could not be checked: {}",
                        e.text()
                    )));
                }
            }
        });
    };

    let load = move || {
        wasm_bindgen_futures::spawn_local(async move {
            match ApiClient::new().get_custom_rules().await {
                Ok((resp, tag)) => {
                    let _ = text.try_set(resp.rules.clone());
                    let _ = saved.try_set(resp.rules);
                    let _ = etag.try_set(tag);
                    let _ = load_err.try_set(None);
                    let _ = conflict.try_set(false);
                    let _ = save_err.try_set(None);
                    check();
                }
                Err(e) => {
                    let _ = load_err.try_set(Some(format!(
                        "Your rules could not be loaded: {}",
                        e.text()
                    )));
                }
            }
            let _ = loaded.try_set(true);
        });
    };
    load();

    let save = {
        let app = app.clone();
        move |_| {
            saving.set(true);
            save_err.set(None);
            let (rules, tag) = (
                text.get_untracked(),
                etag.get_untracked().unwrap_or_default(),
            );
            let app = app.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().update_custom_rules(&rules, &tag).await {
                    Ok((_, new_tag)) => {
                        etag.set(new_tag);
                        saved.set(rules);
                        conflict.set(false);
                        nudge_build_poll();
                        app.success("Rules saved, engine recompiling");
                    }
                    Err(crate::api::ApiError::Conflict(m)) => {
                        let _ = m;
                        conflict.set(true);
                    }
                    Err(e) => {
                        save_err.set(Some(format!("The rules could not be saved: {}", e.text())))
                    }
                }
                saving.set(false);
            });
        }
    };

    let go_to_line = move |n: usize| {
        let Some(el) = ta.get_untracked() else { return };
        let Some((s, e)) = super::logic::line_span(&text.get_untracked(), n) else {
            return;
        };
        let _ = el.focus();
        let _ = el.set_selection_range(s, e);
        el.set_scroll_top(((n as i32 - 3).max(0)) * LINE_PX);
    };

    let rows = Signal::derive(move || {
        report.with(|r| {
            r.as_ref()
                .map(|r| {
                    r.lines
                        .iter()
                        .map(|l| {
                            let ll = line_from_validate(l);
                            (ll.line, is_problem(&ll), ll)
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        })
    });
    let problems = Signal::derive(move || rows.with(|r| r.iter().filter(|x| x.1).count()));
    let seg_value =
        Signal::derive(move || if only_issues.get() { "issues" } else { "all" }.to_string());
    let seg_counts = Signal::derive(move || vec![rows.with(|r| r.len()), problems.get()]);

    view! {
        <LeaveGuard dirty=dirty />
        {move || load_err.get().map(|e| view! {
            <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{e}</span>
                <span class="ba"><button type="button" class="btn" on:click=move |_| load()>"Retry"</button></span></div>
        })}
        <div class="card tk-card">
            <div class="row"><b>"My rules"</b><span class="muted">"One rule per line. Lines starting with ! are comments."</span></div>
            <label class="sr" for="crText">"My rules"</label>
            <textarea id="crText" class="input ed" node_ref=ta rows="12" spellcheck="false"
                placeholder="||ads.example^\n@@||good.example^\nexample.com##.sponsored"
                prop:value=move || text.get()
                on:input=move |ev| {
                    text.set(event_target_value(&ev));
                    debounce.set_value(Some(Timeout::new(450, check)));
                }></textarea>
            {move || conflict.get().then(|| view! {
                <div class="banner warn" role="alert"><Icon name="alert" />
                    <span class="bt"><b>"These rules changed somewhere else."</b>" Reloading replaces what you typed with the saved version."</span>
                    <span class="ba">
                        <button type="button" class="btn" on:click=move |_| conflict.set(false)>"Keep editing"</button>
                        <button type="button" class="btn" on:click=move |_| load()>"Reload"</button>
                    </span></div>
            })}
            {move || save_err.get().map(|e| view! { <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{e}</span></div> })}
            <div class="card-footer">
                <span class="dim" aria-live="polite">{move || editor_status(rule_count(&text.get()), report.with(|r| r.as_ref().map(|_| problems.get())), dirty.get())}</span>
                <button type="button" class="btn primary" disabled=move || saving.get() || !dirty.get() || !loaded.get() on:click=save>
                    {move || if saving.get() { "Saving…" } else { "Save" }}
                </button>
            </div>
        </div>
        <div class="row fl-rephead">
            <span class="sec-t">"Per-line report"</span>
            <span class="tbr">
                <Segmented label="Show report lines" options=vec![("all".to_string(), "All".to_string()), ("issues".to_string(), "Need attention".to_string())]
                    value=seg_value counts=seg_counts
                    on_change=Callback::new(move |v: String| only_issues.set(v == "issues")) />
            </span>
        </div>
        {move || report_err.get().map(|e| view! { <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{e}</span></div> })}
        <div class="fl-cq">
            <div class="lbox rbox" role="region" aria-label="Per-line report" tabindex="0">
                {move || {
                    let only = only_issues.get();
                    let shown: Vec<_> = rows.get().into_iter().filter(|r| !only || r.1).collect();
                    if shown.is_empty() {
                        let msg = if report.with(|r| r.is_none()) { "Type a rule to see how it is read." } else if only { "Every rule is fine." } else { "No rules." };
                        return view! { <div class="empty">{msg}</div> }.into_any();
                    }
                    shown.into_iter().map(|(n, _, l)| {
                        let v = verdict(&l, false);
                        let rule = l.rule.clone();
                        let bad = v.tone != super::logic::Tone::None;
                        let tone_bad = v.tone == super::logic::Tone::Bad;
                        view! {
                            <div class="lrow rline" class:is-bad=tone_bad class:is-warn=bad && !tone_bad>
                                <button type="button" class="ln mono lnbtn" aria-label=format!("Go to line {n} in the editor") on:click=move |_| go_to_line(n)>{n}</button>
                                <code title=l.rule.clone() on:click=move |_| go_to_line(n)>{rule}</code>
                                <span class="ls"><Pill kind=pill_kind(v.pill) text=v.pill /></span>
                                <span class="why muted">{v.text.clone()}</span>
                            </div>
                        }
                    }).collect_view().into_any()
                }}
            </div>
        </div>
    }
}
