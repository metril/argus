//! My rules: the editor, Save in the card footer, and the per-line report from the classifier.

use super::build::nudge_build_poll;
use super::logic::{editor_status, is_problem, line_from_validate, pill_kind, rule_count, verdict};
use crate::api::ApiClient;
use crate::components::{ConfirmButton, Icon, Pill, Segmented};
use crate::state::draft::{self, Restore};
use crate::state::{use_app_state, use_auth_state};
use api_types::ValidateRulesResponse;
use gloo_timers::callback::Timeout;
use leptos::prelude::*;

const LINE_PX: i32 = 19;

#[component]
pub fn MyRulesTab(dirty: RwSignal<bool>) -> impl IntoView {
    let app = use_app_state();
    // Drafts belong to the signed-in account; with none, nothing is kept or restored.
    let user_id = use_auth_state()
        .user
        .get_untracked()
        .map(|u| u.id)
        .unwrap_or_default();
    let uid = StoredValue::new(user_id);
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
    // The filter follows the report until the user picks one.
    let picked = RwSignal::new(false);
    let restored = RwSignal::new(false);
    let draft_t = StoredValue::new_local(None::<Timeout>);
    // The base the text was typed on, while the editor is in conflict.
    let held_base = StoredValue::new(None::<draft::Base>);
    let ta: NodeRef<leptos::html::Textarea> = NodeRef::new();
    let debounce = StoredValue::new_local(None::<Timeout>);
    let seq = StoredValue::new(0u32);

    Effect::new(move |_| dirty.set(text.get() != saved.get()));
    // Whatever is typed is kept for this tab, so a reload or a stray click never loses it.
    Effect::new(move |_| {
        let (t, s, tag, ok) = (text.get(), saved.get(), etag.get(), loaded.get());
        let in_conflict = conflict.get();
        if !ok || uid.with_value(String::is_empty) {
            return;
        }
        let user = uid.get_value();
        // In a conflict the text is still kept, on the base it was typed over; what it was typed
        // over travels with it, so a later restore can tell.
        let held = if in_conflict {
            held_base.get_value()
        } else {
            None
        };
        draft_t.set_value(Some(Timeout::new(250, move || {
            match draft::next_draft(&user, &t, &s, &tag, held.as_ref()) {
                Some(d) => draft::save(&d),
                None => draft::clear(&user),
            }
        })));
    });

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
        let user = uid.get_value();
        wasm_bindgen_futures::spawn_local(async move {
            match ApiClient::new().get_custom_rules().await {
                Ok((resp, tag)) => {
                    // Text typed before a reload or a close comes back, with a notice. When the
                    // saved rules changed since it was typed, the user chooses instead.
                    let mine = (!user.is_empty()).then(|| draft::load(&user)).flatten();
                    held_base.set_value(
                        mine.as_ref()
                            .map(|d| (d.base_etag.clone(), d.base_hash.clone())),
                    );
                    let (shown, was_restored, was_stale) =
                        match draft::judge(mine, &tag, &resp.rules) {
                            Restore::Nothing => (resp.rules.clone(), false, false),
                            Restore::Restored(t) => (t, true, false),
                            Restore::Stale(t) => (t, false, true),
                        };
                    let _ = restored.try_set(was_restored);
                    let _ = text.try_set(shown);
                    let _ = saved.try_set(resp.rules);
                    let _ = etag.try_set(tag);
                    let _ = load_err.try_set(None);
                    let _ = conflict.try_set(was_stale);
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

    // Save `text` with `tag`; a 412 means the rules changed somewhere else.
    let save_with = {
        let app = app.clone();
        move |tag: String| {
            saving.set(true);
            save_err.set(None);
            let rules = text.get_untracked();
            let app = app.clone();
            let user = uid.get_value();
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().update_custom_rules(&rules, &tag).await {
                    Ok((_, new_tag)) => {
                        etag.set(new_tag);
                        saved.set(rules);
                        conflict.set(false);
                        restored.set(false);
                        draft::clear(&user);
                        nudge_build_poll();
                        app.success("Rules saved, engine recompiling");
                    }
                    Err(crate::api::ApiError::Conflict(_)) => {
                        // The text was typed over the rules and ETag held until now.
                        held_base.set_value(Some((
                            etag.get_untracked(),
                            draft::hash_text(&saved.get_untracked()),
                        )));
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
    let save = {
        let save_with = save_with.clone();
        move |_| save_with(etag.get_untracked().unwrap_or_default())
    };
    // Take the current ETag without touching the text. With `then_save`, save right away.
    let take_etag = {
        let save_with = save_with.clone();
        move |then_save: bool| {
            saving.set(true);
            save_err.set(None);
            let save_with = save_with.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().get_custom_rules().await {
                    Ok((theirs, tag)) => {
                        // Their version becomes the base; what is typed stays.
                        saved.set(theirs.rules);
                        etag.set(tag.clone());
                        conflict.set(false);
                        saving.set(false);
                        if then_save {
                            save_with(tag.unwrap_or_default());
                        }
                    }
                    Err(e) => {
                        saving.set(false);
                        save_err.set(Some(format!(
                            "Could not check the saved rules: {}. Try again.",
                            e.text()
                        )));
                    }
                }
            });
        }
    };
    let keep_mine = {
        let take_etag = take_etag.clone();
        move |_| take_etag(true)
    };
    let keep_editing = {
        let take_etag = take_etag.clone();
        move |_| take_etag(false)
    };
    let reload_theirs = Callback::new(move |()| {
        draft::clear(&uid.get_value());
        restored.set(false);
        load();
    });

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
    Effect::new(move |_| {
        let p = problems.get();
        if !picked.get_untracked() {
            only_issues.set(p > 0);
        }
    });
    let seg_value =
        Signal::derive(move || if only_issues.get() { "issues" } else { "all" }.to_string());
    let seg_counts = Signal::derive(move || vec![rows.with(|r| r.len()), problems.get()]);

    view! {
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
            {move || restored.get().then(|| view! {
                <div class="banner info" role="status"><Icon name="info" />
                    <span class="bt"><b>"Your unsaved changes were restored."</b>" They were kept in this tab. Save to keep them, or discard them."</span>
                    <span class="ba">
                        <ConfirmButton large=true no_icon=true cancel=true label="Discard" confirm_label="Discard my changes?" on_confirm=reload_theirs />
                    </span></div>
            })}
            {move || conflict.get().then(|| view! {
                <div class="banner warn" role="alert"><Icon name="alert" />
                    <span class="bt"><b>"These rules changed somewhere else."</b>" Keep editing means your next Save replaces the other version."</span>
                    <span class="ba">
                        <ConfirmButton large=true no_icon=true cancel=true label="Reload theirs" confirm_label="Discard mine?" on_confirm=reload_theirs />
                        <button type="button" class="btn" disabled=move || saving.get() on:click=keep_editing.clone()>"Keep editing"</button>
                        <button type="button" class="btn" disabled=move || saving.get() on:click=keep_mine.clone()>"Keep mine"</button>
                    </span></div>
            })}
            {move || save_err.get().map(|e| view! { <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{e}</span></div> })}
            <div class="card-footer">
                <span class="dim" aria-live="polite">{move || editor_status(rule_count(&text.get()), report.with(|r| r.as_ref().map(|_| problems.get())), dirty.get(), conflict.get())}</span>
                <button type="button" class="btn primary" disabled=move || saving.get() || conflict.get() || !dirty.get() || !loaded.get() on:click=save>
                    {move || if saving.get() { "Saving…" } else { "Save" }}
                </button>
            </div>
        </div>
        <div class="row fl-rephead">
            <span class="sec-t">"Per-line report"</span>
            <span class="tbr">
                <Segmented label="Show report lines" options=vec![("all".to_string(), "All".to_string()), ("issues".to_string(), "Need attention".to_string())]
                    value=seg_value counts=seg_counts
                    on_change=Callback::new(move |v: String| { picked.set(true); only_issues.set(v == "issues") }) />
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
                        let v = verdict(&l, false, "");
                        let rule = l.rule.clone();
                        let bad = v.tone != super::logic::Tone::None;
                        let tone_bad = v.tone == super::logic::Tone::Bad;
                        view! {
                            <div class="lrow rline" class:is-bad=tone_bad class:is-warn=bad && !tone_bad>
                                <button type="button" class="ln mono lnbtn" aria-label=format!("Go to line {n} in the editor") on:click=move |_| go_to_line(n)>{n}</button>
                                <code title=l.rule.clone() on:click=move |_| go_to_line(n)>{rule}</code>
                                <span class="ls"><Pill kind=pill_kind(v.pill) text=v.pill /></span>
                                <span class="why muted" title=v.raw.clone()>{v.text.clone()}</span>
                            </div>
                        }
                    }).collect_view().into_any()
                }}
            </div>
        </div>
    }
}
