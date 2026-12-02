//! "Dynamic rules" pane of Site switches: uBlock Origin's dynamic filtering (the matrix) and URL
//! rules of the profile chosen in the navbar. Two columns, the permanent rules and the session
//! rules (what requests are judged by), their difference, commit and revert, and import / export
//! of the whole My rules text.

use super::dynamic_logic::{diff, saved_text, NOTE};
use crate::api::client::current_profile;
use crate::api::switches as sw;
use crate::components::{Icon, Pill};
use api_types::{DynLayer, DynamicRules, ImportMode};
use leptos::prelude::*;

#[component]
pub fn DynamicRulesCard(
    /// Bumped when the profile changes (the navbar selector).
    reload: RwSignal<u32>,
) -> impl IntoView {
    let permanent = RwSignal::new(String::new());
    let session = RwSignal::new(String::new());
    let saved = RwSignal::new(DynamicRules {
        permanent: String::new(),
        session: String::new(),
        dirty: false,
    });
    let busy = RwSignal::new(false);
    let err = RwSignal::new(Option::<String>::None);
    let note = RwSignal::new(Option::<String>::None);
    let text = RwSignal::new(String::new());
    let seq = StoredValue::new(0u32);

    let show = move |r: DynamicRules| {
        permanent.set(r.permanent.clone());
        session.set(r.session.clone());
        saved.set(r);
    };
    let load = move || {
        let n = seq.get_value() + 1;
        seq.set_value(n);
        let profile = current_profile();
        wasm_bindgen_futures::spawn_local(async move {
            let r = sw::get_dynamic(&profile).await;
            if seq.get_value() != n {
                return;
            }
            match r {
                Ok(r) => {
                    let _ = err.try_set(None);
                    show(r);
                }
                Err(e) => {
                    let _ = err.try_set(Some(format!(
                        "The dynamic rules could not be loaded: {}",
                        e.text()
                    )));
                }
            }
        });
    };
    Effect::new(move |_| {
        reload.track();
        note.set(None);
        text.set(String::new());
        load();
    });

    // Run one call against the profile the page shows; its result replaces the layers.
    let run = move |call: std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DynamicRules, String>>>,
    >,
                    done: &'static str| {
        busy.set(true);
        err.set(None);
        wasm_bindgen_futures::spawn_local(async move {
            match call.await {
                Ok(r) => {
                    let _ = note.try_set(Some(done.to_string()));
                    show(r);
                }
                Err(e) => {
                    let _ = err.try_set(Some(e));
                }
            }
            let _ = busy.try_set(false);
        });
    };
    let save = move |layer: DynLayer, t: RwSignal<String>| {
        let (profile, body) = (current_profile(), t.get_untracked());
        busy.set(true);
        err.set(None);
        wasm_bindgen_futures::spawn_local(async move {
            match sw::put_dynamic(&profile, layer, &body).await {
                Ok(r) => {
                    let _ = note.try_set(Some(saved_text(&r)));
                    show(r.rules);
                }
                Err(e) => {
                    let _ = err.try_set(Some(e.text()));
                }
            }
            let _ = busy.try_set(false);
        });
    };
    let commit = move |_| {
        let profile = current_profile();
        run(
            Box::pin(async move { sw::commit_dynamic(&profile).await.map_err(|e| e.text()) }),
            "Committed: the session rules are permanent.",
        )
    };
    let revert = move |_| {
        let profile = current_profile();
        run(
            Box::pin(async move { sw::revert_dynamic(&profile).await.map_err(|e| e.text()) }),
            "Reverted: the permanent rules apply again.",
        )
    };
    let export = move |_| {
        let profile = current_profile();
        wasm_bindgen_futures::spawn_local(async move {
            match sw::get_my_rules_text(&profile).await {
                Ok(t) => {
                    let _ = text.try_set(t.text);
                }
                Err(e) => {
                    let _ = err.try_set(Some(e.text()));
                }
            }
        });
    };
    let import = move |mode: ImportMode| {
        let (profile, body) = (current_profile(), text.get_untracked());
        busy.set(true);
        err.set(None);
        wasm_bindgen_futures::spawn_local(async move {
            match sw::import_my_rules(&profile, &body, mode).await {
                Ok(r) => {
                    let _ = note.try_set(Some(format!(
                        "{} lines stored, {} skipped.",
                        r.applied, r.skipped_count
                    )));
                    match sw::get_dynamic(&profile).await {
                        Ok(d) => show(d),
                        Err(e) => {
                            let _ = err.try_set(Some(e.text()));
                        }
                    }
                }
                Err(e) => {
                    let _ = err.try_set(Some(e.text()));
                }
            }
            let _ = busy.try_set(false);
        });
    };

    let changes = move || {
        diff(
            &saved.with(|s| s.permanent.clone()),
            &saved.with(|s| s.session.clone()),
        )
    };
    let session_dirty = move || session.get() != saved.with(|s| s.session.clone());
    let permanent_dirty = move || permanent.get() != saved.with(|s| s.permanent.clone());

    view! {
        <div class="card tk-card" id="dynamicRules">
            <div class="row"><b>"Dynamic rules"</b>
                <span class="muted">"The matrix and URL rules of uBlock Origin. They outrank the lists."</span>
                {move || saved.with(|s| s.dirty).then(|| view! { <Pill kind="neutral" text="Uncommitted changes" /> })}
            </div>
            {move || err.get().map(|e| view! { <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{e}</span></div> })}
            <div class="grid2">
                <div class="field">
                    <label for="dynPerm">"Permanent"</label>
                    <textarea id="dynPerm" class="input ed mono" rows="10" spellcheck="false"
                        placeholder="* * 3p-script block"
                        prop:value=move || permanent.get()
                        on:input=move |ev| permanent.set(event_target_value(&ev)) ></textarea>
                    <button type="button" class="btn" disabled=move || busy.get() || !permanent_dirty()
                        on:click=move |_| save(DynLayer::Permanent, permanent)>"Save permanent"</button>
                </div>
                <div class="field">
                    <label for="dynSess">"Session"</label>
                    <textarea id="dynSess" class="input ed mono" rows="10" spellcheck="false"
                        prop:value=move || session.get()
                        on:input=move |ev| session.set(event_target_value(&ev)) ></textarea>
                    <button type="button" class="btn" disabled=move || busy.get() || !session_dirty()
                        on:click=move |_| save(DynLayer::Session, session)>"Apply to session"</button>
                </div>
            </div>
            <div class="swc" role="status" aria-label="Uncommitted changes">
                {move || {
                    let d = changes();
                    if d.is_empty() {
                        view! { <span class="dim">"The session matches the permanent rules."</span> }.into_any()
                    } else {
                        d.into_iter().map(|l| view! {
                            <div class="swc-r"><code>{l.sign.to_string()}</code><code class="mono">{l.text}</code></div>
                        }).collect_view().into_any()
                    }
                }}
            </div>
            <div class="card-footer">
                <span class="dim">{move || note.get().unwrap_or_default()}</span>
                <button type="button" class="btn" disabled=move || busy.get() || !saved.with(|s| s.dirty) on:click=revert>"Revert"</button>
                <button type="button" class="btn primary" disabled=move || busy.get() || !saved.with(|s| s.dirty) on:click=commit>"Commit"</button>
            </div>
            <div class="field">
                <label for="dynText">"Import or export My rules text"</label>
                <textarea id="dynText" class="input ed mono" rows="6" spellcheck="false"
                    placeholder="no-popups: example.com true"
                    prop:value=move || text.get()
                    on:input=move |ev| text.set(event_target_value(&ev)) ></textarea>
                <div class="toolbar">
                    <button type="button" class="btn" on:click=export>"Load export"</button>
                    <button type="button" class="btn" disabled=move || busy.get() || text.with(|t| t.trim().is_empty())
                        on:click=move |_| import(ImportMode::Merge)>"Import (merge)"</button>
                    <button type="button" class="btn" disabled=move || busy.get() || text.with(|t| t.trim().is_empty())
                        on:click=move |_| import(ImportMode::Replace)>"Import (replace)"</button>
                </div>
                <span class="hint">{NOTE}</span>
            </div>
        </div>
    }
}
