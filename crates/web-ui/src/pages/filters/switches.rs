//! Site switches: uBlock Origin's per-site switches (no pop-ups, no scripting, ...) of the profile
//! chosen in the navbar. A table of the entries, an Add / Edit drawer, a "Check a site" box that
//! says what is in force for one site, and the large-media threshold.

use super::switches_logic::{
    apply_if_current, check_rows, describe, error_text, host_groups, host_hint, matches, name,
    not_enforced, parse_kib, plan_in, replaces, sort_rows, state_text, summary, Hint, Origin, Step,
    EMPTY, KINDS,
};
use crate::api::client::current_profile;
use crate::api::switches as sw;
use crate::components::select::{Select, SelectOption};
use crate::components::{ConfirmButton, Drawer, Icon, Pill, ProfileSelector, Segmented};
use crate::state::use_app_state;
use api_types::{SiteSwitches, SwitchEntry, SwitchKind};
use leptos::prelude::*;

const MAX_SITES_DEFAULT: u32 = 4096;

fn kind_of(n: &str) -> SwitchKind {
    KINDS
        .iter()
        .copied()
        .find(|k| name(*k) == n)
        .unwrap_or(SwitchKind::NoPopups)
}

fn kind_options() -> Vec<SelectOption> {
    KINDS
        .iter()
        .map(|k| {
            let label = match not_enforced(*k) {
                Some(n) => format!("{} {n}", name(*k)),
                None => name(*k).to_string(),
            };
            SelectOption::new(name(*k), label)
        })
        .collect()
}

#[component]
pub fn SwitchesTab() -> impl IntoView {
    let app = use_app_state();
    let reload = RwSignal::new(0u32);
    let rows = RwSignal::new(Vec::<SwitchEntry>::new());
    let loaded = RwSignal::new(false);
    let load_err = RwSignal::new(Option::<String>::None);
    let max_sites = RwSignal::new(MAX_SITES_DEFAULT);
    let q = RwSignal::new(String::new());
    let seq = StoredValue::new(0u32);

    // The large-media threshold.
    let kib = RwSignal::new(String::new());
    let kib_saved = RwSignal::new(0u32);
    let kib_busy = RwSignal::new(false);

    // The drawer: `editing` is the entry being changed, none for a new one.
    let open = RwSignal::new(false);
    let editing = RwSignal::new(Option::<(String, SwitchKind)>::None);
    let f_host = RwSignal::new(String::new());
    let f_kind = RwSignal::new(name(KINDS[0]).to_string());
    let f_on = RwSignal::new("on".to_string());
    let f_err = RwSignal::new(Option::<String>::None);
    let saving = RwSignal::new(false);

    // Check a site.
    let site = RwSignal::new(String::new());
    let checked = RwSignal::new(Option::<SiteSwitches>::None);
    let check_err = RwSignal::new(Option::<String>::None);
    let checking = RwSignal::new(false);

    // Where an action starts: the selected profile and the current load.
    let origin = move || Origin::new(current_profile(), seq.get_value());
    let still = move |o: &Origin| o.holds(&current_profile(), seq.get_value());

    let load = move || {
        let n = seq.get_value() + 1;
        seq.set_value(n);
        let profile = current_profile();
        wasm_bindgen_futures::spawn_local(async move {
            let r = sw::get_switch_table(&profile).await;
            // A later load (another profile) owns the page now.
            if seq.get_value() != n {
                return;
            }
            match r {
                Ok(mut t) => {
                    sort_rows(&mut t.entries);
                    let _ = rows.try_set(t.entries);
                    let _ = max_sites.try_set(t.max_sites);
                    let _ = kib.try_set(t.large_media_kib.to_string());
                    let _ = kib_saved.try_set(t.large_media_kib);
                    let _ = load_err.try_set(None);
                }
                Err(e) => {
                    let _ = rows.try_set(Vec::new());
                    let _ = load_err.try_set(Some(format!(
                        "The site switches could not be loaded: {}",
                        e.text()
                    )));
                }
            }
            let _ = loaded.try_set(true);
        });
    };
    // A new profile: another table, so nothing half-typed or checked carries over.
    Effect::new(move |_| {
        reload.track();
        open.set(false);
        checked.set(None);
        check_err.set(None);
        loaded.set(false);
        load();
    });

    let run_check = move || {
        let s = site.get_untracked();
        if s.trim().is_empty() {
            check_err.set(Some("Type a site, for example www.example.com.".into()));
            checked.set(None);
            return;
        }
        if let Hint::Bad(m) = host_hint(&s) {
            check_err.set(Some(m.into()));
            checked.set(None);
            return;
        }
        checking.set(true);
        let o = origin();
        wasm_bindgen_futures::spawn_local(async move {
            let r = sw::get_site_switches(&o.profile, &s).await;
            if still(&o) {
                match r {
                    Ok(v) => {
                        let _ = checked.try_set(Some(v));
                        let _ = check_err.try_set(None);
                    }
                    Err(e) => {
                        let _ = checked.try_set(None);
                        let _ = check_err.try_set(Some(e.text()));
                    }
                }
            }
            let _ = checking.try_set(false);
        });
    };

    // After a change the checked site may read differently (a parent's entry decides it).
    let recheck = move || {
        if checked.with_untracked(|c| c.is_some()) {
            if let Some(s) = checked.with_untracked(|c| c.as_ref().map(|c| c.site.clone())) {
                let o = origin();
                wasm_bindgen_futures::spawn_local(async move {
                    if let Ok(v) = sw::get_site_switches(&o.profile, &s).await {
                        if still(&o) {
                            let _ = checked.try_set(Some(v));
                        }
                    }
                });
            }
        }
    };

    let new_entry = move |_| {
        editing.set(None);
        f_host.set(String::new());
        f_kind.set(name(KINDS[0]).to_string());
        f_on.set("on".to_string());
        f_err.set(None);
        open.set(true);
    };
    let edit = Callback::new(move |r: SwitchEntry| {
        editing.set(Some((r.host.clone(), r.switch)));
        f_host.set(r.host);
        f_kind.set(name(r.switch).to_string());
        f_on.set(if r.on { "on" } else { "off" }.to_string());
        f_err.set(None);
        open.set(true);
    });

    let remove = {
        let app = app.clone();
        Callback::new(move |r: SwitchEntry| {
            let app = app.clone();
            let o = origin();
            wasm_bindgen_futures::spawn_local(async move {
                match sw::delete_site_switch(&o.profile, &r.host, r.switch).await {
                    Ok(_) => {
                        let step = [Step::Delete {
                            host: r.host.clone(),
                            switch: r.switch,
                        }];
                        let applied = rows
                            .try_update(|v| {
                                apply_if_current(v, &o, &current_profile(), seq.get_value(), &step)
                            })
                            .unwrap_or(false);
                        if applied {
                            recheck();
                        }
                        app.success(format!("Removed {} for {}", name(r.switch), r.host));
                    }
                    Err(e) => app.error(error_text(e.code(), &e.text(), max_sites.get_untracked())),
                }
            });
        })
    };

    let save = {
        let app = app.clone();
        move || {
            let host = f_host.get_untracked();
            if !host_hint(&host).can_save() {
                return;
            }
            let (switch, on) = (
                kind_of(&f_kind.get_untracked()),
                f_on.get_untracked() == "on",
            );
            let old = editing.get_untracked();
            let plan = plan_in(
                origin(),
                old.as_ref().map(|(h, k)| (h.as_str(), *k)),
                &host,
                switch,
                on,
            );
            saving.set(true);
            f_err.set(None);
            let app = app.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let o = &plan.origin;
                let mut done: Vec<Step> = Vec::new();
                let mut failed = None;
                for s in &plan.steps {
                    let r = match s {
                        Step::Put { host, switch, on } => {
                            sw::put_site_switch(&o.profile, host, *switch, *on).await
                        }
                        Step::Delete { host, switch } => {
                            sw::delete_site_switch(&o.profile, host, *switch).await
                        }
                    };
                    match r {
                        Ok(_) => done.push(s.clone()),
                        Err(e) => {
                            failed =
                                Some(error_text(e.code(), &e.text(), max_sites.get_untracked()));
                            break;
                        }
                    }
                }
                // What went through is on the page whatever came after it.
                let fresh = still(o);
                if fresh {
                    let _ = rows.try_update(|v| {
                        apply_if_current(v, o, &current_profile(), seq.get_value(), &done)
                    });
                    if !done.is_empty() {
                        recheck();
                    }
                }
                if !fresh {
                    // The page moved to another profile: its drawer and rows are not ours.
                    if failed.is_none() {
                        app.success("Switch saved");
                    }
                    let _ = saving.try_set(false);
                    return;
                }
                match failed {
                    None => {
                        let _ = open.try_set(false);
                        app.success("Switch saved");
                    }
                    Some(m) => {
                        // The new entry is stored but the old one stays: say so.
                        let m = if done.is_empty() {
                            m
                        } else {
                            format!(
                                "The new entry is saved, but the old one could not be removed: {m}"
                            )
                        };
                        let _ = f_err.try_set(Some(m));
                    }
                }
                let _ = saving.try_set(false);
            });
        }
    };
    let save_kib = {
        let app = app.clone();
        move |_| {
            let Ok(n) = parse_kib(&kib.get_untracked()) else {
                return;
            };
            kib_busy.set(true);
            let app = app.clone();
            let o = origin();
            wasm_bindgen_futures::spawn_local(async move {
                match sw::put_large_media_kib(&o.profile, n).await {
                    Ok(r) => {
                        if still(&o) {
                            let _ = kib_saved.try_set(r.large_media_kib);
                            let _ = kib.try_set(r.large_media_kib.to_string());
                        }
                        app.success("Large media threshold saved");
                    }
                    Err(e) => app.error(e.text()),
                }
                let _ = kib_busy.try_set(false);
            });
        }
    };

    let shown = Signal::derive(move || {
        let text = q.get();
        rows.with(|v| {
            v.iter()
                .filter(|r| matches(r, &text))
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let kib_state = Signal::derive(move || parse_kib(&kib.get()));
    let kib_dirty = move || kib_state.get().is_ok_and(|n| n != kib_saved.get());
    let hint = Signal::derive(move || host_hint(&f_host.get()));
    let replaced = Signal::derive(move || {
        let old = editing.get();
        rows.with(|v| {
            replaces(
                v,
                old.as_ref().map(|(h, k)| (h.as_str(), *k)),
                &f_host.get(),
                kind_of(&f_kind.get()),
            )
        })
    });
    let on_options = vec![
        ("on".to_string(), "On".to_string()),
        ("off".to_string(), "Off".to_string()),
    ];

    view! {
        <ProfileSelector reload=reload />
        {move || load_err.get().map(|e| view! {
            <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{e}</span>
                <span class="ba"><button type="button" class="btn" on:click=move |_| load()>"Retry"</button></span></div>
        })}
        <div class="toolbar">
            <div class="search grow">
                <Icon name="search" />
                <label class="sr" for="swQ">"Filter site switches"</label>
                <input id="swQ" class="input" placeholder="Filter by site or switch" autocomplete="off"
                    prop:value=move || q.get()
                    on:input=move |ev| q.set(event_target_value(&ev)) />
            </div>
            <span class="tbr">
                <button type="button" class="btn primary" on:click=new_entry>"Add switch"</button>
            </span>
        </div>
        <div class="card tk-card">
            <div class="row"><b>"Check a site"</b><span class="muted">"What is in force for one site, and where each state comes from."</span></div>
            <div class="toolbar">
                <label class="sr" for="swSite">"Site to check"</label>
                <input id="swSite" class="input mono grow" placeholder="www.example.com" autocomplete="off" spellcheck="false"
                    prop:value=move || site.get()
                    on:input=move |ev| site.set(event_target_value(&ev))
                    on:keydown=move |ev: web_sys::KeyboardEvent| if ev.key() == "Enter" { run_check() } />
                <button type="button" class="btn" disabled=move || checking.get() on:click=move |_| run_check()>"Check"</button>
            </div>
            {move || check_err.get().map(|e| view! { <div class="err" role="alert">{e}</div> })}
            {move || checked.get().map(|c| view! {
                <div class="swc" role="status" aria-label=format!("Switches for {}", c.site)>
                    <b class="mono">{c.site.clone()}</b>
                    {check_rows(&c).into_iter().map(|(k, on, from, inert)| view! {
                        <div class="swc-r">
                            <code>{name(k)}</code>
                            <Pill kind=if on { "allowed" } else { "neutral" } text=state_text(on) />
                            <span class="dim">{from}</span>
                            {not_enforced(k).map(|n| view! { <span class="dim">{n}</span> })}
                            {inert.map(|m| view! { <span class="swc-n">{m}</span> })}
                        </div>
                    }).collect_view()}
                </div>
            })}
        </div>
        <div class="lbox" role="region" aria-label="Site switches">
            <div class="tbl-wrap">
                <table class="tbl">
                    <thead><tr><th>"Site"</th><th>"Switch"</th><th>"State"</th><th class="r"><span class="sr">"Actions"</span></th></tr></thead>
                    <tbody>
                        {move || {
                            let list = shown.get();
                            if !loaded.get() && list.is_empty() {
                                return view! { <tr><td colspan="4" class="dim">"Loading…"</td></tr> }.into_any();
                            }
                            if list.is_empty() {
                                let msg = if rows.with(|v| v.is_empty()) { EMPTY } else { "No switch matches the filter." };
                                return view! { <tr><td colspan="4"><div class="empty">{msg}</div></td></tr> }.into_any();
                            }
                            host_groups(&list).into_iter().flat_map(|(host, group)| {
                                group.into_iter().enumerate().map(move |(i, r)| {
                                    let (host, e, d) = (host.clone(), r.clone(), r.clone());
                                    let label = format!("Edit {} for {}", name(r.switch), r.host);
                                    view! {
                                        <tr data-host=host.clone()>
                                            <td class="k">{(i == 0).then(|| host.clone())}</td>
                                            <td title=describe(r.switch)>
                                                <code>{name(r.switch)}</code>
                                                {not_enforced(r.switch).map(|n| view! { " "<span class="dim">{n}</span> })}
                                            </td>
                                            <td><Pill kind=if r.on { "allowed" } else { "neutral" } text=state_text(r.on) /></td>
                                            <td class="r"><span class="acts">
                                                <button type="button" class="btn sm" aria-label=label
                                                    on:click=move |_| edit.run(e.clone())>"Edit"</button>
                                                <ConfirmButton label="Remove" confirm_label="Remove?" on_confirm=Callback::new(move |()| remove.run(d.clone())) />
                                            </span></td>
                                        </tr>
                                    }
                                })
                            }).collect_view().into_any()
                        }}
                    </tbody>
                </table>
            </div>
        </div>
        <div class="vfoot" aria-live="polite"><span>{move || if rows.with(|v| v.is_empty()) { String::new() } else { rows.with(|v| summary(v)) }}</span></div>
        <div class="card tk-card">
            <div class="row"><b>"Large media"</b><span class="muted">"Images and media at or above this size (KiB) are held back where no-large-media is on. 0 holds back all of them. Stored, not enforced yet."</span></div>
            <div class="field">
                <label for="swKib">"Threshold in KiB"</label>
                <input id="swKib" class="input mono" inputmode="numeric" autocomplete="off"
                    aria-invalid=move || kib_state.get().is_err().to_string()
                    prop:value=move || kib.get()
                    on:input=move |ev| kib.set(event_target_value(&ev)) />
                {move || kib_state.get().err().map(|m| view! { <span class="err" role="alert">{m}</span> })}
            </div>
            <div class="card-footer">
                <span class="dim">{move || format!("Now {} KiB", kib_saved.get())}</span>
                <button type="button" class="btn primary" disabled=move || kib_busy.get() || !kib_dirty() on:click=save_kib>"Save"</button>
            </div>
        </div>
        <Drawer open=open title=Signal::derive(move || if editing.get().is_some() { "Edit switch".to_string() } else { "Add switch".to_string() })
            footer=std::sync::Arc::new({
                let save = save.clone();
                move || {
                    let save = save.clone();
                    view! {
                        <button type="button" class="btn" on:click=move |_| open.set(false)>"Cancel"</button>
                        <button type="button" class="btn primary" disabled=move || saving.get() || !hint.get().can_save() on:click=move |_| save()>
                            {move || if saving.get() { "Saving…" } else { "Save" }}
                        </button>
                    }.into_any()
                }
            })>
            <div class="field">
                <label for="swHost">"Site"</label>
                <input id="swHost" class="input mono" placeholder="example.com, 192.168 or *" autocomplete="off" spellcheck="false"
                    aria-invalid=move || hint.get().is_bad().to_string()
                    prop:value=move || f_host.get()
                    on:input=move |ev| f_host.set(event_target_value(&ev))
                    on:keydown={
                        let save = save.clone();
                        move |ev: web_sys::KeyboardEvent| if ev.key() == "Enter" { save() }
                    } />
                {move || hint.get().text().map(|t| view! {
                    <span class="hint" class:warn=move || hint.get().is_bad()>{t}</span>
                })}
            </div>
            <div class="field">
                <label for="swKind">"Switch"</label>
                <Select id="swKind" options=kind_options() value=f_kind on_change=Callback::new(move |v: String| f_kind.set(v)) />
                <span class="hint">{move || describe(kind_of(&f_kind.get()))}</span>
            </div>
            <div class="field">
                <label id="swOnL">"State"</label>
                <Segmented label="State" options=on_options.clone() value=f_on on_change=Callback::new(move |v: String| f_on.set(v)) />
                <span class="hint">"Off beats an On the site would inherit from its parent or from all sites."</span>
            </div>
            {move || replaced.get().then(|| view! {
                <div class="hint warn" role="status">"This replaces the switch already set for that site."</div>
            })}
            {move || f_err.get().map(|e| view! { <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{e}</span></div> })}
        </Drawer>
    }
}
