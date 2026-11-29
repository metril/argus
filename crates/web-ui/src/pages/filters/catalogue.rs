//! The argus-lists catalogue: the status strip above the Lists toolbar and the catalogue modal
//! with its two collection cards.

use crate::components::select::{Select, SelectOption};
use std::collections::HashMap;

use leptos::prelude::*;

use super::build::nudge_build_poll;
use super::logic::{
    applied_toast, apply_outcome, collection_card, preview_vm, strip_vm, OutcomeVm, PreviewVm,
    StripVm,
};
use super::{focus_soon, secs_since, secs_until};
use crate::api::filters::{ApplyCollectionResponse, CatalogueEntryResponse, CatalogueResponse};
use crate::api::ApiClient;
use crate::components::{ConfirmButton, Icon, Modal, Pill};
use crate::state::use_app_state;

/// The catalogue as the page last loaded it.
#[derive(Clone, Copy)]
pub struct CatalogueStore {
    pub data: RwSignal<Option<CatalogueResponse>>,
    pub error: RwSignal<Option<String>>,
    pub checking: RwSignal<bool>,
}

impl CatalogueStore {
    pub fn new() -> Self {
        Self {
            data: RwSignal::new(None),
            error: RwSignal::new(None),
            checking: RwSignal::new(false),
        }
    }

    /// Fetch the catalogue; a failure is shown where the catalogue is, not as a toast.
    pub fn load(&self) {
        let me = *self;
        wasm_bindgen_futures::spawn_local(async move {
            match ApiClient::new().get_catalogue().await {
                Ok(c) => {
                    let _ = me.data.try_set(Some(c));
                    let _ = me.error.try_set(None);
                }
                Err(e) => {
                    let _ = me.error.try_set(Some(e.text()));
                }
            }
        });
    }

    /// Ask the server to check argus-lists now, then show what it found.
    pub fn check_now(&self) {
        let me = *self;
        if me.checking.get_untracked() {
            return;
        }
        me.checking.set(true);
        wasm_bindgen_futures::spawn_local(async move {
            match ApiClient::new().refresh_catalogue().await {
                Ok(_) => me.error.set(None),
                Err(e) => me.error.set(Some(e.text())),
            }
            match ApiClient::new().get_catalogue().await {
                Ok(c) => me.data.set(Some(c)),
                Err(e) => me.error.set(Some(e.text())),
            }
            me.checking.set(false);
        });
    }

    /// Whether `id` is an entry of the catalogue (a removed list can be added back from it).
    pub fn has_entry(&self, id: &str) -> bool {
        self.data.with_untracked(|d| {
            d.as_ref()
                .is_some_and(|d| d.entries.iter().any(|e| e.id == id))
        })
    }

    fn view_model(&self) -> Option<StripVm> {
        self.data.with(|d| {
            d.as_ref().map(|d| {
                strip_vm(
                    &d.status,
                    secs_since(d.status.last_checked.as_deref()),
                    secs_until(d.status.next_check.as_deref()),
                )
            })
        })
    }
}

/// "Catalogue: signed · argus-lists v… · checked … · next in …  [Check now]", or the failure.
#[component]
pub fn CatalogueStrip(store: CatalogueStore) -> impl IntoView {
    view! {
        <div class="fl-strip">
            {move || match (store.view_model(), store.error.get()) {
                (None, Some(e)) => view! {
                    <div class="banner err" role="alert">
                        <Icon name="alert" />
                        <span class="bt">{format!("The catalogue could not be loaded: {e}")}</span>
                        <span class="ba"><button type="button" class="btn" on:click=move |_| store.load()>"Retry"</button></span>
                    </div>
                }.into_any(),
                (None, None) => view! {
                    <div class="banner info" role="status"><Icon name="info" /><span class="bt">"Loading the catalogue status"</span></div>
                }.into_any(),
                (Some(vm), _) if vm.failed => view! {
                    <div class="banner err" role="alert">
                        <Icon name="alert" />
                        <span class="bt">{vm.rest.clone()}</span>
                        <span class="ba">
                            <button type="button" class="btn" disabled=move || store.checking.get() on:click=move |_| store.check_now()>
                                {move || if store.checking.get() { "Retrying…" } else { "Retry" }}
                            </button>
                        </span>
                    </div>
                }.into_any(),
                (Some(vm), _) => view! {
                    <div class="banner ok" role="status">
                        <Icon name="check" />
                        <span class="bt">
                            "Catalogue: "<b>{vm.kind}</b>
                            {vm.release.clone().map(|r| view! { " \u{b7} argus-lists "<span class="mono">{r}</span> })}
                            {vm.rest.clone()}
                        </span>
                        <span class="ba">
                            <button type="button" class="btn" disabled=move || store.checking.get() on:click=move |_| store.check_now()>
                                {move || if store.checking.get() { "Checking…" } else { "Check now" }}
                            </button>
                        </span>
                    </div>
                }.into_any(),
            }}
        </div>
    }
}

/// Header pill of the modal: the same status, short.
fn header_pill(store: CatalogueStore) -> impl IntoView {
    move || {
        store.view_model().map(|vm| {
            if vm.failed {
                view! { <Pill kind="failed" text="check failed" /> }.into_any()
            } else {
                let text = match &vm.release {
                    Some(r) => format!("{} \u{b7} {r}", vm.kind),
                    None => vm.kind.to_string(),
                };
                view! { <Pill kind="ok" text=text /> }.into_any()
            }
        })
    }
}

fn name_map(store: CatalogueStore) -> HashMap<String, String> {
    store.data.with(|d| {
        d.as_ref()
            .map(|d| {
                d.entries
                    .iter()
                    .map(|e| (e.id.clone(), e.name.clone()))
                    .collect()
            })
            .unwrap_or_default()
    })
}

/// One collection: its state, an inline preview of what turning it on changes, and turn off.
#[component]
fn CollectionCard(id: String, store: CatalogueStore, on_changed: Callback<()>) -> impl IntoView {
    let app = use_app_state();
    let coll = {
        let id = id.clone();
        Signal::derive(move || {
            store.data.with(|d| {
                d.as_ref()
                    .and_then(|d| d.collections.iter().find(|c| c.id == id).cloned())
            })
        })
    };
    let preview = RwSignal::new(Option::<PreviewVm>::None);
    // What the preview was made from, to compare with what the apply really did.
    let previewed = StoredValue::new_local(None::<ApplyCollectionResponse>);
    let outcome = RwSignal::new(Option::<OutcomeVm>::None);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(Option::<String>::None);
    let apply_id = format!("pv-apply-{id}");
    let cancel_id = format!("pv-cancel-{id}");

    let open_preview = {
        let id = id.clone();
        let (apply_id, cancel_id) = (apply_id.clone(), cancel_id.clone());
        move |_| {
            busy.set(true);
            error.set(None);
            outcome.set(None);
            let (id, apply_id, cancel_id) = (id.clone(), apply_id.clone(), cancel_id.clone());
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().apply_collection(&id, true).await {
                    Ok(r) => {
                        let names = name_map(store);
                        let vm = preview_vm(&r, &|i| {
                            names.get(i).cloned().unwrap_or_else(|| i.to_string())
                        });
                        let focus = if vm.can_apply { apply_id } else { cancel_id };
                        previewed.set_value(Some(r));
                        preview.set(Some(vm));
                        focus_soon(focus);
                    }
                    Err(e) => error.set(Some(e.text())),
                }
                busy.set(false);
            });
        }
    };
    let apply = {
        let (id, app) = (id.clone(), app.clone());
        move |_| {
            busy.set(true);
            error.set(None);
            let (id, app) = (id.clone(), app.clone());
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().apply_collection(&id, false).await {
                    Ok(r) => {
                        let title = coll
                            .get_untracked()
                            .map(|c| super::logic::collection_title(&c))
                            .unwrap_or_default();
                        // What really happened, set against what the preview promised; the
                        // toast counts the same rows.
                        let names = name_map(store);
                        let name_of =
                            |i: &str| names.get(i).cloned().unwrap_or_else(|| i.to_string());
                        let was = previewed.get_value().unwrap_or_else(|| r.clone());
                        let o = apply_outcome(&was, &r, &name_of);
                        app.success(applied_toast(&title, &o));
                        outcome.set(Some(o));
                        previewed.set_value(None);
                        preview.set(None);
                        nudge_build_poll();
                        store.load();
                        on_changed.run(());
                    }
                    Err(e) => error.set(Some(e.text())),
                }
                busy.set(false);
            });
        }
    };
    let turn_off = {
        let (id, app) = (id.clone(), app.clone());
        Callback::new(move |()| {
            error.set(None);
            let (id, app) = (id.clone(), app.clone());
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().disable_collection(&id).await {
                    Ok(r) => {
                        app.success(format!(
                            "{} turned off",
                            super::logic::count_noun(r.disabled.len(), "list", "lists")
                        ));
                        preview.set(None);
                        outcome.set(None);
                        nudge_build_poll();
                        store.load();
                        on_changed.run(());
                    }
                    Err(e) => error.set(Some(e.text())),
                }
            });
        })
    };

    view! {
        <section class="card tk-card cat-card" aria-label=move || coll.get().map(|c| collection_card(&c).title).unwrap_or_default()>
            {move || coll.get().map(|c| {
                let card = collection_card(&c);
                view! {
                    <div class="row"><b>{card.title.clone()}</b><Pill kind=card.pill text=card.on_text.clone() /></div>
                    {(!c.description.is_empty()).then(|| view! { <p class="muted">{c.description.clone()}</p> })}
                    {c.warning.clone().map(|w| view! { <div class="banner warn"><Icon name="alert" /><span class="bt">{w}</span></div> })}
                }
            })}
            {move || error.get().map(|e| view! { <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{e}</span></div> })}
            <div class="row cat-btns">
                {move || coll.get().map(|c| {
                    let card = collection_card(&c);
                    let open_preview = open_preview.clone();
                    view! {
                        {card.turn_on.clone().map(|label| view! {
                            <button type="button" class="btn" disabled=move || busy.get() || preview.get().is_some() on:click=open_preview>{label}</button>
                        })}
                        {card.can_turn_off.then(|| view! {
                            <ConfirmButton large=true no_icon=true label="Turn all off" confirm_label="Turn all off?" cancel=true on_confirm=turn_off />
                        })}
                        {card.all_on.then(|| view! { <span class="muted">"All on."</span> })}
                    }
                })}
            </div>
            {move || outcome.get().map(|o| {
                let surprised = o.surprised;
                let none = o.rows.is_empty();
                view! {
                    <div class=if surprised { "banner warn cat-out" } else { "banner ok cat-out" } role="status">
                        <Icon name=if surprised { "alert" } else { "check" } />
                        <span class="bt">
                            {surprised.then(|| view! { <b class="cat-sur">"This is not what the preview showed."</b> })}
                            {none.then(|| view! { <span class="cat-line">"Nothing changed."</span> })}
                            {o.rows.iter().map(|r| view! {
                                <span class="cat-line">
                                    <span class="muted">{r.head}": "</span>
                                    {r.items.iter().enumerate().map(|(i, it)| view! {
                                        {(i > 0).then_some(", ")}{it.name.clone()}{it.trusted.then(|| view! { <span class="muted">" (trusted)"</span> })}{it.extra.then(|| view! { <span class="muted">" (not in preview)"</span> })}
                                    }).collect_view()}
                                </span>
                            }).collect_view()}
                        </span>
                        <button type="button" class="icon-btn sm" aria-label="Dismiss" on:click=move |_| outcome.set(None)><Icon name="x" /></button>
                    </div>
                }
            })}
            {move || preview.get().map(|p| {
                let (apply_id, cancel_id) = (apply_id.clone(), cancel_id.clone());
                let apply = apply.clone();
                view! {
                    <div class="cat-pv" role="group" aria-label="Preview of the change">
                        <b>"Preview"</b>
                        {p.groups.iter().map(|g| view! {
                            <div><span class="muted">{g.heading}": "</span>{g.items.join(", ")}"."</div>
                        }).collect_view()}
                        {(!p.conflicts.is_empty()).then(|| view! {
                            <div class="banner warn"><Icon name="alert" />
                                <span class="bt"><b>"Left alone: "</b>{p.conflicts.join("; ")}"."</span></div>
                        })}
                        {(!p.can_apply).then(|| view! { <div class="muted">"Nothing to change."</div> })}
                        <div class="row cat-pvb">
                            <button type="button" class="btn" id=cancel_id on:click=move |_| preview.set(None)>"Cancel"</button>
                            <button type="button" class="btn primary" id=apply_id disabled=move || busy.get() || !p.can_apply on:click=apply>"Apply"</button>
                        </div>
                    </div>
                }
            })}
        </section>
    }
}

/// The catalogue modal: collections first, then every catalogue entry by category.
#[component]
pub fn CatalogueModal(
    open: RwSignal<bool>,
    store: CatalogueStore,
    /// Something changed on the lists (added, turned on or off).
    on_changed: Callback<()>,
) -> impl IntoView {
    let app = use_app_state();
    let q = RwSignal::new(String::new());
    let category = RwSignal::new(String::new());
    let region = RwSignal::new(String::new());
    let add_error = RwSignal::new(Option::<String>::None);
    let adding = RwSignal::new(Option::<String>::None);

    let entries = Signal::derive(move || {
        store
            .data
            .with(|d| d.as_ref().map(|d| d.entries.clone()).unwrap_or_default())
    });
    let groups = Signal::derive(move || {
        let (qv, c, r) = (q.get().to_lowercase(), category.get(), region.get());
        let mut v: Vec<CatalogueEntryResponse> = entries
            .get()
            .into_iter()
            .filter(|e| {
                (c.is_empty() || e.category == c)
                    && (r.is_empty() || e.region.as_deref() == Some(r.as_str()))
                    && (qv.is_empty()
                        || e.name.to_lowercase().contains(&qv)
                        || e.description.to_lowercase().contains(&qv)
                        || e.id.to_lowercase().contains(&qv))
            })
            .collect();
        v.sort_by(|a, b| {
            (a.category.as_str(), a.name.to_lowercase())
                .cmp(&(b.category.as_str(), b.name.to_lowercase()))
        });
        let mut out: Vec<(String, Vec<CatalogueEntryResponse>)> = Vec::new();
        for e in v {
            match out.last_mut() {
                Some((c, items)) if *c == e.category => items.push(e),
                _ => out.push((e.category.clone(), vec![e])),
            }
        }
        out
    });
    let categories = Memo::new(move |_| {
        let mut v: Vec<String> = entries.get().iter().map(|e| e.category.clone()).collect();
        v.sort();
        v.dedup();
        v
    });
    let regions = Memo::new(move |_| {
        let mut v: Vec<String> = entries
            .get()
            .iter()
            .filter_map(|e| e.region.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    });
    let coll_ids = Memo::new(move |_| {
        store.data.with(|d| {
            d.as_ref()
                .map(|d| {
                    d.collections
                        .iter()
                        .map(|c| c.id.clone())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        })
    });

    let add = {
        let app = app.clone();
        Callback::new(move |id: String| {
            adding.set(Some(id.clone()));
            add_error.set(None);
            let app = app.clone();
            wasm_bindgen_futures::spawn_local(async move {
                match ApiClient::new().add_from_catalogue(&id).await {
                    Ok(l) => {
                        app.success(format!("Added {}", l.name));
                        nudge_build_poll();
                        store.load();
                        on_changed.run(());
                    }
                    Err(e) => add_error.set(Some(format!("Could not add the list: {}", e.text()))),
                }
                adding.set(None);
            });
        })
    };

    let badge = std::sync::Arc::new(move || header_pill(store).into_any());

    view! {
        <Modal title="Catalogue" open=open class="cat-modal" badge=badge>
            <p class="hint">
                {move || store.view_model().map(|v| format!("{} \u{b7} ", v.status_line())).unwrap_or_else(|| "Catalogue not loaded yet \u{b7} ".to_string())}
                "Check each list's licence before use."
            </p>
            {move || add_error.get().map(|e| view! { <div class="banner err" role="alert"><Icon name="alert" /><span class="bt">{e}</span></div> })}
            {move || (!coll_ids.get().is_empty()).then(|| view! {
                <div class="cat-coll">
                    <For each=move || coll_ids.get() key=|id| id.clone()
                        children=move |id| view! { <CollectionCard id=id store=store on_changed=on_changed /> } />
                </div>
            })}
            <div class="cat-filters">
                <input class="input" placeholder="Search the catalogue" aria-label="Search the catalogue"
                    prop:value=move || q.get() on:input=move |ev| q.set(event_target_value(&ev)) />
                <Select label="Category"
                    options=Signal::derive(move || {
                        let mut v = vec![SelectOption::new("", "All categories")];
                        v.extend(categories.get().into_iter().map(|c| SelectOption::new(c.clone(), c)));
                        v
                    })
                    value=category on_change=Callback::new(move |v: String| category.set(v)) />
                <Select label="Region"
                    options=Signal::derive(move || {
                        let mut v = vec![SelectOption::new("", "All regions")];
                        v.extend(regions.get().into_iter().map(|c| SelectOption::new(c.clone(), c)));
                        v
                    })
                    value=region on_change=Callback::new(move |v: String| region.set(v)) />
            </div>
            {move || (groups.get().is_empty() && !entries.get().is_empty()).then(|| view! { <p class="hint">"No catalogue list matches."</p> })}
            <For each=move || groups.get() key=|(c, items)| (c.clone(), items.iter().map(|e| (e.id.clone(), e.installed)).collect::<Vec<_>>())
                children=move |(cat, items)| view! {
                    <div class="cat-grp">
                        <h3>{cat}</h3>
                        {items.into_iter().map(|e| {
                            let id = e.id.clone();
                            let tip = e.licence_note.clone().unwrap_or_else(|| format!("Licence {} forbids commercial use", e.licence));
                            let installed = e.installed;
                            view! {
                                <div class="cent">
                                    <div class="cent-t">
                                        <div class="row">
                                            <b>{e.name.clone()}</b>
                                            {e.default_enabled.then(|| view! { <span class="badge" title="Recommended: on in a fresh install">"Recommended"</span> })}
                                            {e.trusted.then(|| view! { <span class="badge" title="Can rewrite pages and run scripts">"Trusted"</span> })}
                                            {e.noncommercial.then(|| view! { <span class="badge" title=tip.clone()>"Non-commercial"</span> })}
                                        </div>
                                        <div class="dim url">
                                            {e.format.clone()}
                                            {e.region.clone().map(|r| format!(" | {r}"))}
                                            " | "{e.licence.clone()}
                                        </div>
                                        {(!e.description.is_empty()).then(|| view! { <div class="muted cent-d">{e.description.clone()}</div> })}
                                    </div>
                                    {if installed {
                                        view! { <Pill kind="ok" text="Added" /> }.into_any()
                                    } else {
                                        let label = format!("Add {}", e.name);
                                        view! {
                                            <button type="button" class="btn" aria-label=label
                                                disabled=move || adding.get().is_some()
                                                on:click=move |_| add.run(id.clone())>"Add"</button>
                                        }.into_any()
                                    }}
                                </div>
                            }
                        }).collect_view()}
                    </div>
                } />
        </Modal>
    }
}
