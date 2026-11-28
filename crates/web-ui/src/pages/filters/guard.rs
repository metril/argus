//! Leaving My rules with unsaved edits: the browser's own prompt for reload and close, and an
//! in-page banner (Leave / Keep editing) for links, the Back and Forward buttons, and navigation
//! started from code (for example "View contents" in a list row).

use leptos::prelude::*;
use leptos_router::hooks::use_navigate;
use wasm_bindgen::{closure::Closure, JsCast};

use crate::components::Icon;

/// Shared by the Filters tabs: whether My rules has unsaved edits, and the place the user tried
/// to go while it does.
#[derive(Clone, Copy)]
pub struct NavGuard {
    pub dirty: RwSignal<bool>,
    pub pending: RwSignal<Option<String>>,
}

impl NavGuard {
    pub fn new(dirty: RwSignal<bool>) -> Self {
        Self {
            dirty,
            pending: RwSignal::new(None),
        }
    }

    /// Go to `to` now, or ask first when there are unsaved edits. True when it went.
    pub fn go(&self, to: &str, navigate: &dyn Fn(&str)) -> bool {
        if self.dirty.get_untracked() {
            self.pending.set(Some(to.to_string()));
            false
        } else {
            navigate(to);
            true
        }
    }
}

/// The path (and query) of the current address.
fn here() -> (String, String) {
    let loc = web_sys::window().map(|w| w.location());
    let path = loc
        .as_ref()
        .and_then(|l| l.pathname().ok())
        .unwrap_or_default();
    let rest = loc
        .map(|l| {
            format!(
                "{}{}",
                l.search().unwrap_or_default(),
                l.hash().unwrap_or_default()
            )
        })
        .unwrap_or_default();
    (path, rest)
}

/// Ask before leaving. `on_keep` is called when the user chooses to keep editing.
#[component]
pub fn LeaveGuard(guard: NavGuard, on_keep: Callback<()>) -> impl IntoView {
    let navigate = use_navigate();
    let (dirty, pending) = (guard.dirty, guard.pending);
    let at = StoredValue::new_local(here());

    let unload = window_event_listener_untyped("beforeunload", move |ev: web_sys::Event| {
        if dirty.try_get_untracked().unwrap_or(false) {
            ev.prevent_default();
        }
    });
    // Links: capture phase, so this runs before the router follows them.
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
    // Back and Forward: the address has already changed when this fires. Within this page (a
    // tab change) nothing is lost; to another page, put the address back and ask.
    let pop = Closure::<dyn FnMut(web_sys::Event)>::new(move |ev: web_sys::Event| {
        if !dirty.try_get_untracked().unwrap_or(false) {
            return;
        }
        let (path, rest) = here();
        let (cur_path, cur_rest) = at.get_value();
        if path == cur_path {
            at.set_value((path, rest));
            return;
        }
        // The router must not follow it.
        ev.stop_immediate_propagation();
        if let Some(h) = web_sys::window().and_then(|w| w.history().ok()) {
            let _ = h.push_state_with_url(
                &wasm_bindgen::JsValue::NULL,
                "",
                Some(&format!("{cur_path}{cur_rest}")),
            );
        }
        pending.set(Some(format!("{path}{rest}")));
    });
    if let Some(w) = web_sys::window() {
        let _ = w.add_event_listener_with_callback_and_bool(
            "click",
            click.as_ref().unchecked_ref(),
            true,
        );
        let _ = w.add_event_listener_with_callback_and_bool(
            "popstate",
            pop.as_ref().unchecked_ref(),
            true,
        );
    }
    let holder = StoredValue::new_local(Some((unload, click, pop)));
    on_cleanup(move || {
        holder.try_update_value(|h| {
            if let Some((u, c, p)) = h.take() {
                u.remove();
                if let Some(w) = web_sys::window() {
                    let _ = w.remove_event_listener_with_callback_and_bool(
                        "click",
                        c.as_ref().unchecked_ref(),
                        true,
                    );
                    let _ = w.remove_event_listener_with_callback_and_bool(
                        "popstate",
                        p.as_ref().unchecked_ref(),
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
                    <span class="bt"><b>"You have unsaved rules."</b>" Leave without saving them? Your text stays in this tab and comes back if you return."</span>
                    <span class="ba">
                        <button type="button" class="btn" on:click=move |_| {
                            pending.set(None);
                            on_keep.run(());
                        }>"Keep editing"</button>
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
