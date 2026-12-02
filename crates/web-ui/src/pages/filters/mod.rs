//! Filters: the lists (`/filters`), your own rules, per-site switches, a URL tester, and one page per list
//! (`/filters/:id`). The page logic that needs no browser is in `logic`.

mod build;
mod catalogue;
mod dynamic;
mod dynamic_logic;
mod guard;
mod lists;
mod logic;
mod my_rules;
mod switches;
mod switches_logic;
mod test_url;
mod viewer;
mod window;

use leptos::prelude::*;

use crate::components::{Layout, Tabs};

pub use guard::install_pop_guard;
pub use viewer::FilterViewPage;

use build::watch_build;
use guard::{LeaveGuard, NavGuard};
use lists::ListsTab;
use my_rules::MyRulesTab;
use switches::SwitchesTab;
use test_url::TestUrlTab;

/// Seconds since an RFC 3339 timestamp (`None` when absent or unparsable).
pub(super) fn secs_since(ts: Option<&str>) -> Option<u64> {
    let ms = js_sys::Date::parse(ts?);
    (!ms.is_nan()).then(|| ((js_sys::Date::now() - ms) / 1000.0).max(0.0) as u64)
}

/// Seconds until an RFC 3339 timestamp (negative when past).
pub(super) fn secs_until(ts: Option<&str>) -> Option<i64> {
    let ms = js_sys::Date::parse(ts?);
    (!ms.is_nan()).then(|| ((ms - js_sys::Date::now()) / 1000.0) as i64)
}

/// Focus an element by id on the next tick (after the view that holds it has rendered).
pub(super) fn focus_soon(id: String) {
    gloo_timers::callback::Timeout::new(0, move || {
        use wasm_bindgen::JsCast;
        if let Some(el) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.get_element_by_id(&id))
            .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        {
            let _ = el.focus();
        }
    })
    .forget();
}

/// `/filters`: Lists, My rules, Site switches and Test a URL, each with its own URL (`?tab=`).
#[component]
pub fn FiltersPage() -> impl IntoView {
    let tab = RwSignal::new(String::new());
    let dirty = RwSignal::new(false);
    let watch = watch_build();
    let guard = NavGuard::new(dirty);
    provide_context(guard);

    let items = Signal::derive(move || {
        vec![
            ("lists".to_string(), "Lists".to_string(), None),
            (
                "rules".to_string(),
                if dirty.get() {
                    "My rules (unsaved)".to_string()
                } else {
                    "My rules".to_string()
                },
                None,
            ),
            ("switches".to_string(), "Site switches".to_string(), None),
            ("test".to_string(), "Test a URL".to_string(), None),
        ]
    });

    view! {
        <Layout class="tkp flp">
            <div class="ph">
                <div class="t">
                    <h1>"Filters"</h1>
                    <p class="muted">"Block lists, your own rules, per-site switches and a way to test them."</p>
                </div>
            </div>
            <LeaveGuard guard=guard on_keep=Callback::new(move |()| {
                // Back to the editor, unless it is already showing.
                if tab.get_untracked() != "rules" {
                    crate::components::tabs::push_tab("rules", false);
                    tab.set("rules".to_string());
                }
            }) />
            <Tabs items=items active=tab label="Filters sections" />
            <div role="tabpanel" id="panel-lists" aria-labelledby="tab-lists" class="fl-panel" hidden=move || tab.get() != "lists">
                <Show when=move || tab.get() == "lists">
                    <ListsTab watch=watch />
                </Show>
            </div>
            // The editor stays mounted so switching tabs never loses unsaved edits.
            <div role="tabpanel" id="panel-rules" aria-labelledby="tab-rules" class="fl-panel" hidden=move || tab.get() != "rules">
                <MyRulesTab dirty=dirty />
            </div>
            <div role="tabpanel" id="panel-switches" aria-labelledby="tab-switches" class="fl-panel" hidden=move || tab.get() != "switches">
                <Show when=move || tab.get() == "switches">
                    <SwitchesTab />
                </Show>
            </div>
            <div role="tabpanel" id="panel-test" aria-labelledby="tab-test" class="fl-panel" hidden=move || tab.get() != "test">
                <Show when=move || tab.get() == "test">
                    <TestUrlTab />
                </Show>
            </div>
        </Layout>
    }
}
