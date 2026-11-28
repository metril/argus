//! Engine build state shared by the Filters pages: a poll that runs while a page is open, and a
//! nudge so a write makes it look again soon.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use leptos::prelude::*;

use crate::api::filters::{BuildState, BuildSummary};
use crate::api::ApiClient;
use crate::components::Pill;
use crate::utils::format_number;

thread_local! {
    static NUDGE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Ask the build poll to check again soon (call after a write succeeds).
pub fn nudge_build_poll() {
    NUDGE.with(|n| n.set(true));
}

fn take_nudge() -> bool {
    NUDGE.with(|n| n.replace(false))
}

fn peek_nudge() -> bool {
    NUDGE.with(|n| n.get())
}

/// True while the page is in a background tab.
fn tab_hidden() -> bool {
    web_sys::window()
        .and_then(|w| w.document())
        .is_some_and(|d| d.hidden())
}

/// What the poll reports.
#[derive(Clone, Copy)]
pub struct BuildWatch {
    pub summary: RwSignal<Option<BuildSummary>>,
    /// Bumped each time a build finishes (a new `built_at`), never otherwise.
    pub finished: RwSignal<u32>,
    /// The last poll failed.
    pub failing: RwSignal<bool>,
}

impl BuildWatch {
    pub fn building(&self) -> bool {
        self.summary
            .with(|s| s.as_ref().is_some_and(|b| b.building))
    }
}

/// Poll the build state while the calling page is mounted: fast while a build runs, backing off
/// (3 s, 6 s, 12 s, then 15 s) while idle, paused while the tab is hidden. A nudge resets it.
pub fn watch_build() -> BuildWatch {
    let w = BuildWatch {
        summary: RwSignal::new(None),
        finished: RwSignal::new(0),
        failing: RwSignal::new(false),
    };
    let alive = Arc::new(AtomicBool::new(true));
    let flag = alive.clone();
    on_cleanup(move || flag.store(false, Ordering::Relaxed));
    wasm_bindgen_futures::spawn_local(async move {
        let client = ApiClient::new();
        let mut was_building = false;
        let mut seen_built = false;
        let mut last_built = None;
        let mut idle_ms = 3000u32;
        while alive.load(Ordering::Relaxed) {
            if take_nudge() {
                idle_ms = 3000;
            }
            if tab_hidden() {
                gloo_timers::future::TimeoutFuture::new(2000).await;
                continue;
            }
            match client.get_build_summary().await {
                Ok(b) => {
                    let _ = w.failing.try_set(false);
                    let built_at = b.built_at.clone();
                    if (was_building && !b.building) || (seen_built && built_at != last_built) {
                        let _ = w.finished.try_update(|n| *n += 1);
                    }
                    seen_built = true;
                    last_built = built_at;
                    was_building = b.building;
                    idle_ms = if b.building {
                        3000
                    } else {
                        (idle_ms * 2).min(15_000)
                    };
                    let _ = w.summary.try_set(Some(b));
                }
                Err(_) => {
                    let _ = w.failing.try_set(true);
                }
            }
            // Sleep in 1 s steps so a nudge cuts the wait short.
            let mut waited = 0;
            while waited < idle_ms && alive.load(Ordering::Relaxed) && !peek_nudge() {
                gloo_timers::future::TimeoutFuture::new(1000).await;
                waited += 1000;
            }
        }
    });
    w
}

/// One-line build state: idle totals, download progress, compiling or the last failure.
#[component]
pub fn BuildIndicator(watch: BuildWatch) -> impl IntoView {
    view! {
        <div class="fl-build" role="status">
            {move || {
                if watch.failing.get() && watch.summary.with(|s| s.is_none()) {
                    return view! { <span class="dim">"Build state unavailable"</span> }.into_any();
                }
                match watch.summary.get() {
                    None => view! { <span class="dim">"Checking build state"</span> }.into_any(),
                    Some(b) => {
                        let state = match &b.state {
                            BuildState::Idle => "Idle".to_string(),
                            BuildState::Fetching { done, total } => format!("Fetching lists {done}/{total}"),
                            BuildState::Compiling => "Compiling".to_string(),
                            BuildState::Failed { error } => format!("Last build failed, previous rules still active: {error}"),
                        };
                        let failed = matches!(b.state, BuildState::Failed { .. });
                        let totals = format!(
                            "{} network, {} cosmetic, {} domains, {} extended rules, built in {} ms",
                            format_number(b.network as u64), format_number(b.cosmetic as u64),
                            format_number(b.domain_set as u64), format_number(b.ext as u64),
                            format_number(b.compile_ms)
                        );
                        view! {
                            <Pill kind=if failed { "failed" } else if b.building { "pass" } else { "ok" } text=state />
                            <span class="dim">{totals}</span>
                        }.into_any()
                    }
                }
            }}
        </div>
    }
}
