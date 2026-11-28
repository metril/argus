//! Windowed, cursor-paged list used by Site rules and Filter lists: fixed row height with
//! spacer padding, only rows near the viewport in the DOM, next page fetched near the bottom.
//! Also URL-query persistence helpers (replaceState).

use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use leptos::prelude::*;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::JsCast;

use crate::api::ApiError;

/// `(items, next_cursor, total)` of one fetched page.
pub type FetchResult<T> = Result<(Vec<T>, Option<String>, usize), ApiError>;
pub type FetchFut<T> = Pin<Box<dyn Future<Output = FetchResult<T>>>>;
/// `fetch(cursor, from)`.
pub type Fetcher<T> = Rc<dyn Fn(Option<String>, Option<String>) -> FetchFut<T>>;

/// The fetch that last failed, so Retry repeats that one and not a different one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failed {
    /// A restart (optionally seeking to `from`).
    Reload(Option<String>),
    /// The next page.
    More,
}

/// What Retry does: repeat the failed fetch; with no record of one, restart an empty list and
/// fetch the next page of a loaded one.
pub fn retry_plan(failed: Option<Failed>, has_items: bool) -> Failed {
    failed.unwrap_or(if has_items {
        Failed::More
    } else {
        Failed::Reload(None)
    })
}

/// Whether the next page may be fetched now: there is a cursor, nothing is in flight and the
/// last fetch did not fail (a failed one resumes through Retry, not in a hot loop).
pub fn may_fetch_more(has_cursor: bool, loading: bool, failed: bool) -> bool {
    has_cursor && !loading && !failed
}

/// Loaded rows plus paging state.
pub struct Feed<T: Send + Sync + 'static> {
    pub items: RwSignal<Vec<T>>,
    pub next: RwSignal<Option<String>>,
    pub total: RwSignal<usize>,
    pub loading: RwSignal<bool>,
    /// Message of the last failed fetch (cleared by the next success or retry).
    pub error: RwSignal<Option<String>>,
    /// Bumped when the list restarts so the scroller jumps to the top.
    pub tok: RwSignal<u32>,
    gen: RwSignal<u64>,
    failed: RwSignal<Option<Failed>>,
    fetch: StoredValue<Fetcher<T>, LocalStorage>,
}
impl<T: Send + Sync + 'static> Clone for Feed<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T: Send + Sync + 'static> Copy for Feed<T> {}

impl<T: Clone + Send + Sync + 'static> Feed<T> {
    pub fn new(fetch: Fetcher<T>) -> Self {
        Self {
            items: RwSignal::new(Vec::new()),
            next: RwSignal::new(None),
            total: RwSignal::new(0),
            loading: RwSignal::new(false),
            error: RwSignal::new(None),
            tok: RwSignal::new(0),
            gen: RwSignal::new(0),
            failed: RwSignal::new(None),
            fetch: StoredValue::new_local(fetch),
        }
    }

    /// Start over (optionally seeking to `from`). If `keep_if_empty` and the seek returns
    /// nothing, the current rows stay and `on_done(0)` is called.
    pub fn reload(
        &self,
        from: Option<String>,
        keep_if_empty: bool,
        on_done: Option<Callback<usize>>,
    ) {
        let me = *self;
        let g = me.gen.get_untracked() + 1;
        me.gen.set(g);
        me.loading.set(true);
        let fut = (me.fetch.get_value())(None, from.clone());
        wasm_bindgen_futures::spawn_local(async move {
            let r = fut.await;
            if me.gen.get_untracked() != g {
                return;
            }
            me.loading.set(false);
            if let Err(e) = &r {
                me.error.set(Some(e.to_string()));
                me.failed.set(Some(Failed::Reload(from)));
            }
            if let Ok((items, next, total)) = r {
                me.error.set(None);
                me.failed.set(None);
                let n = items.len();
                if n == 0 && keep_if_empty {
                    if let Some(cb) = on_done {
                        cb.run(0);
                    }
                    return;
                }
                me.items.set(items);
                me.next.set(next);
                me.total.set(total);
                me.tok.update(|t| *t += 1);
                if let Some(cb) = on_done {
                    cb.run(n);
                }
            }
        });
    }

    /// Retry after a failed fetch: restart when nothing is loaded, else fetch the next page.
    pub fn retry(&self) {
        let had_items = self.items.with_untracked(|v| !v.is_empty());
        let plan = retry_plan(self.failed.get_untracked(), had_items);
        self.error.set(None);
        self.failed.set(None);
        // A superseded in-flight fetch must not leave `loading` stuck and block the retry.
        self.loading.set(false);
        match plan {
            Failed::More => self.more(),
            Failed::Reload(from) => self.reload(from, false, None),
        }
    }

    /// Fetch the next page, if any.
    pub fn more(&self) {
        let me = *self;
        let Some(cursor) = me.next.get_untracked() else {
            return;
        };
        // After a failure, paging resumes only through `retry` (no hot loop on a dead endpoint).
        if !may_fetch_more(
            true,
            me.loading.get_untracked(),
            me.error.get_untracked().is_some(),
        ) {
            return;
        }
        let g = me.gen.get_untracked();
        me.loading.set(true);
        let fut = (me.fetch.get_value())(Some(cursor), None);
        wasm_bindgen_futures::spawn_local(async move {
            let r = fut.await;
            if me.gen.get_untracked() != g {
                return;
            }
            me.loading.set(false);
            if let Err(e) = &r {
                me.error.set(Some(e.to_string()));
                me.failed.set(Some(Failed::More));
            }
            if let Ok((items, next, total)) = r {
                me.error.set(None);
                me.failed.set(None);
                me.items.update(|v| v.extend(items));
                me.next.set(next);
                me.total.set(total);
            }
        });
    }

    #[allow(unused_assignments)]
    /// Re-fetch everything currently loaded in place (scroll position kept).
    pub fn refresh_loaded(&self) {
        let me = *self;
        let want = me.items.get_untracked().len().max(1);
        let g = me.gen.get_untracked() + 1;
        me.gen.set(g);
        let fetch = me.fetch.get_value();
        wasm_bindgen_futures::spawn_local(async move {
            let (mut all, mut cursor, mut total) = (Vec::new(), None::<String>, None::<usize>);
            loop {
                match fetch(cursor.clone(), None).await {
                    Ok((items, next, t)) => {
                        all.extend(items);
                        total = Some(t);
                        cursor = next;
                    }
                    Err(_) => return,
                }
                if cursor.is_none() || all.len() >= want {
                    break;
                }
            }
            if me.gen.get_untracked() != g {
                return;
            }
            me.items.set(all);
            me.next.set(cursor);
            me.total.set(total.unwrap_or(0));
            me.error.set(None);
            me.loading.set(false);
        });
    }
}

/// The row with this id, if loaded.
pub fn find_by_id<'a, T>(items: &'a [T], id: &str, id_of: fn(&T) -> &str) -> Option<&'a T> {
    items.iter().find(|x| id_of(x) == id)
}

/// Live view of one row: follows the newest copy of the item with `initial`'s id, so a row keyed
/// by id updates in place (no remount, scroll position kept). If the item is gone it keeps the
/// initial value until its row is removed. A memo: one scan per update, and dependents rerun
/// only when this row's data changed.
pub fn live_row<T>(items: impl Into<Signal<Vec<T>>>, initial: T, id_of: fn(&T) -> &str) -> Memo<T>
where
    T: Clone + PartialEq + Send + Sync + 'static,
{
    let items: Signal<Vec<T>> = items.into();
    let id = id_of(&initial).to_string();
    Memo::new(move |_| {
        items
            .with(|v| find_by_id(v, &id, id_of).cloned())
            .unwrap_or_else(|| initial.clone())
    })
}

#[cfg(test)]
mod paging_tests {
    use super::*;

    #[test]
    fn near_end_means_within_160px_of_the_visible_bottom() {
        assert!(near_end(900.0, 800.0));
        assert!(near_end(960.0, 800.0));
        assert!(!near_end(961.0, 800.0));
        assert!(near_end(-50.0, 800.0), "list scrolled past the top");
    }

    #[test]
    fn retry_repeats_the_fetch_that_failed() {
        assert_eq!(
            retry_plan(Some(Failed::Reload(Some("e".into()))), true),
            Failed::Reload(Some("e".into())),
            "a failed restart is not turned into a next-page fetch of stale rows"
        );
        assert_eq!(retry_plan(Some(Failed::More), true), Failed::More);
        assert_eq!(retry_plan(None, true), Failed::More);
        assert_eq!(retry_plan(None, false), Failed::Reload(None));
    }

    #[test]
    fn paging_resumes_after_a_retry_but_not_in_a_hot_loop() {
        assert!(may_fetch_more(true, false, false));
        assert!(!may_fetch_more(true, false, true), "failed: wait for Retry");
        assert!(!may_fetch_more(true, true, false), "one fetch at a time");
        assert!(
            !may_fetch_more(false, false, false),
            "no cursor, end of list"
        );
    }
}

#[cfg(test)]
mod row_tests {
    use super::*;

    #[derive(Clone, PartialEq)]
    struct R(String, u32);
    fn id(r: &R) -> &str {
        &r.0
    }

    #[test]
    fn a_row_follows_edits_by_id_and_keeps_its_value_when_dropped() {
        let items = RwSignal::new(vec![R("a".into(), 1), R("b".into(), 2)]);
        let b = live_row(items, R("b".into(), 2), id);
        assert_eq!(b.get().1, 2);
        items.update(|v| v[1].1 = 5);
        assert_eq!(b.get().1, 5, "edit shows without a new key");
        items.update(|v| v.insert(0, R("z".into(), 9)));
        assert_eq!(b.get().1, 5, "position changes do not matter");
        items.set(vec![]);
        assert_eq!(
            b.get().1,
            2,
            "gone: initial value stays until the row is removed"
        );
        assert!(find_by_id(&[R("a".into(), 1)], "q", id).is_none());
    }

    #[test]
    fn a_row_scans_once_per_update_and_ignores_unrelated_edits() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SCANS: AtomicUsize = AtomicUsize::new(0);
        fn counted(r: &R) -> &str {
            SCANS.fetch_add(1, Ordering::SeqCst);
            &r.0
        }
        let items = RwSignal::new(vec![R("a".into(), 1), R("b".into(), 2)]);
        let b = live_row(items, R("b".into(), 2), counted);
        b.get();
        let n = SCANS.load(Ordering::SeqCst);
        b.get();
        b.get();
        assert_eq!(
            SCANS.load(Ordering::SeqCst),
            n,
            "repeat reads reuse the memo"
        );
        items.update(|v| v[0].1 = 8);
        assert_eq!(
            b.get().1,
            2,
            "an unrelated edit leaves this row's value as it was"
        );
        assert!(
            SCANS.load(Ordering::SeqCst) > n,
            "the update caused one rescan"
        );
    }
}

/// Windowed scroller. `render` makes one row; rows must be direct children of the wrapper
/// (their height is forced to `row_h` by CSS via `--rowh`).
#[component]
pub fn VList<T>(
    items: RwSignal<Vec<T>>,
    #[prop(into)] row_h: Signal<f64>,
    key: fn(&T) -> String,
    render: Callback<T, AnyView>,
    on_end: Callback<()>,
    on_anchor: Callback<usize>,
    #[prop(into)] reset: Signal<u32>,
    #[prop(into)] label: String,
    /// Render rows inside `<ul class="flist">` (for `<li>` rows) instead of a `<div>`.
    #[prop(optional)]
    as_list: bool,
    /// Feed error to show with a Retry button.
    #[prop(optional)]
    error: Option<RwSignal<Option<String>>>,
    #[prop(optional)] on_retry: Option<Callback<()>>,
) -> impl IntoView
where
    T: Clone + Send + Sync + 'static,
{
    let node: NodeRef<leptos::html::Div> = NodeRef::new();
    let top = RwSignal::new(0.0f64);
    let height = RwSignal::new(560.0f64);

    let check_end = move || {
        if let Some(el) = node.get_untracked() {
            let el: web_sys::HtmlElement = el.into();
            let (t, h, s) = (
                el.scroll_top() as f64,
                el.client_height() as f64,
                el.scroll_height() as f64,
            );
            top.set(t);
            height.set(h.max(100.0));
            if t + h >= s - 160.0 {
                on_end.run(());
            }
        }
    };
    // After rows arrive, a short list may still not fill the viewport: ask for more.
    Effect::new(move |_| {
        items.track();
        check_end();
    });
    Effect::new(move |_| {
        reset.track();
        if let Some(el) = node.get() {
            let el: web_sys::HtmlElement = el.into();
            el.set_scroll_top(0);
            top.set(0.0);
        }
    });

    // Window of rows to keep in the DOM: ~1 screen above and below the viewport.
    let range = Memo::new(move |_| {
        let rh = row_h.get();
        let n = items.with(|v| v.len());
        let first = (top.get() / rh) as usize;
        let vis = (height.get() / rh).ceil() as usize + 1;
        let start = first.saturating_sub(vis) / 8 * 8;
        let end = (first + 2 * vis).div_ceil(8) * 8;
        (start.min(n), end.min(n))
    });
    Effect::new(move |_| {
        let rh = row_h.get_untracked();
        on_anchor.run((top.get() / rh) as usize);
    });

    let rows = move || {
        let Some((s, e)) = range.try_get() else {
            return Vec::new();
        };
        items
            .try_with(|v| v[s.min(v.len())..e.min(v.len())].to_vec())
            .unwrap_or_default()
    };
    let pad = move || {
        let (Some((s, e)), Some(n), Some(rh)) = (
            range.try_get(),
            items.try_with(|v| v.len()),
            row_h.try_get(),
        ) else {
            return String::new();
        };
        format!(
            "padding-top:{}px;padding-bottom:{}px",
            s as f64 * rh,
            n.saturating_sub(e) as f64 * rh
        )
    };
    let body = move || {
        view! {
            <For each=rows key=move |t| key(t) children=move |t| render.run(t) />
        }
    };

    let banner = move || {
        error.and_then(|e| e.get()).map(|msg| {
            view! {
                <div class="vlist-err" role="alert">
                    <span>{format!("Failed to load: {msg}")}</span>
                    <button type="button" class="btn sm" on:click=move |_| {
                        if let Some(cb) = on_retry { cb.run(()); }
                    }>"Retry"</button>
                </div>
            }
        })
    };

    view! {
        {banner}
        <div
            class="vlist"
            node_ref=node
            tabindex="0"
            role="region"
            aria-label=label
            style=move || format!("--rowh:{}px", row_h.get())
            on:scroll=move |_| check_end()
        >
            {if as_list {
                view! { <ul class="flist" style=pad>{body}</ul> }.into_any()
            } else {
                view! { <div style=pad>{body}</div> }.into_any()
            }}
        </div>
    }
}

/// Scroll box for tables and chip lists whose rows have no fixed height: asks the feed for the
/// next page near the bottom and shows its error and a loaded-of-total line.
#[component]
pub fn Scroller<T>(
    feed: Feed<T>,
    #[prop(optional)] class: &'static str,
    /// Element id of the scroll box.
    #[prop(optional)]
    id: &'static str,
    /// Accessible name of the scroll box (makes it a labelled region).
    #[prop(optional)]
    label: &'static str,
    /// Hide the loaded-count footer (the page shows its own).
    #[prop(optional)]
    no_foot: bool,
    children: ChildrenFn,
) -> impl IntoView
where
    T: Clone + Send + Sync + 'static,
{
    let node: NodeRef<leptos::html::Div> = NodeRef::new();
    let check_end = move || {
        if let Some(el) = node.get_untracked() {
            let el: web_sys::HtmlElement = el.into();
            // Below 640px a table becomes cards and the box stops being a scroll container
            // (`overflow: visible`): an ancestor (`.main`) scrolls, so load more when the end of
            // the list is near the bottom of that ancestor's visible area.
            if overflow_y(&el) == "visible" {
                let boundary = scroll_parent(&el)
                    .map(|p| p.get_bounding_client_rect().bottom())
                    .unwrap_or_else(|| {
                        web_sys::window()
                            .and_then(|w| w.inner_height().ok())
                            .and_then(|v| v.as_f64())
                            .unwrap_or(800.0)
                    });
                if near_end(el.get_bounding_client_rect().bottom(), boundary) {
                    feed.more();
                }
            } else if (el.scroll_top() + el.client_height()) as f64
                >= el.scroll_height() as f64 - 160.0
            {
                feed.more();
            }
        }
    };
    // Listen on the element that really scrolls: the nearest scrolling ancestor of the box.
    let listener = StoredValue::new_local(None::<(web_sys::EventTarget, Closure<dyn FnMut()>)>);
    Effect::new(move |_| {
        let Some(el) = node.get() else { return };
        let el: web_sys::HtmlElement = el.into();
        let target: web_sys::EventTarget = match scroll_parent(&el) {
            Some(p) => p.into(),
            None => match web_sys::window() {
                Some(w) => w.into(),
                None => return,
            },
        };
        let cb = Closure::<dyn FnMut()>::new(check_end);
        let _ = target.add_event_listener_with_callback("scroll", cb.as_ref().unchecked_ref());
        listener.set_value(Some((target, cb)));
    });
    on_cleanup(move || {
        listener.try_update_value(|h| {
            if let Some((t, cb)) = h.take() {
                let _ =
                    t.remove_event_listener_with_callback("scroll", cb.as_ref().unchecked_ref());
            }
        });
    });
    // A short first page may not fill the box: keep asking until it does or the list ends.
    Effect::new(move |_| {
        feed.items.track();
        check_end();
    });
    // The list restarted (new filter, reload): back to the top.
    Effect::new(move |_| {
        feed.tok.track();
        if let Some(el) = node.get() {
            let el: web_sys::HtmlElement = el.into();
            el.set_scroll_top(0);
        }
    });
    view! {
        {move || feed.error.get().map(|msg| view! {
            <div class="vlist-err" role="alert">
                <span>{format!("Failed to load: {msg}")}</span>
                <button type="button" class="btn sm" on:click=move |_| feed.retry()>"Retry"</button>
            </div>
        })}
        <div class=format!("scrollbox {class}") id=(!id.is_empty()).then_some(id) node_ref=node tabindex="0"
            role=(!label.is_empty()).then_some("region") aria-label=(!label.is_empty()).then_some(label)
            on:scroll=move |_| check_end()>
            {children()}
        </div>
        {(!no_foot).then(|| view! {
            <div class="vfoot" aria-live="polite">
                <span>{move || if feed.loading.get() { "Loading...".to_string() } else { format!("{} loaded", feed.items.with(|v| v.len())) }}</span>
                <span>{move || if feed.next.get().is_some() { "scroll for more" } else { "end of list" }}</span>
            </div>
        })}
    }
}

fn overflow_y(el: &web_sys::HtmlElement) -> String {
    web_sys::window()
        .and_then(|w| w.get_computed_style(el).ok().flatten())
        .and_then(|c| c.get_property_value("overflow-y").ok())
        .unwrap_or_default()
}

/// The nearest ancestor that scrolls vertically (`overflow-y: auto|scroll`), if any.
fn scroll_parent(el: &web_sys::HtmlElement) -> Option<web_sys::HtmlElement> {
    let mut cur = el.parent_element();
    while let Some(p) = cur {
        let h: web_sys::HtmlElement = p.clone().dyn_into().ok()?;
        if matches!(overflow_y(&h).as_str(), "auto" | "scroll") {
            return Some(h);
        }
        cur = p.parent_element();
    }
    None
}

/// The list's bottom edge is within one screenful's lead (160px) of the visible area's bottom.
pub fn near_end(list_bottom: f64, visible_bottom: f64) -> bool {
    list_bottom <= visible_bottom + 160.0
}

/// True under the 760px breakpoint.
pub fn is_narrow() -> bool {
    web_sys::window()
        .and_then(|w| w.inner_width().ok())
        .and_then(|v| v.as_f64())
        .map(|w| w < 760.0)
        .unwrap_or(false)
}

fn dec(s: &str) -> String {
    js_sys::decode_uri_component(s)
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_else(|| s.to_string())
}

/// Read a key of the page's query string.
pub fn query_get(key: &str) -> Option<String> {
    let search = web_sys::window()?.location().search().ok()?;
    search
        .trim_start_matches('?')
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| dec(&v.replace('+', " ")))
        .filter(|v| !v.is_empty())
}

/// Set (`Some`) or remove (`None`) keys of the query string with `history.replaceState`,
/// leaving every other key and the path alone.
pub fn query_set(pairs: &[(&str, Option<String>)]) {
    let Some(w) = web_sys::window() else { return };
    let loc = w.location();
    let (Ok(path), Ok(search), Ok(hash)) = (loc.pathname(), loc.search(), loc.hash()) else {
        return;
    };
    let mut kept: Vec<(String, String)> = search
        .trim_start_matches('?')
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .filter(|(k, _)| !pairs.iter().any(|(pk, _)| pk == k))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    for (k, v) in pairs {
        if let Some(v) = v.as_ref().filter(|v| !v.is_empty()) {
            kept.push((k.to_string(), String::from(js_sys::encode_uri_component(v))));
        }
    }
    let q = kept
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let url = if q.is_empty() {
        format!("{path}{hash}")
    } else {
        format!("{path}?{q}{hash}")
    };
    if let Ok(h) = w.history() {
        let _ = h.replace_state_with_url(&wasm_bindgen::JsValue::NULL, "", Some(&url));
        // A leave guard restores this address after a blocked Back, not an older one.
        crate::components::tabs::remember_url(&url);
    }
}

/// Letters for the A-Z rail.
pub const LETTERS: [char; 26] = [
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's',
    't', 'u', 'v', 'w', 'x', 'y', 'z',
];

/// Rail letters with no rows, from the server's `counts.letters` (first characters present).
/// An empty list means the server did not say, so nothing is disabled.
pub fn dead_letters(letters: &[String]) -> Vec<char> {
    if letters.is_empty() {
        return Vec::new();
    }
    LETTERS
        .iter()
        .copied()
        .filter(|l| {
            !letters
                .iter()
                .any(|s| s.chars().next().is_some_and(|c| c.eq_ignore_ascii_case(l)))
        })
        .collect()
}
