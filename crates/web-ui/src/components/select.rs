//! Dropdown (`role="combobox"` button + `role="listbox"` popup) that replaces the browser's own select control.
//!
//! Same look, sizes and keyboard behaviour as the extension's `Select`. The popup is
//! `position:fixed` (so cards, tables, drawers, modals and the scrolling `.main` never clip it),
//! opens upwards when there is no room below, and closes on an outside press, a scroll or a resize.

use std::sync::atomic::{AtomicUsize, Ordering};

use leptos::prelude::*;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::JsCast;

/// One entry of a `Select`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectOption {
    pub value: String,
    pub label: String,
    pub disabled: bool,
}

impl SelectOption {
    pub fn new(value: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            label: label.into(),
            disabled: false,
        }
    }

    /// Mark the entry as not choosable.
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
}

/// Options whose value is also their label.
pub fn plain_options(values: &[&str]) -> Vec<SelectOption> {
    values.iter().map(|v| SelectOption::new(*v, *v)).collect()
}

/// Options from `(value, label)` pairs.
pub fn pair_options(pairs: &[(&str, &str)]) -> Vec<SelectOption> {
    pairs
        .iter()
        .map(|(v, l)| SelectOption::new(*v, *l))
        .collect()
}

// ---- pure logic (unit-tested natively) ----

/// Next choosable index from `from` in direction `dir` (+1 / -1), without wrapping. With no
/// current index it starts at the matching end. Stays on `from` when nothing further is enabled.
pub fn step(disabled: &[bool], from: Option<usize>, dir: i8) -> Option<usize> {
    let Some(cur) = from else {
        return edge(disabled, dir < 0);
    };
    let mut i = cur as isize + isize::from(dir);
    while i >= 0 && (i as usize) < disabled.len() {
        if !disabled[i as usize] {
            return Some(i as usize);
        }
        i += isize::from(dir);
    }
    from
}

/// First (or last) choosable index.
pub fn edge(disabled: &[bool], last: bool) -> Option<usize> {
    if last {
        disabled.iter().rposition(|d| !d)
    } else {
        disabled.iter().position(|d| !d)
    }
}

/// Type-ahead: the choosable option whose label starts with `typed` (case-insensitive). One
/// letter, or the same letter repeated, cycles through the options starting with it, beginning
/// after `from`; a longer string is a prefix search that may keep the current option.
pub fn type_ahead(
    labels: &[String],
    disabled: &[bool],
    from: Option<usize>,
    typed: &str,
) -> Option<usize> {
    let typed = typed.to_lowercase();
    let first = typed.chars().next()?;
    let repeated = typed.chars().all(|c| c == first);
    let pattern: String = if repeated {
        first.to_string()
    } else {
        typed.clone()
    };
    let n = labels.len();
    if n == 0 {
        return None;
    }
    let start = match (from, repeated) {
        (Some(i), true) => i + 1,
        (Some(i), false) => i,
        (None, _) => 0,
    };
    (0..n)
        .map(|k| (start + k) % n)
        .find(|&i| !disabled[i] && labels[i].to_lowercase().starts_with(&pattern))
}

/// How long a pause ends a type-ahead word.
pub const TYPE_RESET_MS: f64 = 700.0;

/// The letters typed so far; a pause longer than `TYPE_RESET_MS` starts a new word.
#[derive(Default, Clone, Debug)]
pub struct TypeBuf {
    buf: String,
    at: f64,
}

impl TypeBuf {
    pub fn push(&mut self, ch: char, now: f64) -> &str {
        if now - self.at > TYPE_RESET_MS {
            self.buf.clear();
        }
        self.at = now;
        self.buf.push(ch);
        &self.buf
    }

    /// A word is in progress (a space then belongs to it, not to "choose").
    pub fn active(&self, now: f64) -> bool {
        !self.buf.is_empty() && now - self.at <= TYPE_RESET_MS
    }
}

static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

/// A unique DOM id base for one `Select` instance.
pub fn select_id() -> String {
    format!("sel{}", NEXT_ID.fetch_add(1, Ordering::Relaxed))
}

// ---- DOM helpers ----

type Undo = Box<dyn FnOnce()>;

/// Window listener in the capture phase; returns the function that removes it.
fn listen(ty: &'static str, f: impl FnMut(web_sys::Event) + 'static) -> Option<Undo> {
    let win = web_sys::window()?;
    let cb = Closure::<dyn FnMut(web_sys::Event)>::new(f);
    win.add_event_listener_with_callback_and_bool(ty, cb.as_ref().unchecked_ref(), true)
        .ok()?;
    Some(Box::new(move || {
        let _ =
            win.remove_event_listener_with_callback_and_bool(ty, cb.as_ref().unchecked_ref(), true);
        drop(cb);
    }))
}

fn doc() -> Option<web_sys::Document> {
    web_sys::window()?.document()
}

fn viewport() -> (f64, f64) {
    let Some(w) = web_sys::window() else {
        return (0.0, 0.0);
    };
    let f = |v: Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>| {
        v.ok().and_then(|v| v.as_f64()).unwrap_or(0.0)
    };
    (f(w.inner_width()), f(w.inner_height()))
}

/// Inline style that fixes the popup to the viewport under (or, with no room, over) the trigger.
fn popup_style(r: &web_sys::DomRect) -> String {
    let (_, vh) = viewport();
    let below = vh - r.bottom() - 12.0;
    let above = r.top() - 12.0;
    let up = below < 160.0 && above > below;
    let room = (if up { above } else { below }).clamp(96.0, 240.0);
    let edge = if up {
        format!("bottom:{}px", vh - r.top() + 4.0)
    } else {
        format!("top:{}px", r.bottom() + 4.0)
    };
    format!(
        "left:{}px;min-width:{}px;max-height:{room}px;{edge}",
        r.left(),
        r.width()
    )
}

/// After the popup rendered: pull it back inside the viewport and show the active option.
fn settle(list: &web_sys::HtmlElement, active: Option<web_sys::HtmlElement>) {
    let (vw, _) = viewport();
    let m = list.get_bounding_client_rect();
    if m.right() > vw - 8.0 {
        let left = (vw - 8.0 - m.width()).max(8.0);
        let _ = list.style().set_property("left", &format!("{left}px"));
    }
    if let Some(li) = active {
        let (t, h) = (li.offset_top(), li.offset_height());
        let (st, ch) = (list.scroll_top(), list.client_height());
        if t < st {
            list.set_scroll_top((t - 4).max(0));
        } else if t + h > st + ch {
            list.set_scroll_top(t + h - ch + 4);
        }
    }
}

/// A select. `value` is the chosen option's value; `on_change` runs when the user picks a
/// different one. Name it with `label` (aria-label), `labelled_by` (an element id) or a
/// `<label for=id>` and `id`.
#[component]
pub fn Select(
    #[prop(into)] options: Signal<Vec<SelectOption>>,
    #[prop(into)] value: Signal<String>,
    on_change: Callback<String>,
    /// Accessible name when there is no visible label.
    #[prop(into, optional)]
    label: Option<String>,
    /// Id of an element that names the control.
    #[prop(into, optional)]
    labelled_by: Option<String>,
    /// Id of the trigger button, for a `<label for>`; clicking that label focuses it.
    #[prop(into, optional)]
    id: Option<String>,
    /// Extra classes on the wrapper: `cap` (max 300px), `sm` (26px), `grow`, `inl`.
    #[prop(into, optional)]
    class: String,
    #[prop(into, optional)] disabled: Signal<bool>,
) -> impl IntoView {
    let base = StoredValue::new(select_id());
    let open = RwSignal::new(false);
    let act = RwSignal::new(0usize);
    let pos = RwSignal::new(String::new());
    let typed = StoredValue::new(TypeBuf::default());
    let root: NodeRef<leptos::html::Div> = NodeRef::new();
    let btn: NodeRef<leptos::html::Button> = NodeRef::new();
    let list: NodeRef<leptos::html::Ul> = NodeRef::new();
    let oid = move |i: usize| format!("{}-{i}", base.get_value());

    let cur = move || {
        let v = value.get();
        options.with(|o| o.iter().position(|x| x.value == v))
    };
    let flags =
        move || options.with_untracked(|o| o.iter().map(|x| x.disabled).collect::<Vec<_>>());
    let labels =
        move || options.with_untracked(|o| o.iter().map(|x| x.label.clone()).collect::<Vec<_>>());
    let cur_untracked = move || {
        let v = value.get_untracked();
        options.with_untracked(|o| o.iter().position(|x| x.value == v))
    };
    let focus_btn = move || {
        if let Some(b) = btn.get_untracked() {
            let _ = b.focus();
        }
    };

    let show = move || {
        if disabled.get_untracked() || open.get_untracked() {
            return;
        }
        let Some(b) = btn.get_untracked() else { return };
        pos.set(popup_style(&b.get_bounding_client_rect()));
        let start = cur_untracked()
            .or_else(|| edge(&flags(), false))
            .unwrap_or(0);
        act.set(start);
        open.set(true);
    };
    let close = move |refocus: bool| {
        open.set(false);
        typed.set_value(TypeBuf::default());
        if refocus {
            focus_btn();
        }
    };
    let pick = move |i: usize| {
        let Some(o) = options.with_untracked(|o| o.get(i).cloned()) else {
            return;
        };
        if o.disabled {
            return;
        }
        if value.get_untracked() != o.value {
            on_change.run(o.value);
        }
        close(true);
    };

    // Keep the active option in view and the popup inside the viewport once it is rendered.
    Effect::new(move |_| {
        if open.get() {
            let i = act.get();
            gloo_timers::callback::Timeout::new(0, move || {
                if let Some(l) = list.get_untracked() {
                    let l: web_sys::HtmlElement = l.into();
                    let li = doc()
                        .and_then(|d| d.get_element_by_id(&oid(i)))
                        .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok());
                    settle(&l, li);
                }
            })
            .forget();
        }
    });

    // Window listeners: outside press, scroll of any ancestor, resize, and `<label for>` clicks.
    let undo = StoredValue::new_local(Vec::<Undo>::new());
    let inside = move |t: Option<web_sys::EventTarget>| {
        let (Some(r), Some(t)) = (root.get_untracked(), t) else {
            return false;
        };
        t.dyn_ref::<web_sys::Node>()
            .is_some_and(|n| r.contains(Some(n)))
    };
    let mut hs = Vec::new();
    hs.extend(listen("pointerdown", move |ev| {
        if open.try_get_untracked().unwrap_or(false) && !inside(ev.target()) {
            close(false);
        }
    }));
    hs.extend(listen("scroll", move |ev| {
        if open.try_get_untracked().unwrap_or(false) && !inside(ev.target()) {
            close(false);
        }
    }));
    hs.extend(listen("resize", move |_| {
        if open.try_get_untracked().unwrap_or(false) {
            close(false);
        }
    }));
    if let Some(fid) = id.clone() {
        let sel = format!("label[for=\"{fid}\"]");
        hs.extend(listen("click", move |ev| {
            let hit = ev
                .target()
                .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
                .and_then(|e| e.closest(&sel).ok().flatten());
            if hit.is_some() {
                ev.prevent_default();
                if !disabled.try_get_untracked().unwrap_or(true) {
                    focus_btn();
                }
            }
        }));
    }
    undo.set_value(hs);
    on_cleanup(move || {
        undo.try_update_value(|v| v.drain(..).for_each(|f| f()));
    });

    let on_key = move |ev: web_sys::KeyboardEvent| {
        let key = ev.key();
        let now = js_sys::Date::now();
        let is_open = open.get_untracked();
        let n = options.with_untracked(|o| o.len());
        let word = typed.with_value(|t| t.active(now));
        let printable = key.chars().count() == 1
            && !ev.ctrl_key()
            && !ev.meta_key()
            && !ev.alt_key()
            && (key != " " || word);
        if printable {
            ev.prevent_default();
            let ch = key.chars().next().unwrap_or(' ');
            let mut buf = String::new();
            typed.update_value(|t| buf = t.push(ch, now).to_string());
            let from = if is_open {
                Some(act.get_untracked())
            } else {
                cur_untracked()
            };
            if let Some(i) = type_ahead(&labels(), &flags(), from, &buf) {
                if is_open {
                    act.set(i);
                } else if let Some(o) = options.with_untracked(|o| o.get(i).cloned()) {
                    if value.get_untracked() != o.value {
                        on_change.run(o.value);
                    }
                }
            }
            return;
        }
        if !is_open {
            if matches!(key.as_str(), "ArrowDown" | "ArrowUp" | "Enter" | " ") {
                ev.prevent_default();
                show();
            }
            return;
        }
        match key.as_str() {
            "ArrowDown" | "ArrowUp" => {
                ev.prevent_default();
                let d = if key == "ArrowDown" { 1 } else { -1 };
                if let Some(i) = step(&flags(), Some(act.get_untracked()), d) {
                    act.set(i);
                }
            }
            "Home" | "End" => {
                ev.prevent_default();
                if let Some(i) = edge(&flags(), key == "End") {
                    act.set(i);
                }
            }
            "Enter" | " " => {
                ev.prevent_default();
                if n > 0 {
                    pick(act.get_untracked());
                }
            }
            "Escape" => {
                // Only the list closes; an enclosing drawer or modal stays open.
                ev.prevent_default();
                ev.stop_propagation();
                close(true);
            }
            "Tab" => close(false),
            _ => {}
        }
    };

    let name = label.clone();
    let named_by = labelled_by.clone();
    view! {
        <div class=format!("sel {class}") node_ref=root>
            <button type="button" class="sel-b" node_ref=btn id=id.clone()
                role="combobox" aria-haspopup="listbox"
                aria-label=name aria-labelledby=named_by
                aria-expanded=move || open.get().to_string()
                aria-controls=move || format!("{}-l", base.get_value())
                aria-activedescendant=move || open.get().then(|| oid(act.get()))
                disabled=move || disabled.get()
                on:click=move |ev: web_sys::MouseEvent| {
                    // detail 0 is a keyboard- or label-made click; those are handled elsewhere.
                    if ev.detail() == 0 { return }
                    if open.get_untracked() { close(true) } else { show() }
                }
                on:keydown=on_key>
                <span class="sel-v">
                    {move || cur().and_then(|i| options.with(|o| o.get(i).map(|x| x.label.clone()))).unwrap_or_default()}
                </span>
                <span class="sel-sz" aria-hidden="true">
                    {move || options.get().into_iter().map(|o| view! { <span>{o.label}</span> }).collect_view()}
                </span>
            </button>
            <Show when=move || open.get()>
                <ul class="sel-l" role="listbox" id=move || format!("{}-l", base.get_value())
                    aria-label=label.clone() aria-labelledby=labelled_by.clone()
                    style=move || pos.get() node_ref=list
                    on:mousedown=|ev: web_sys::MouseEvent| ev.prevent_default()>
                    {move || {
                        let sel = cur();
                        options.get().into_iter().enumerate().map(|(i, o)| {
                            let dis = o.disabled;
                            view! {
                                <li id=oid(i) role="option" data-value=o.value.clone()
                                    aria-selected=(sel == Some(i)).to_string()
                                    aria-disabled=dis.then_some("true")
                                    class=move || if act.get() == i { "act" } else { "" }
                                    on:pointermove=move |ev: web_sys::PointerEvent| if !dis && (ev.movement_x() != 0 || ev.movement_y() != 0) { act.set(i) }
                                    on:click=move |_| pick(i)>{o.label}</li>
                            }
                        }).collect_view()
                    }}
                </ul>
            </Show>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn step_skips_disabled_and_does_not_wrap() {
        let d = [false, true, false, true];
        assert_eq!(step(&d, Some(0), 1), Some(2));
        assert_eq!(step(&d, Some(2), 1), Some(2), "nothing further: stay");
        assert_eq!(step(&d, Some(2), -1), Some(0));
        assert_eq!(step(&d, Some(0), -1), Some(0));
        assert_eq!(step(&d, None, 1), Some(0));
        assert_eq!(step(&d, None, -1), Some(2));
        assert_eq!(step(&[true, true], None, 1), None);
        assert_eq!(step(&[], Some(0), 1), Some(0));
    }

    #[test]
    fn home_and_end_skip_disabled_ends() {
        let d = [true, false, false, true];
        assert_eq!(edge(&d, false), Some(1));
        assert_eq!(edge(&d, true), Some(2));
        assert_eq!(edge(&[true], false), None);
        assert_eq!(edge(&[], true), None);
    }

    #[test]
    fn one_letter_cycles_after_the_current_option() {
        let labels = l(&["Apple", "Avocado", "Banana", "apricot"]);
        let d = [false; 4];
        assert_eq!(type_ahead(&labels, &d, None, "a"), Some(0));
        assert_eq!(type_ahead(&labels, &d, Some(0), "a"), Some(1));
        assert_eq!(type_ahead(&labels, &d, Some(3), "a"), Some(0), "wraps");
        assert_eq!(
            type_ahead(&labels, &d, Some(0), "aa"),
            Some(1),
            "repeat cycles"
        );
        assert_eq!(type_ahead(&labels, &d, Some(0), "b"), Some(2));
        assert_eq!(type_ahead(&labels, &d, Some(0), "z"), None);
    }

    #[test]
    fn longer_word_is_a_prefix_search_that_may_keep_the_current_option() {
        let labels = l(&["Last hour", "Last 24 hours", "Last 7 days"]);
        let d = [false; 3];
        assert_eq!(type_ahead(&labels, &d, Some(0), "last 2"), Some(1));
        assert_eq!(type_ahead(&labels, &d, Some(1), "last 2"), Some(1));
        assert_eq!(type_ahead(&labels, &d, Some(2), "LAST H"), Some(0));
        assert_eq!(type_ahead(&labels, &d, None, ""), None);
    }

    #[test]
    fn type_ahead_ignores_disabled_options() {
        let labels = l(&["Beta", "Bravo"]);
        assert_eq!(type_ahead(&labels, &[true, false], None, "b"), Some(1));
        assert_eq!(type_ahead(&labels, &[true, true], None, "b"), None);
        assert_eq!(type_ahead(&[], &[], None, "b"), None);
    }

    #[test]
    fn typed_letters_join_until_a_pause() {
        let mut t = TypeBuf::default();
        assert_eq!(t.push('l', 1000.0), "l");
        assert!(t.active(1100.0));
        assert_eq!(t.push('a', 1300.0), "la");
        assert_eq!(t.push('s', 1900.0), "las", "600 ms gap keeps the word");
        assert!(!t.active(2700.0));
        assert_eq!(t.push('b', 2700.0), "b", "a long pause starts over");
    }

    #[test]
    fn ids_are_unique_per_instance() {
        let ids: std::collections::HashSet<String> = (0..500).map(|_| select_id()).collect();
        assert_eq!(ids.len(), 500);
        assert!(ids.iter().all(|i| i.starts_with("sel")));
    }

    #[test]
    fn option_helpers_build_values_and_labels() {
        let o = pair_options(&[("a", "Alpha"), ("b", "Beta")]);
        assert_eq!(o[1], SelectOption::new("b", "Beta"));
        assert_eq!(plain_options(&["x"])[0].label, "x");
        assert!(SelectOption::new("a", "A").disabled(true).disabled);
    }
}
