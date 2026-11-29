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

/// Which option is highlighted: the one the user moved to if it is still there and choosable,
/// else the selected one, else the first choosable one. Tracking by value keeps the highlight
/// on the same option when the list changes underneath it.
pub fn resolve_active(
    opts: &[SelectOption],
    highlighted: Option<&str>,
    selected: &str,
) -> Option<usize> {
    let find = |v: &str| opts.iter().position(|o| o.value == v && !o.disabled);
    highlighted
        .and_then(find)
        .or_else(|| find(selected))
        .or_else(|| opts.iter().position(|o| !o.disabled))
}

/// DOM id of one option: stable across list changes because it follows the value, not the index.
pub fn opt_id(base: &str, value: &str) -> String {
    let mut s = format!("{base}-o");
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() {
            s.push(b as char);
        } else {
            s.push_str(&format!("_{b:02x}"));
        }
    }
    s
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
    // The option the user moved to, by value; `active` is what is actually highlighted.
    let hl = RwSignal::new(None::<String>);
    let active: Memo<Option<String>> = Memo::new(move |_| {
        let h = hl.get();
        let v = value.get();
        options.with(|o| {
            resolve_active(o, h.as_deref(), &v).and_then(|i| o.get(i).map(|x| x.value.clone()))
        })
    });
    let pos = RwSignal::new(String::new());
    let typed = StoredValue::new(TypeBuf::default());
    let root: NodeRef<leptos::html::Div> = NodeRef::new();
    let btn: NodeRef<leptos::html::Button> = NodeRef::new();
    let list: NodeRef<leptos::html::Ul> = NodeRef::new();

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
    // Index of the highlighted option in the current list.
    let act_idx = move || {
        let h = hl.get_untracked();
        let v = value.get_untracked();
        options.with_untracked(|o| resolve_active(o, h.as_deref(), &v))
    };
    let highlight = move |i: usize| {
        if let Some(v) = options.with_untracked(|o| o.get(i).map(|x| x.value.clone())) {
            hl.set(Some(v));
        }
    };
    let focus_btn = move || {
        if let Some(b) = btn.try_get_untracked().flatten() {
            let _ = b.focus();
        }
    };

    let show = move || {
        if disabled.get_untracked() || open.get_untracked() {
            return;
        }
        let Some(b) = btn.get_untracked() else { return };
        pos.set(popup_style(&b.get_bounding_client_rect()));
        hl.set(None);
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

    // Show the highlighted option and keep the popup inside the viewport when it opens or the
    // highlight moves; unrelated option updates do not re-run this.
    Effect::new(move |_| {
        if open.get() {
            let oid = active.get().map(|v| opt_id(&base.get_value(), &v));
            gloo_timers::callback::Timeout::new(0, move || {
                if let Some(l) = list.try_get_untracked().flatten() {
                    let l: web_sys::HtmlElement = l.into();
                    let li = oid
                        .and_then(|id| doc().and_then(|d| d.get_element_by_id(&id)))
                        .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok());
                    settle(&l, li);
                }
            })
            .forget();
        }
    });

    // Window listeners: outside press, scroll of an ancestor, resize, and `<label for>` clicks.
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
        // The page or an ancestor of this select scrolled (the popup is fixed to the viewport);
        // the list's own scroll, or an unrelated box scrolling, leaves it open.
        let moved = ev
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Node>().ok())
            .zip(root.try_get_untracked().flatten())
            .is_some_and(|(n, r)| n.contains(Some(&r)));
        if moved && open.try_get_untracked().unwrap_or(false) {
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
        // A held Enter or Space must not open and then pick.
        if ev.repeat() && matches!(key.as_str(), "Enter" | " ") {
            ev.prevent_default();
            return;
        }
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
            let from = if is_open { act_idx() } else { cur_untracked() };
            if let Some(i) = type_ahead(&labels(), &flags(), from, &buf) {
                if is_open {
                    highlight(i);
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
                if let Some(i) = step(&flags(), act_idx(), d) {
                    highlight(i);
                }
            }
            "Home" | "End" => {
                ev.prevent_default();
                if let Some(i) = edge(&flags(), key == "End") {
                    highlight(i);
                }
            }
            "Enter" | " " => {
                ev.prevent_default();
                if n > 0 {
                    if let Some(i) = act_idx() {
                        pick(i);
                    }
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
                aria-controls=move || open.get().then(|| format!("{}-l", base.get_value()))
                aria-activedescendant=move || if open.get() { active.get().map(|v| opt_id(&base.get_value(), &v)) } else { None }
                disabled=move || disabled.get()
                on:click=move |_: web_sys::MouseEvent| {
                    // Keyboard activation is made on keydown (and its click suppressed), so a
                    // click here is a pointer, assistive-technology or script activation.
                    if open.get_untracked() { close(true) } else { show() }
                }
                on:keydown=on_key
                on:keyup=move |ev: web_sys::KeyboardEvent| {
                    // Some browsers click on Space keyup even when keydown was prevented.
                    if ev.key() == " " { ev.prevent_default(); }
                }>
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
                    <For
                        each=move || options.get()
                        key=|o| (o.value.clone(), o.label.clone(), o.disabled)
                        children=move |o| {
                            let dis = o.disabled;
                            let (v1, v2, v3, v4) = (o.value.clone(), o.value.clone(), o.value.clone(), o.value.clone());
                            view! {
                                <li id=opt_id(&base.get_value(), &o.value) role="option" data-value=o.value.clone()
                                    aria-selected=move || (value.get() == v1).to_string()
                                    aria-disabled=dis.then_some("true")
                                    class=move || if active.get().as_deref() == Some(v2.as_str()) { "act" } else { "" }
                                    on:pointermove=move |ev: web_sys::PointerEvent| if !dis && (ev.movement_x() != 0 || ev.movement_y() != 0) { hl.set(Some(v3.clone())) }
                                    on:click=move |_| {
                                        let i = options.with_untracked(|o| o.iter().position(|x| x.value == v4));
                                        if let Some(i) = i { pick(i) }
                                    }>{o.label}</li>
                            }
                        }
                    />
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

    fn opts(v: &[(&str, bool)]) -> Vec<SelectOption> {
        v.iter()
            .map(|(x, d)| SelectOption::new(*x, *x).disabled(*d))
            .collect()
    }

    #[test]
    fn highlight_follows_the_value_when_an_option_is_inserted_above() {
        let before = opts(&[("b", false), ("c", false), ("d", false)]);
        assert_eq!(resolve_active(&before, Some("c"), ""), Some(1));
        let after = opts(&[("a", false), ("b", false), ("c", false), ("d", false)]);
        assert_eq!(resolve_active(&after, Some("c"), ""), Some(2), "still c");
    }

    #[test]
    fn highlight_falls_back_to_selected_then_first_enabled_when_removed() {
        let o = opts(&[("a", true), ("b", false), ("c", false)]);
        assert_eq!(resolve_active(&o, Some("gone"), "c"), Some(2));
        assert_eq!(resolve_active(&o, Some("gone"), "nope"), Some(1));
        assert_eq!(resolve_active(&o, None, ""), Some(1));
        assert_eq!(
            resolve_active(&o, Some("a"), "c"),
            Some(2),
            "disabled skipped"
        );
        assert_eq!(resolve_active(&opts(&[("a", true)]), None, ""), None);
        assert_eq!(resolve_active(&[], Some("a"), "a"), None);
    }

    #[test]
    fn highlight_follows_the_value_when_the_list_is_reordered() {
        let o = opts(&[("c", false), ("a", false), ("b", false)]);
        assert_eq!(resolve_active(&o, Some("b"), "a"), Some(2));
        let r = opts(&[("a", false), ("b", false), ("c", false)]);
        assert_eq!(resolve_active(&r, Some("b"), "a"), Some(1));
    }

    #[test]
    fn option_ids_follow_the_value_and_are_dom_safe() {
        assert_eq!(opt_id("sel3", "abc1"), "sel3-oabc1");
        assert_eq!(opt_id("sel3", ""), "sel3-o");
        assert_ne!(opt_id("s", "a b"), opt_id("s", "a_b"));
        assert!(opt_id("s", "10.0.0.1 \"x\"")
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }
}
