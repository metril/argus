//! Two-step inline confirm button (click once to arm, again within 4 s to confirm).
//!
//! Armed, focus stays on the confirm button; Tab reaches Cancel and Shift+Tab comes back. The
//! pair disarms when focus leaves it, on Escape, on Cancel, on a press elsewhere and after 4 s.

use gloo_timers::callback::Timeout;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use super::icon::Icon;

/// What happened to the confirm/cancel pair.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ev {
    /// The confirm button was activated (click, Enter or Space).
    Activate,
    Escape,
    /// The Cancel button was activated.
    Cancel,
    /// Focus moved to something outside both buttons.
    FocusLeft,
    /// A pointer press landed outside both buttons.
    OutsidePress,
    /// The 4 s window ran out.
    Timeout,
    /// A key held down auto-repeats; it is never a fresh activation.
    Repeat,
}

/// Result of an event: the new armed state and what to do about it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Out {
    pub armed: bool,
    /// Run `on_confirm`.
    pub confirm: bool,
    /// Put focus back on the confirm button.
    pub focus_confirm: bool,
}

/// The pure state machine behind `ConfirmButton`.
pub fn step(armed: bool, ev: Ev) -> Out {
    let out = |armed, confirm, focus_confirm| Out {
        armed,
        confirm,
        focus_confirm,
    };
    match (armed, ev) {
        (s, Ev::Repeat) => out(s, false, false),
        (false, Ev::Activate) => out(true, false, true),
        (true, Ev::Activate) => out(false, true, false),
        (true, Ev::Escape | Ev::Cancel) => out(false, false, true),
        (true, Ev::FocusLeft | Ev::OutsidePress | Ev::Timeout) => out(false, false, false),
        (false, _) => out(false, false, false),
    }
}

#[component]
pub fn ConfirmButton(
    #[prop(into)] label: String,
    #[prop(into, optional)] confirm_label: Option<String>,
    on_confirm: Callback<()>,
    /// Extra classes; `danger` is always applied.
    #[prop(into, optional)]
    class: String,
    /// Use the regular (30px) height instead of the compact one.
    #[prop(optional)]
    large: bool,
    #[prop(into, optional)] disabled: Signal<bool>,
    /// Leave out the Cancel button that normally follows the armed button. Only for a place that
    /// has no room for it; Escape and blur still disarm.
    #[prop(optional)]
    no_cancel: bool,
    /// Let the parent arm (and read) the button, e.g. from a menu item. Arming from outside
    /// moves focus to the button and starts the 4 s revert.
    #[prop(optional)]
    armed: Option<RwSignal<bool>>,
    /// Leave out the trash icon.
    #[prop(optional)]
    no_icon: bool,
    /// Icon shown instead of the trash can.
    #[prop(into, optional)]
    icon: Option<String>,
) -> impl IntoView {
    let armed = armed.unwrap_or_else(|| RwSignal::new(false));
    let timer = StoredValue::new_local(None::<Timeout>);
    let btn: NodeRef<leptos::html::Button> = NodeRef::new();
    let cancel_btn: NodeRef<leptos::html::Button> = NodeRef::new();
    let focus_confirm = move || {
        if let Some(b) = btn.try_get_untracked().flatten() {
            let _ = b.focus();
        }
    };
    // True when `t` is one of the two buttons.
    let in_pair = move |t: Option<web_sys::EventTarget>| {
        let Some(n) = t.as_ref().and_then(|t| t.dyn_ref::<web_sys::Node>()) else {
            return false;
        };
        let has = |r: Option<&web_sys::Element>| r.is_some_and(|e| e.contains(Some(n)));
        has(btn.get_untracked().map(web_sys::Element::from).as_ref())
            || has(cancel_btn
                .get_untracked()
                .map(web_sys::Element::from)
                .as_ref())
    };
    let start_timer = move || {
        timer.set_value(Some(Timeout::new(4000, move || {
            // A keyboard user on Cancel keeps a place to be when it goes away.
            let active = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.active_element());
            let on_cancel = cancel_btn
                .try_get_untracked()
                .flatten()
                .map(web_sys::Element::from)
                .is_some_and(|c| active == Some(c));
            if armed.try_get_untracked().unwrap_or(false) && on_cancel {
                focus_confirm();
            }
            armed.try_set(false);
        })));
    };
    let apply = move |ev: Ev| {
        let o = step(armed.get_untracked(), ev);
        if !o.armed {
            timer.set_value(None);
        }
        armed.set(o.armed);
        if o.focus_confirm {
            focus_confirm();
        }
        if o.confirm {
            on_confirm.run(());
        }
    };
    Effect::new(move |was: Option<bool>| {
        let now = armed.get();
        if now && !was.unwrap_or(false) {
            start_timer();
            // Arming from outside (a menu item) hands focus to the button.
            Timeout::new(0, move || {
                if armed.try_get_untracked().unwrap_or(false) {
                    focus_confirm();
                }
            })
            .forget();
        }
        now
    });
    // A press anywhere else disarms (a button click does not always take focus, e.g. in Safari).
    let press = StoredValue::new_local(Some(window_event_listener(
        leptos::ev::pointerdown,
        move |ev: web_sys::PointerEvent| {
            if armed.try_get_untracked().unwrap_or(false) && !in_pair(ev.target()) {
                armed.try_set(false);
                timer.try_set_value(None);
            }
        },
    )));
    on_cleanup(move || {
        press.try_update_value(|h| {
            if let Some(h) = h.take() {
                h.remove();
            }
        });
    });
    let focus_out = move |ev: web_sys::FocusEvent| {
        // Removing the row that holds the button moves focus out of it after its signal is gone.
        if armed.try_get_untracked().unwrap_or(false) && !in_pair(ev.related_target()) {
            apply(Ev::FocusLeft);
        }
    };
    let escape = move |ev: web_sys::KeyboardEvent| {
        if ev.key() == "Escape" && armed.get_untracked() {
            // Only the armed state ends; an enclosing drawer or modal stays open.
            ev.stop_propagation();
            ev.prevent_default();
            apply(Ev::Escape);
        }
    };
    let focus_in = move |_| {
        if armed.get_untracked() {
            start_timer();
        }
    };
    // The armed label names the action ("Delete user?"), never a bare "Confirm".
    let confirm_label = confirm_label.unwrap_or_else(|| format!("{label}?"));
    let l1 = label.clone();
    let armed_name = format!("Confirm {}", confirm_label.trim_end_matches('?'));
    let space_down = StoredValue::new(false);
    let cancel_name = format!("Cancel {label}");
    let sr = format!("{label}: press again to confirm, or Escape to cancel");
    view! {
        <span class="cfm">
        <button
            type="button"
            node_ref=btn
            class=move || format!(
                "btn danger{} {} {}",
                if large { "" } else { " sm" },
                class,
                if armed.get() { "armed" } else { "" }
            )
            aria-label=move || armed.get().then(|| armed_name.clone())
            disabled=move || disabled.get()
            on:click=move |_| apply(Ev::Activate)
            on:keydown=move |ev: web_sys::KeyboardEvent| {
                let k = ev.key();
                if matches!(k.as_str(), "Enter" | " ") {
                    if ev.repeat() {
                        // A held key must never arm and then confirm.
                        ev.prevent_default();
                        apply(Ev::Repeat);
                    } else if k == " " {
                        space_down.set_value(true);
                    }
                }
                escape(ev);
            }
            on:keyup=move |ev: web_sys::KeyboardEvent| {
                if ev.key() == " " {
                    // Space clicks on keyup; one whose keydown was elsewhere (it armed the
                    // button from a menu) is not a new activation.
                    if !space_down.get_value() {
                        ev.prevent_default();
                    }
                    space_down.set_value(false);
                }
            }
            on:focusin=focus_in
            on:focusout=focus_out
        >
            <Show when=move || !armed.get() && !no_icon><Icon name=icon.clone().unwrap_or_else(|| "trash".to_string()) /></Show>
            {move || if armed.get() { confirm_label.clone() } else { l1.clone() }}
        </button>
        {(!no_cancel).then(|| view! {
            <Show when=move || armed.get()>
                <button
                    type="button"
                    node_ref=cancel_btn
                    class=format!("btn ghost{}", if large { "" } else { " sm" })
                    aria-label=cancel_name.clone()
                    on:mousedown=move |ev| ev.prevent_default()
                    on:click=move |_| apply(Ev::Cancel)
                    on:keydown=escape
                    on:focusin=focus_in
                    on:focusout=focus_out
                >"Cancel"</button>
            </Show>
        })}
        <span class="sr-only" aria-live="polite" aria-atomic="true">{move || if armed.get() { sr.clone() } else { String::new() }}</span>
        </span>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_activation_arms_and_keeps_focus_on_confirm() {
        assert_eq!(
            step(false, Ev::Activate),
            Out {
                armed: true,
                confirm: false,
                focus_confirm: true
            }
        );
    }

    #[test]
    fn second_activation_confirms_once_and_disarms() {
        let o = step(true, Ev::Activate);
        assert!(!o.armed && o.confirm);
        // Disarmed again, the next activation arms rather than confirming.
        assert!(!step(o.armed, Ev::Activate).confirm);
    }

    #[test]
    fn escape_and_cancel_disarm_and_return_focus_to_the_original_button() {
        for ev in [Ev::Escape, Ev::Cancel] {
            assert_eq!(
                step(true, ev),
                Out {
                    armed: false,
                    confirm: false,
                    focus_confirm: true
                }
            );
        }
    }

    #[test]
    fn leaving_the_pair_or_timing_out_disarms_without_moving_focus() {
        for ev in [Ev::FocusLeft, Ev::OutsidePress, Ev::Timeout] {
            assert_eq!(
                step(true, ev),
                Out {
                    armed: false,
                    confirm: false,
                    focus_confirm: false
                }
            );
        }
    }

    #[test]
    fn nothing_but_activation_does_anything_while_idle() {
        for ev in [
            Ev::Escape,
            Ev::Cancel,
            Ev::FocusLeft,
            Ev::OutsidePress,
            Ev::Timeout,
            Ev::Repeat,
        ] {
            assert_eq!(
                step(false, ev),
                Out {
                    armed: false,
                    confirm: false,
                    focus_confirm: false
                }
            );
        }
    }

    #[test]
    fn a_held_key_never_arms_then_confirms() {
        // Activate arms; every auto-repeat after it changes nothing and never confirms.
        let o = step(false, Ev::Activate);
        assert!(o.armed && !o.confirm);
        let mut armed = o.armed;
        for _ in 0..50 {
            let r = step(armed, Ev::Repeat);
            assert!(r.armed && !r.confirm && !r.focus_confirm);
            armed = r.armed;
        }
        // Idle: a repeat does not arm either.
        assert_eq!(
            step(false, Ev::Repeat),
            Out {
                armed: false,
                confirm: false,
                focus_confirm: false
            }
        );
        // A fresh activation after the hold confirms exactly once.
        assert!(step(armed, Ev::Activate).confirm);
    }

    #[test]
    fn a_confirm_can_only_follow_an_arm() {
        // Every path that ends armed=false without Activate never confirms.
        let mut armed = false;
        let mut confirms = 0;
        for ev in [
            Ev::Activate,
            Ev::Escape,
            Ev::Activate,
            Ev::FocusLeft,
            Ev::Activate,
            Ev::Activate,
        ] {
            let o = step(armed, ev);
            confirms += usize::from(o.confirm);
            armed = o.armed;
        }
        assert_eq!(confirms, 1);
    }
}
