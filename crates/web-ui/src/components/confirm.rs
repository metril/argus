//! Two-step inline confirm button (click once to arm, again within 4 s to confirm).

use gloo_timers::callback::Timeout;
use leptos::prelude::*;

use super::icon::Icon;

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
    /// While armed, show a Cancel button right after this one.
    #[prop(optional)]
    cancel: bool,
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
    Effect::new(move |was: Option<bool>| {
        let now = armed.get();
        if now && !was.unwrap_or(false) {
            timer.set_value(Some(Timeout::new(4000, move || armed.set(false))));
            Timeout::new(0, move || {
                if let Some(b) = btn.get_untracked() {
                    let _ = b.focus();
                }
            })
            .forget();
        }
        now
    });
    let confirm_label = confirm_label.unwrap_or_else(|| "Confirm".to_string());
    let l1 = label.clone();
    let sr = format!("{label}: press again to confirm");
    view! {
        <button
            type="button"
            node_ref=btn
            class=move || format!(
                "btn danger{} {} {}",
                if large { "" } else { " sm" },
                class,
                if armed.get() { "armed" } else { "" }
            )
            disabled=move || disabled.get()
            on:click=move |_| {
                if armed.get_untracked() {
                    armed.set(false);
                    timer.set_value(None);
                    on_confirm.run(());
                } else {
                    armed.set(true);
                }
            }
            on:blur=move |_| armed.set(false)
        >
            <Show when=move || !armed.get() && !no_icon><Icon name=icon.clone().unwrap_or_else(|| "trash".to_string()) /></Show>
            {move || if armed.get() { confirm_label.clone() } else { l1.clone() }}
        </button>
        {cancel.then(|| view! {
            <Show when=move || armed.get()>
                <button
                    type="button"
                    class=format!("btn ghost{}", if large { "" } else { " sm" })
                    on:mousedown=move |ev| ev.prevent_default()
                    on:click=move |_| {
                        armed.set(false);
                        timer.set_value(None);
                    }
                >"Cancel"</button>
            </Show>
        })}
        <span class="sr-only" aria-live="polite">{move || if armed.get() { sr.clone() } else { String::new() }}</span>
    }
}
