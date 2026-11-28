//! Info tooltip: a small "i" button whose one-sentence explanation shows on hover or keyboard
//! focus and stays on tap or Enter. Esc or a click elsewhere closes it; the bubble is clamped
//! into the viewport. The button is described by the bubble (`role="tooltip"`).

use gloo_timers::callback::Timeout;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use super::icon::Icon;

const GAP: f64 = 8.0;

/// Left edge for a bubble of width `w` whose trigger starts at `left`, kept `GAP` inside a
/// viewport `vw` wide.
pub fn clamp_left(left: f64, w: f64, vw: f64) -> f64 {
    left.min(vw - GAP - w).max(GAP)
}

/// Top edge: below the trigger, or above it when the bubble would leave the viewport.
pub fn place_top(trigger_top: f64, trigger_bottom: f64, h: f64, vh: f64) -> f64 {
    if trigger_bottom + 6.0 + h > vh - GAP && trigger_top - 6.0 - h >= GAP {
        trigger_top - 6.0 - h
    } else {
        trigger_bottom + 6.0
    }
}

fn place(wrap: &web_sys::Element, bubble: &web_sys::HtmlElement) {
    let Some(win) = web_sys::window() else { return };
    let dim = |v: Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>| {
        v.ok().and_then(|v| v.as_f64()).unwrap_or(0.0)
    };
    let (vw, vh) = (dim(win.inner_width()), dim(win.inner_height()));
    let (t, b) = (
        wrap.get_bounding_client_rect(),
        bubble.get_bounding_client_rect(),
    );
    let style = bubble.style();
    let _ = style.set_property("visibility", "visible");
    let _ = style.set_property(
        "left",
        &format!("{}px", clamp_left(t.left(), b.width(), vw)),
    );
    let _ = style.set_property(
        "top",
        &format!("{}px", place_top(t.top(), t.bottom(), b.height(), vh)),
    );
}

#[component]
pub fn Tip(
    /// One short plain sentence.
    #[prop(into)]
    text: String,
    /// Accessible name of the button.
    #[prop(into, default = "More information".to_string())]
    label: String,
    /// Show this word as a badge instead of the "i" icon (the button is still the trigger).
    #[prop(into, optional)]
    badge: String,
) -> impl IntoView {
    let as_badge = !badge.is_empty();
    let id = format!("tip-{}", uuid::Uuid::new_v4().simple());
    let open = RwSignal::new(false);
    let pinned = RwSignal::new(false);
    let wrap: NodeRef<leptos::html::Span> = NodeRef::new();
    let bubble: NodeRef<leptos::html::Span> = NodeRef::new();

    Effect::new(move |_| {
        if open.get() {
            Timeout::new(0, move || {
                if let (Some(w), Some(b)) = (wrap.get_untracked(), bubble.get_untracked()) {
                    let (w, b): (web_sys::Element, web_sys::HtmlElement) = (w.into(), b.into());
                    place(&w, &b);
                }
            })
            .forget();
        }
    });
    let close = move || {
        open.set(false);
        pinned.set(false);
    };
    // Esc and a click outside close it, wherever focus is.
    let esc = window_event_listener(leptos::ev::keydown, move |ev: web_sys::KeyboardEvent| {
        if open.try_get_untracked().unwrap_or(false) && ev.key() == "Escape" {
            close();
        }
    });
    let away = window_event_listener(leptos::ev::mousedown, move |ev: web_sys::MouseEvent| {
        if !open.try_get_untracked().unwrap_or(false) {
            return;
        }
        let inside = ev
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Node>().ok())
            .zip(wrap.get_untracked())
            .is_some_and(|(t, w)| {
                let w: web_sys::Element = w.into();
                w.contains(Some(&t))
            });
        if !inside {
            close();
        }
    });
    let handles = StoredValue::new_local(Some((esc, away)));
    on_cleanup(move || {
        handles.try_update_value(|h| {
            if let Some((a, b)) = h.take() {
                a.remove();
                b.remove();
            }
        });
    });

    view! {
        <span class="tip-wrap" node_ref=wrap
            on:mouseenter=move |_| open.set(true)
            on:mouseleave=move |_| if !pinned.try_get_untracked().unwrap_or(true) { let _ = open.try_set(false); }>
            <button type="button" class=if as_badge { "tip badge" } else { "tip" }
                aria-label=if as_badge { None } else { Some(label) } aria-describedby=id.clone()
                on:focus=move |_| open.set(true)
                on:blur=move |_| if !pinned.try_get_untracked().unwrap_or(true) { let _ = open.try_set(false); }
                on:click=move |_| {
                    if pinned.get_untracked() {
                        close();
                    } else {
                        pinned.set(true);
                        open.set(true);
                    }
                }>
                {if as_badge { view! { {badge} }.into_any() } else { view! { <Icon name="info" /> }.into_any() }}
            </button>
            <span class="tipb" role="tooltip" id=id node_ref=bubble hidden=move || !open.try_get().unwrap_or(false)>{text}</span>
        </span>
    }
}

/// A text label with its info icon as one unit: `Label (i)`. The icon sits 4px from the label
/// and is centred on the capitals; the hit area stays 24px.
#[component]
pub fn TipLabel(
    /// The label.
    #[prop(into)]
    text: String,
    /// One short plain sentence.
    #[prop(into)]
    tip: String,
    /// Accessible name of the icon button.
    #[prop(into)]
    tip_label: String,
) -> impl IntoView {
    view! { <span class="tl"><span class="tl-t">{text}</span><Tip text=tip label=tip_label /></span> }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bubble_stays_inside_the_viewport() {
        // Trigger near the right edge of a 400px viewport: the 280px bubble slides left.
        assert_eq!(clamp_left(380.0, 280.0, 400.0), 112.0);
        assert_eq!(clamp_left(20.0, 280.0, 400.0), 20.0);
        // A bubble wider than the viewport still starts at the gap.
        assert_eq!(clamp_left(0.0, 500.0, 400.0), 8.0);
        // Room below: under the trigger. No room below, room above: above it.
        assert_eq!(place_top(100.0, 120.0, 40.0, 900.0), 126.0);
        assert_eq!(place_top(800.0, 820.0, 60.0, 860.0), 734.0);
        // No room anywhere: below (the page scrolls).
        assert_eq!(place_top(10.0, 30.0, 60.0, 80.0), 36.0);
    }
}
