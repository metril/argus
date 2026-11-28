//! Application-wide state

use gloo_storage::{LocalStorage, Storage};
use leptos::prelude::*;

/// Application theme. `System` follows `prefers-color-scheme` (dark when unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    /// Value for the `data-theme` attribute (`None` leaves the system preference in charge).
    pub fn attr(&self) -> Option<&'static str> {
        match self {
            Theme::System => None,
            Theme::Light => Some("light"),
            Theme::Dark => Some("dark"),
        }
    }

    /// Whether this theme renders dark, given the system preference.
    pub fn is_dark(&self, system_dark: bool) -> bool {
        match self {
            Theme::System => system_dark,
            Theme::Light => false,
            Theme::Dark => true,
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "dark" => Some(Theme::Dark),
            "light" => Some(Theme::Light),
            _ => None,
        }
    }
}

/// True when the OS asks for a light color scheme.
fn system_prefers_light() -> bool {
    web_sys::window()
        .and_then(|w| {
            w.match_media("(prefers-color-scheme: light)")
                .ok()
                .flatten()
        })
        .map(|m| m.matches())
        .unwrap_or(false)
}

/// Toast notification type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastType {
    Success,
    Error,
    Warning,
    Info,
}

impl ToastType {
    /// Get the CSS class for this toast type
    pub fn class(&self) -> &'static str {
        match self {
            ToastType::Success | ToastType::Info => "",
            ToastType::Error => "bad",
            ToastType::Warning => "warn",
        }
    }
}

/// A button on a toast (e.g. Undo).
#[derive(Clone)]
pub struct ToastAction {
    pub label: String,
    pub run: Callback<()>,
}

impl std::fmt::Debug for ToastAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToastAction")
            .field("label", &self.label)
            .finish()
    }
}

/// Toast notification
#[derive(Debug, Clone)]
pub struct Toast {
    pub id: u32,
    pub message: String,
    pub toast_type: ToastType,
    pub duration_ms: u32,
    /// How many identical messages this toast stands for.
    pub count: u32,
    /// Optional button; clicking it runs the callback and dismisses the toast.
    pub action: Option<ToastAction>,
}

impl Toast {
    /// Create a new toast
    pub fn new(message: impl Into<String>, toast_type: ToastType) -> Self {
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        Self {
            id: COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            message: message.into(),
            toast_type,
            duration_ms: 5000,
            count: 1,
            action: None,
        }
    }

    /// Create a success toast
    pub fn success(message: impl Into<String>) -> Self {
        Self::new(message, ToastType::Success)
    }

    /// Create an error toast
    pub fn error(message: impl Into<String>) -> Self {
        Self::new(message, ToastType::Error)
    }

    /// Create a warning toast
    pub fn warning(message: impl Into<String>) -> Self {
        Self::new(message, ToastType::Warning)
    }

    /// Create an info toast
    pub fn info(message: impl Into<String>) -> Self {
        Self::new(message, ToastType::Info)
    }

    /// Add a button to the toast (and keep it up long enough to be used).
    pub fn with_action(mut self, label: impl Into<String>, run: Callback<()>) -> Self {
        self.action = Some(ToastAction {
            label: label.into(),
            run,
        });
        self.duration_ms = self.duration_ms.max(10_000);
        self
    }

    /// Set custom duration
    pub fn with_duration(mut self, duration_ms: u32) -> Self {
        self.duration_ms = duration_ms;
        self
    }
}

/// Add a toast: an identical message collapses into one toast with a count, and at most three
/// stay (the oldest goes).
pub fn push_toast(toasts: &mut Vec<Toast>, mut toast: Toast) {
    if let Some(i) = toasts
        .iter()
        .position(|t| t.message == toast.message && t.toast_type == toast.toast_type)
    {
        toast.count = toasts.remove(i).count + 1;
    }
    toasts.push(toast);
    while toasts.len() > 3 {
        toasts.remove(0);
    }
}

/// Application-wide state
#[derive(Clone)]
pub struct AppState {
    /// Current theme
    pub theme: RwSignal<Theme>,
    /// Sidebar collapsed to the icon rail (desktop)
    pub collapsed: RwSignal<bool>,
    /// Off-canvas navigation open (under 760px)
    pub nav_open: RwSignal<bool>,
    /// Command palette open
    pub palette_open: RwSignal<bool>,
    /// Bumped when the navbar profile selector changes, so profile-scoped pages reload
    pub profile_reload: RwSignal<u32>,
    /// Toast notification queue
    pub toasts: RwSignal<Vec<Toast>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppState {
    /// Create new app state
    pub fn new() -> Self {
        let saved_theme = LocalStorage::get::<String>("theme")
            .ok()
            .and_then(|t| Theme::parse(&t))
            .unwrap_or_default();
        let collapsed = LocalStorage::get::<bool>("sidebar_collapsed").unwrap_or(false);

        Self {
            theme: RwSignal::new(saved_theme),
            collapsed: RwSignal::new(collapsed),
            nav_open: RwSignal::new(false),
            palette_open: RwSignal::new(false),
            profile_reload: RwSignal::new(0),
            toasts: RwSignal::new(Vec::new()),
        }
    }

    /// Flip between light and dark (from whatever is currently displayed) and remember it.
    pub fn toggle_theme(&self) {
        let dark = self.theme.get_untracked().is_dark(!system_prefers_light());
        let next = if dark { Theme::Light } else { Theme::Dark };
        self.theme.set(next);
        let _ = LocalStorage::set("theme", next.attr().unwrap_or("dark"));
    }

    /// Collapse or expand the desktop sidebar.
    pub fn toggle_collapsed(&self) {
        let v = !self.collapsed.get_untracked();
        self.collapsed.set(v);
        let _ = LocalStorage::set("sidebar_collapsed", v);
    }

    /// Show a toast notification
    pub fn show_toast(&self, toast: Toast) {
        self.toasts.update(|toasts| push_toast(toasts, toast));
    }

    /// Remove a toast by ID
    pub fn remove_toast(&self, id: u32) {
        self.toasts.update(|toasts| toasts.retain(|t| t.id != id));
    }

    /// Show a success toast
    pub fn success(&self, message: impl Into<String>) {
        self.show_toast(Toast::success(message));
    }

    /// Show an error toast
    pub fn error(&self, message: impl Into<String>) {
        self.show_toast(Toast::error(message));
    }

    /// Show a warning toast
    pub fn warning(&self, message: impl Into<String>) {
        self.show_toast(Toast::warning(message));
    }

    /// Show an info toast
    pub fn info(&self, message: impl Into<String>) {
        self.show_toast(Toast::info(message));
    }
}

/// Provide app state context
pub fn provide_app_state() -> AppState {
    let state = AppState::new();
    let theme = state.theme;
    Effect::new(move || {
        let t = theme.get();
        if let Some(el) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.document_element())
        {
            let _ = match t.attr() {
                Some(v) => el.set_attribute("data-theme", v),
                None => el.remove_attribute("data-theme"),
            };
        }
    });
    provide_context(state.clone());
    state
}

/// Use app state from context
pub fn use_app_state() -> AppState {
    expect_context::<AppState>()
}

#[cfg(test)]
mod toast_tests {
    use super::*;

    #[test]
    fn identical_toasts_collapse_with_a_count() {
        let mut v = Vec::new();
        push_toast(&mut v, Toast::error("Update check failed"));
        push_toast(&mut v, Toast::error("Update check failed"));
        push_toast(&mut v, Toast::error("Update check failed"));
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].count, 3);
        // Same text, other type: separate.
        push_toast(&mut v, Toast::success("Update check failed"));
        assert_eq!(v.len(), 2);
    }

    #[test]
    fn at_most_three_toasts_the_oldest_dropped() {
        let mut v = Vec::new();
        for i in 0..5 {
            push_toast(&mut v, Toast::info(format!("m{i}")));
        }
        let msgs: Vec<_> = v.iter().map(|t| t.message.as_str()).collect();
        assert_eq!(msgs, ["m2", "m3", "m4"]);
    }
}
