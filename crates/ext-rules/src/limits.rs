//! Process-wide byte limit for response-body transforms (`$replace`, `$jsonprune`, `$xmlprune`,
//! `$hls`). One value for all four, set from the settings; a body larger than it is passed through
//! untouched.

use std::sync::atomic::{AtomicUsize, Ordering};

/// Default cap: 10 MiB.
pub const DEFAULT_BODY_CAP: usize = 10 << 20;

static BODY_CAP: AtomicUsize = AtomicUsize::new(DEFAULT_BODY_CAP);

/// Largest body a body transform will touch.
pub fn body_cap() -> usize {
    BODY_CAP.load(Ordering::Relaxed)
}

/// Change the cap (a setting; live, takes effect for the next response).
pub fn set_body_cap(bytes: usize) {
    BODY_CAP.store(bytes, Ordering::Relaxed);
}
