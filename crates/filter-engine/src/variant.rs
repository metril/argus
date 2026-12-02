//! Per-browser list variants.
//!
//! A list's `!#if env_firefox` / `env_edge` / `env_safari` / `env_mobile` /
//! `adguard_ext_*` branches are not decided once for the whole list: each source line gets a
//! mask of the browser variants it applies to, and the lines that do not apply to every variant
//! are built into overlays that only a request of a matching variant consults.
//!
//! A variant is one of `{chromium, edge, firefox, safari} x {desktop, mobile}`, one bit each:
//! bits 0..=3 are the desktop browsers, bits 4..=7 the same browsers on mobile. A request has
//! exactly one bit set; a rule or overlay holds a mask of the variants it applies to.

/// The variants of the desktop browsers.
pub const CHROMIUM: u8 = 1 << 0;
pub const EDGE: u8 = 1 << 1;
pub const FIREFOX: u8 = 1 << 2;
pub const SAFARI: u8 = 1 << 3;
/// Bits 4..=7 are the same browsers on mobile.
pub const MOBILE_SHIFT: u8 = 4;
/// Every variant (a line or rule that is not variant specific).
pub const ALL: u8 = 0xFF;
/// What a client the proxy cannot classify is taken for.
pub const DEFAULT: u8 = CHROMIUM;

/// Every desktop variant.
pub const DESKTOP: u8 = 0x0F;
/// Every mobile variant.
pub const MOBILE: u8 = 0xF0;

/// Both the desktop and the mobile bit of a family.
const fn both(bit: u8) -> u8 {
    bit | (bit << MOBILE_SHIFT)
}

/// The variants a request of `bit` (one bit, or 0 for unknown) is judged as.
pub fn effective(variant: u8) -> u8 {
    if variant == 0 {
        DEFAULT
    } else {
        variant
    }
}

/// The variant of a client: the browser family and whether it is a mobile device.
pub fn of_client(family: u8, mobile: bool) -> u8 {
    if mobile {
        family << MOBILE_SHIFT
    } else {
        family
    }
}

/// The variants for which the preprocessor token `name` (uBO's `env_*` / `adguard_ext_*`, see the
/// token tables in `formats::abp`) is true, `None` for a token that is not variant dependent.
pub(crate) fn token_mask(name: &str) -> Option<u8> {
    Some(match name {
        // Edge is a Chromium browser: it sees both its own token and `env_chromium`.
        "env_chromium" | "adguard_ext_chromium" | "adguard_ext_opera" => {
            both(CHROMIUM) | both(EDGE)
        }
        "env_edge" | "adguard_ext_edge" => both(EDGE),
        "env_firefox" | "adguard_ext_firefox" => both(FIREFOX),
        "env_safari" | "adguard_ext_safari" => both(SAFARI),
        "env_mobile" => MOBILE,
        _ => return None,
    })
}

const NAMES: [&str; 4] = ["chromium", "edge", "firefox", "safari"];

/// Human text of a mask: `"firefox, safari-mobile"`; `"every browser"` for [`ALL`].
pub fn describe(mask: u8) -> String {
    if mask == ALL {
        return "every browser".into();
    }
    let mut parts = Vec::new();
    for (i, n) in NAMES.iter().enumerate() {
        let (d, m) = (mask & (1 << i) != 0, mask & (1 << (i + 4)) != 0);
        match (d, m) {
            (true, true) => parts.push((*n).to_string()),
            (true, false) => parts.push(format!("{n}-desktop")),
            (false, true) => parts.push(format!("{n}-mobile")),
            _ => {}
        }
    }
    if parts.is_empty() {
        "no browser".into()
    } else {
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe_names_the_variants() {
        assert_eq!(describe(ALL), "every browser");
        assert_eq!(describe(both(FIREFOX)), "firefox");
        assert_eq!(
            describe(FIREFOX | (SAFARI << MOBILE_SHIFT)),
            "firefox-desktop, safari-mobile"
        );
        assert_eq!(describe(0), "no browser");
    }

    #[test]
    fn edge_is_chromium_too() {
        assert_eq!(token_mask("env_chromium").unwrap() & EDGE, EDGE);
        assert_eq!(token_mask("env_edge").unwrap() & CHROMIUM, 0);
        assert_eq!(effective(0), DEFAULT);
    }
}
