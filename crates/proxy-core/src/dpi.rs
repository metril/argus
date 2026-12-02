//! Stealth's "Protect from DPI" for the connections Argus does not decrypt: a tunnel's first bytes
//! (the client's TLS ClientHello) reach the origin in two TCP segments, cut inside the host name.
//! The splitter and the ClientHello / `Host:` parser are the ones the upstream client uses for
//! decrypted traffic (the vendored `wreq` patch "DPI split", see `vendor/README.md`).

pub use wreq::dpi::{split_point, splits_total, SplitFirstWrite};

use crate::request_ctx::RequestCtx;
use crate::request_type::RequestType;
use common::config::StealthSettings;
use ext_rules::stealth::DPI;

/// Whether the tunnel to `host` splits its first bytes: Stealth Mode and its DPI option are on, no
/// `$stealth` exception (or site exemption) of the device's profile covers `host`, and the dial
/// does not go through an upstream proxy (`through_proxy`).
pub fn tunnel_splits(
    stealth: &StealthSettings,
    rctx: &RequestCtx,
    host: &str,
    through_proxy: bool,
) -> bool {
    if through_proxy || crate::stealth::mask(stealth) & DPI == 0 {
        return false;
    }
    let page = format!("https://{host}/");
    let profile = rctx.profile.load();
    let probe = filter_engine::SharedEngine::site_probe(&page);
    if profile.engine.site_off_with(&probe)
        || profile
            .overlay
            .as_ref()
            .is_some_and(|o| o.site_off_with(&probe))
    {
        return false;
    }
    let gens = profile.ext_gens();
    crate::ext::stealth_off(gens.layers(), &page, "", RequestType::Document, None) & DPI == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_dpi_split_follows_the_setting() {
        // No profile needed for the cases decided before the exceptions are read.
        let off = StealthSettings::default();
        let mut dpi_only = StealthSettings {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(crate::stealth::mask(&off) & DPI, 0);
        assert_eq!(crate::stealth::mask(&dpi_only) & DPI, 0, "off by default");
        dpi_only.protect_dpi = true;
        assert_eq!(crate::stealth::mask(&dpi_only) & DPI, DPI);
    }
}
