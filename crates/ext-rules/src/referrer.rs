//! `Referrer-Policy` tokens ordered by how much they leak, for `$referrerpolicy`.
//!
//! A list may only tighten a site's policy unless it is trusted: an untrusted rule is honoured
//! only for values no looser than the browser default (`strict-origin-when-cross-origin`), and
//! then never replaces a site policy that leaks less than the rule's value.

/// Tokens from least to most leaking. The order is a judgement for comparing two policies
/// (what a third party sees, then what a downgrade sends), not a lattice. `origin` sits above the
/// default: it sends the origin on a downgrade and to every third party.
const BY_LEAK: [&str; 8] = [
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "origin",
    "origin-when-cross-origin",
    "no-referrer-when-downgrade",
    "unsafe-url",
];

/// The browser default's place in [`BY_LEAK`].
const DEFAULT_RANK: usize = 3;

/// Position of a policy token in the leak order; the legacy `<meta>` spellings are understood.
fn rank(token: &str) -> Option<usize> {
    let t = token.trim().to_ascii_lowercase();
    let t = match t.as_str() {
        "never" => "no-referrer",
        "always" => "unsafe-url",
        "default" => "strict-origin-when-cross-origin",
        "origin-when-crossorigin" => "origin-when-cross-origin",
        o => o,
    };
    BY_LEAK.iter().position(|x| *x == t)
}

/// Is `token` no looser than the browser default, so that an untrusted list may set it?
pub fn is_tightening(token: &str) -> bool {
    rank(token).is_some_and(|r| r <= DEFAULT_RANK)
}

/// The policy a `Referrer-Policy` header (all its lines) puts in force: the last recognised
/// token, as browsers do. `None` when there is none.
pub fn effective<'a>(values: impl IntoIterator<Item = &'a str>) -> Option<String> {
    values
        .into_iter()
        .flat_map(|v| v.split(','))
        .filter_map(rank)
        .last()
        .map(|r| BY_LEAK[r].to_string())
}

/// The one that leaks less of `site` (a policy the page already has) and `rule`; `rule` when the
/// site's is unknown.
pub fn stricter(site: Option<&str>, rule: &str) -> String {
    match site.and_then(rank) {
        Some(r) if Some(r) < rank(rule) => BY_LEAK[r].to_string(),
        _ => rule.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_default_and_tighter_tokens_tighten() {
        for t in [
            "no-referrer",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
        ] {
            assert!(is_tightening(t), "{t}");
        }
        for t in [
            "unsafe-url",
            "no-referrer-when-downgrade",
            "origin",
            "origin-when-cross-origin",
        ] {
            assert!(!is_tightening(t), "{t}");
        }
    }

    #[test]
    fn the_stricter_of_site_and_rule_wins() {
        assert_eq!(
            stricter(Some("no-referrer"), "strict-origin"),
            "no-referrer"
        );
        assert_eq!(stricter(Some("unsafe-url"), "same-origin"), "same-origin");
        assert_eq!(stricter(None, "strict-origin"), "strict-origin");
        assert_eq!(stricter(Some("always"), "strict-origin"), "strict-origin");
        assert_eq!(stricter(Some("bogus"), "strict-origin"), "strict-origin");
        assert_eq!(
            effective(["no-referrer, unsafe-url", "bogus"]).as_deref(),
            Some("unsafe-url")
        );
        assert_eq!(effective(["bogus"]), None);
    }
}
