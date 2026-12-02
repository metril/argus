//! Dynamic rules pane: what needs no browser. The difference between the permanent and the
//! session layer, and the words for a result.

use api_types::PutDynamicRulesResult;

/// One line of the difference: `+` only in the session, `-` only in the permanent rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffLine {
    pub sign: char,
    pub text: String,
}

/// The rules (lines) that differ between the layers: removed ones first, then added ones.
pub fn diff(permanent: &str, session: &str) -> Vec<DiffLine> {
    let lines = |t: &str| -> Vec<String> {
        t.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    };
    let (p, s) = (lines(permanent), lines(session));
    let removed = p.iter().filter(|l| !s.contains(l)).map(|l| DiffLine {
        sign: '-',
        text: l.clone(),
    });
    let added = s.iter().filter(|l| !p.contains(l)).map(|l| DiffLine {
        sign: '+',
        text: l.clone(),
    });
    removed.chain(added).collect()
}

/// What a save or import said, in a sentence.
pub fn saved_text(r: &PutDynamicRulesResult) -> String {
    match r.skipped_count {
        0 => format!("{} rules stored.", r.applied),
        n => format!(
            "{} rules stored, {n} line{} skipped: {}",
            r.applied,
            if n == 1 { "" } else { "s" },
            r.skipped
                .first()
                .map(|s| format!("line {}: {}", s.line, s.reason))
                .unwrap_or_default()
        ),
    }
}

/// The note under the pane.
pub const NOTE: &str = "Rules are `source destination type action` (hosts) or `source URL type action` (URLs), as in uBlock Origin's My rules. The session rules are what requests are judged by; commit makes them permanent, revert drops them.";

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::{DynamicRules, SkippedRule};

    #[test]
    fn diff_lists_removed_then_added() {
        let d = diff(
            "* * 3p block\na.com * * allow\n",
            "a.com * * allow\n* * image block\n",
        );
        assert_eq!(
            d,
            vec![
                DiffLine {
                    sign: '-',
                    text: "* * 3p block".into()
                },
                DiffLine {
                    sign: '+',
                    text: "* * image block".into()
                },
            ]
        );
        assert!(diff("a b c block\n", "a b c block\n\n").is_empty());
    }

    #[test]
    fn saved_text_names_the_first_skipped_line() {
        let mut r = PutDynamicRulesResult {
            applied: 3,
            skipped: vec![],
            skipped_count: 0,
            rules: DynamicRules {
                permanent: String::new(),
                session: String::new(),
                dirty: false,
            },
        };
        assert_eq!(saved_text(&r), "3 rules stored.");
        r.skipped_count = 2;
        r.skipped.push(SkippedRule {
            line: 4,
            text: "x".into(),
            reason: "bad".into(),
        });
        assert_eq!(
            saved_text(&r),
            "3 rules stored, 2 lines skipped: line 4: bad"
        );
    }
}
