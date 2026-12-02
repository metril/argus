//! Pure logic of the Filters pages: statuses, texts, filter/query state and card state. Nothing
//! here touches the DOM, so it is covered by plain unit tests.

use std::collections::BTreeMap;

use api_types::{
    ApplyCollectionResponse, CatalogueStatus, CollectionResponse, FilterListResponse as FilterList,
    ListLine, RuleLineResult,
};

use crate::utils::format_number;

/// "1 rule" / "2 rules", with a thousands separator.
pub fn count_noun(n: usize, one: &str, many: &str) -> String {
    format!(
        "{} {}",
        format_number(n as u64),
        if n == 1 { one } else { many }
    )
}

// ---------------------------------------------------------------------------------------------
// Lists tab rows
// ---------------------------------------------------------------------------------------------

/// The one status a list row shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowStatus {
    Error,
    Attention,
    Redundant,
    Off,
    Ok,
}

impl RowStatus {
    /// Priority order: a failed fetch, then problems in the rules, then a list that adds nothing,
    /// then a list that is switched off, else fine.
    pub fn of(f: &FilterList) -> Self {
        if f.last_error.is_some() {
            Self::Error
        } else if f.attention {
            Self::Attention
        } else if f.redundant {
            Self::Redundant
        } else if !f.enabled {
            Self::Off
        } else {
            Self::Ok
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Self::Error => "Error",
            Self::Attention => "Needs attention",
            Self::Redundant => "Redundant",
            Self::Off => "Off",
            Self::Ok => "OK",
        }
    }

    /// `Pill` kind.
    pub fn kind(self) -> &'static str {
        match self {
            Self::Error => "failed",
            Self::Attention => "warn",
            Self::Redundant => "pass",
            Self::Off => "neutral",
            Self::Ok => "ok",
        }
    }
}

/// The count cell of a row: the main text, plus the "invalid" figure and the muted
/// "need Trusted" figure when there are any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountText {
    pub main: String,
    pub invalid: Option<String>,
    pub needs_trust: Option<String>,
    /// "2 scriptlets missing (e.g. a, b)".
    pub scriptlets: Option<String>,
}

impl CountText {
    #[cfg(test)]
    pub fn plain(&self) -> String {
        let mut s = self.main.clone();
        for x in [&self.invalid, &self.needs_trust, &self.scriptlets]
            .into_iter()
            .flatten()
        {
            s.push_str(" \u{b7} ");
            s.push_str(x);
        }
        s
    }
}

pub fn count_text(f: &FilterList) -> CountText {
    let active = f.rule_count;
    let also = f.duplicate_count.unwrap_or(0);
    let main = if f.last_updated.is_none() && active == 0 {
        "Not fetched yet".to_string()
    } else if !f.enabled && !f.redundant {
        if active == 0 {
            "Off".to_string()
        } else {
            format!("{} when on", count_noun(active, "rule", "rules"))
        }
    } else if f.redundant && active == 0 {
        "0 applied \u{b7} all rules are duplicates".to_string()
    } else if also > 0 {
        format!(
            "{} applied \u{b7} {}",
            format_number(active as u64),
            count_noun(also, "duplicate", "duplicates")
        )
    } else {
        format!("{} applied", format_number(active as u64))
    };
    CountText {
        main,
        invalid: (f.invalid_count > 0)
            .then(|| format!("{} invalid", format_number(f.invalid_count as u64))),
        needs_trust: (f.needs_trust_count > 0)
            .then(|| format!("{} need Trusted", format_number(f.needs_trust_count as u64))),
        scriptlets: scriptlets_missing_text(f),
    }
}

/// "3 scriptlets missing (e.g. a, b)": `##+js()` rules naming a scriptlet the loaded library
/// lacks, with the first few names.
pub fn scriptlets_missing_text(f: &FilterList) -> Option<String> {
    let n = f.scriptlet_missing_count;
    (n > 0).then(|| {
        let mut s = format!("{} missing", count_noun(n, "scriptlet", "scriptlets"));
        if !f.scriptlet_missing_names.is_empty() {
            s.push_str(&format!(" (e.g. {})", f.scriptlet_missing_names.join(", ")));
        }
        s
    })
}

/// What removing a list stops, shown in the row while Remove is armed.
pub fn remove_effect(f: &FilterList) -> String {
    if !f.enabled {
        "Off, so blocking does not change".to_string()
    } else if f.allowlist {
        format!(
            "{} stop applying",
            count_noun(f.rule_count, "exception", "exceptions")
        )
    } else {
        format!(
            "{} stop applying",
            count_noun(f.rule_count, "rule", "rules")
        )
    }
}

/// Toast after removing a list.
pub fn removed_toast(name: &str, from_catalogue: bool) -> String {
    if from_catalogue {
        format!("Removed {name}. You can add it back from the catalogue.")
    } else {
        format!("Removed {name}.")
    }
}

// ---------------------------------------------------------------------------------------------
// List page: lines
// ---------------------------------------------------------------------------------------------

/// The line filter: the six segments plus the two summary-bar groups that are not segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineFilter {
    All,
    Network,
    Cosmetic,
    Extended,
    Duplicate,
    Issues,
    Applied,
    Ignored,
    /// Rules waiting on the list being Trusted (reached from the "waiting on Trusted" line).
    NeedsTrust,
}

impl LineFilter {
    pub const SEGMENTS: [LineFilter; 6] = [
        Self::All,
        Self::Network,
        Self::Cosmetic,
        Self::Extended,
        Self::Duplicate,
        Self::Issues,
    ];

    const EVERY: [LineFilter; 9] = [
        Self::All,
        Self::Network,
        Self::Cosmetic,
        Self::Extended,
        Self::Duplicate,
        Self::Issues,
        Self::Applied,
        Self::Ignored,
        Self::NeedsTrust,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Network => "network",
            Self::Cosmetic => "cosmetic",
            Self::Extended => "extended",
            Self::Duplicate => "dup",
            Self::Issues => "issues",
            Self::Applied => "applied",
            Self::Ignored => "ignored",
            Self::NeedsTrust => "trust",
        }
    }

    pub fn from_key(k: &str) -> Self {
        Self::EVERY
            .into_iter()
            .find(|f| f.key() == k)
            .unwrap_or(Self::All)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Network => "Network",
            Self::Cosmetic => "Cosmetic",
            Self::Extended => "Extended",
            Self::Duplicate => "Duplicates",
            Self::Issues => "Issues",
            Self::Applied => "Applied",
            Self::Ignored => "Ignored",
            Self::NeedsTrust => "Needs Trusted",
        }
    }

    /// The `status` query value. `All` hides comments and inactive lines unless asked.
    pub fn status_param(self, show_comments: bool) -> String {
        match self {
            Self::All if show_comments => String::new(),
            Self::All => {
                "network,cosmetic,extended,duplicate,covered,disabled,unsupported,invalid".into()
            }
            Self::Network => "network".into(),
            Self::Cosmetic => "cosmetic".into(),
            Self::Extended => "extended".into(),
            Self::Duplicate => "duplicate,covered".into(),
            Self::Issues => "issues".into(),
            Self::Applied => "applied".into(),
            Self::Ignored => "ignored".into(),
            Self::NeedsTrust => "needs_trust".into(),
        }
    }

    /// The value the segmented control shows (the bar-only groups check none of its options).
    pub fn segment_value(self) -> String {
        if Self::SEGMENTS.contains(&self) {
            self.key().to_string()
        } else {
            String::new()
        }
    }
}

fn c(counts: &BTreeMap<String, usize>, k: &str) -> usize {
    counts.get(k).copied().unwrap_or(0)
}

/// Counts shown on the segments, in `LineFilter::SEGMENTS` order.
pub fn segment_counts(counts: &BTreeMap<String, usize>, show_comments: bool) -> Vec<usize> {
    let all = c(counts, "all");
    let hidden = if show_comments {
        0
    } else {
        c(counts, "comment") + c(counts, "inactive")
    };
    vec![
        all.saturating_sub(hidden),
        c(counts, "network"),
        c(counts, "cosmetic"),
        c(counts, "extended"),
        c(counts, "duplicate") + c(counts, "covered"),
        c(counts, "issues"),
    ]
}

/// One segment of the summary bar.
#[derive(Debug, Clone, PartialEq)]
pub struct BarSeg {
    pub key: &'static str,
    pub label: &'static str,
    pub count: usize,
    pub filter: LineFilter,
    /// Flex weight: the count, but never thinner than 1.2% of the bar so a tiny group stays
    /// visible and clickable. A group with no lines has weight 0 and is not drawn.
    pub weight: f64,
}

pub fn summary_bar(counts: &BTreeMap<String, usize>) -> Vec<BarSeg> {
    let raw = [
        (
            "applied",
            "Applied",
            c(counts, "applied"),
            LineFilter::Applied,
        ),
        (
            "also",
            "Duplicates",
            c(counts, "duplicate") + c(counts, "covered"),
            LineFilter::Duplicate,
        ),
        (
            "not",
            "Not applied",
            c(counts, "issues"),
            LineFilter::Issues,
        ),
        (
            "ignored",
            "Ignored",
            c(counts, "ignored"),
            LineFilter::Ignored,
        ),
    ];
    let total: usize = raw.iter().map(|r| r.2).sum();
    raw.into_iter()
        .map(|(key, label, count, filter)| BarSeg {
            key,
            label,
            count,
            filter,
            weight: if count == 0 {
                0.0
            } else {
                (count as f64).max(total as f64 * 0.012)
            },
        })
        .collect()
}

/// Clicking a bar segment filters to it; clicking the active one clears the filter.
pub fn toggle_filter(current: LineFilter, picked: LineFilter) -> LineFilter {
    if current == picked {
        LineFilter::All
    } else {
        picked
    }
}

/// `#L123` or `L123` to 123.
pub fn parse_line_anchor(hash: &str) -> Option<usize> {
    let h = hash.trim().trim_start_matches('#');
    let n = h.strip_prefix('L').or_else(|| h.strip_prefix('l'))?;
    n.parse::<usize>().ok().filter(|n| *n > 0)
}

/// Longest `q` the line list sends (the server refuses more).
pub const MAX_Q: usize = 256;

/// A search text as the viewer uses it: trimmed to `MAX_Q` characters.
pub fn cap_q(q: &str) -> String {
    q.chars().take(MAX_Q).collect()
}

/// What restarts the line list: the list, the filter, the search, the comments switch and the
/// restart counter bumped by a stale cursor. Nothing else, so a refresh of the lists feed or a
/// build poll leaves the scroll position alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewerKey {
    pub id: String,
    pub status: String,
    pub q: String,
    pub restarts: u32,
}

impl ViewerKey {
    pub fn new(id: &str, filter: LineFilter, show_comments: bool, q: &str, restarts: u32) -> Self {
        Self {
            id: id.to_string(),
            status: filter.status_param(show_comments),
            q: cap_q(q.trim()),
            restarts,
        }
    }
}

/// Row tint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    None,
    Warn,
    Bad,
}

/// How a line shows: pill, plain-language reason and, for a duplicate, where the other copy is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub pill: &'static str,
    pub text: String,
    /// Render "Also in <link>" with this list id.
    pub also_in: Option<String>,
    /// Render "Same as line N" linking to that line of this list.
    pub same_as: Option<usize>,
    pub tone: Tone,
    /// The server's own words (or the rule), for the `title` attribute only.
    pub raw: String,
}

/// What a rule does, read from its syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Syntax {
    Block,
    Allow,
    Badfilter,
    Hide,
    Unhide,
    Script,
    Unscript,
    Style,
    Unstyle,
}

/// Cosmetic separators, longest first so `#@$?#` is not read as `#@$#`.
const COSMETIC: &[(&str, Syntax)] = &[
    ("#@%#", Syntax::Unscript),
    ("#@$?#", Syntax::Unstyle),
    ("#@$#", Syntax::Unstyle),
    ("#@?#", Syntax::Unhide),
    ("#@#", Syntax::Unhide),
    ("#%#", Syntax::Script),
    ("#$?#", Syntax::Style),
    ("#$#", Syntax::Style),
    ("#?#", Syntax::Hide),
    ("##", Syntax::Hide),
];

fn option_names(rule: &str) -> Vec<String> {
    match rule.rsplit_once('$') {
        Some((head, opts)) if (!head.is_empty() && !opts.contains('/')) || opts.contains('=') => {
            opts.split(',')
                .map(|o| {
                    o.split('=')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_start_matches('~')
                })
                .filter(|o| !o.is_empty())
                .map(str::to_ascii_lowercase)
                .collect()
        }
        _ => Vec::new(),
    }
}

/// The kind of rule a line holds: allow (`@@`), `$badfilter`, or one of the cosmetic forms.
pub fn syntax(rule: &str) -> Syntax {
    let r = rule.trim();
    let cos = COSMETIC
        .iter()
        .filter_map(|(m, s)| r.find(m).map(|i| (i, m.len(), *s)))
        .min_by_key(|(i, len, _)| (*i, std::cmp::Reverse(*len)));
    if let Some((i, len, s)) = cos {
        let body = &r[i + len..];
        let script = body.starts_with("+js(") || body.starts_with("//scriptlet(");
        return match s {
            Syntax::Hide if script => Syntax::Script,
            Syntax::Unhide if script => Syntax::Unscript,
            // `#$#` is a CSS injection when it has a rule block, an ABP snippet otherwise.
            Syntax::Style if !body.contains('{') => Syntax::Script,
            s => s,
        };
    }
    if option_names(r).iter().any(|o| o == "badfilter") {
        Syntax::Badfilter
    } else if r.starts_with("@@") {
        Syntax::Allow
    } else {
        Syntax::Block
    }
}

/// What a rule of this syntax does, in plain words.
pub fn effect_text(s: Syntax, allowlist: bool, ip: bool) -> &'static str {
    match (s, allowlist, ip) {
        (Syntax::Allow, _, true) | (Syntax::Block, true, true) => "Allows this address",
        (Syntax::Allow, _, false) | (Syntax::Block, true, false) => "Allows matching requests",
        (Syntax::Block, false, true) => "Blocks this address",
        (Syntax::Block, false, false) => "Blocks matching requests",
        (Syntax::Badfilter, _, _) => "Turns off the matching rule",
        (Syntax::Hide, _, _) => "Hides elements on matching pages",
        (Syntax::Unhide, _, _) => "Stops hiding elements on matching pages",
        (Syntax::Script, _, _) => "Runs a script on matching pages",
        (Syntax::Unscript, _, _) => "Stops a script from running on matching pages",
        (Syntax::Style, _, _) => "Changes how matching pages look",
        (Syntax::Unstyle, _, _) => "Stops changing how matching pages look",
    }
}

/// What an applied extended rule does, from its kind.
fn ext_effect(kind: &str) -> &'static str {
    match kind {
        "popup" => "Blocks pop-ups opened by matching pages and closes their tab",
        "popunder" => "Closes the ad tab a matching page swaps in behind new content",
        "replace" => "Rewrites the text of matching responses",
        "jsonprune" => "Removes fields from matching JSON responses",
        "xmlprune" => "Removes parts of matching XML responses",
        "cookie" => "Removes or changes cookies on matching requests",
        "removeheader" => "Removes a header from matching responses",
        "hls" => "Removes ads from matching video playlists",
        "permissions" => "Sets a permissions policy on matching pages",
        "csp" => "Adds a content security policy to matching pages",
        "referrerpolicy" => "Sets the referrer policy of matching pages",
        "urltransform" => "Rewrites the address of matching requests",
        "method" => "Applies to matching requests that use a given method",
        "header" => "Applies when a response header matches",
        "to" => "Blocks requests to matching hosts",
        "denyallow" => "Blocks matching requests except to the allowed hosts",
        "cosmetic-location" | "extended-css" => "Hides elements on matching pages",
        "html-filter" => "Removes parts of matching pages before they load",
        "js-inject" | "snippet" | "scriptlet" => "Runs a script on matching pages",
        _ => "Applies a rule with extra options",
    }
}

/// The `$option` names a rule uses that the server's reason mentions.
fn option_in_reason(rule: &str, reason: &str) -> Option<String> {
    let r = reason.to_ascii_lowercase();
    option_names(rule)
        .into_iter()
        .find(|o| r.contains(o.as_str()))
}

fn sentence(s: &str) -> String {
    let s = s.trim().trim_end_matches('.');
    format!("{s}.")
}

/// "Recognised, but Argus does not apply $urlskip yet."
pub fn not_enforced_text(rule: &str, kind: Option<&str>, reason: &str) -> String {
    let what = option_in_reason(rule, reason)
        .map(|o| format!("${o}"))
        .or_else(|| {
            kind.filter(|k| !matches!(*k, "" | "other" | "unsupported-option"))
                .map(|k| format!("${k}"))
        });
    match what {
        Some(w) => format!("Recognised, but Argus does not apply {w} yet."),
        None => "Recognised, but Argus does not apply this rule yet.".into(),
    }
}

/// "Argus does not support the csp option."
pub fn unsupported_text(rule: &str, reason: &str) -> String {
    let r = reason.trim();
    let low = r.to_ascii_lowercase();
    if low.contains("redirect stub") {
        return "An AdGuard redirect placeholder that Argus does not need.".into();
    }
    if low.contains("host-only exception") {
        return "An AdGuard host-only exception that Argus does not need.".into();
    }
    if low.contains("scriptlet not in the loaded library") {
        return "The scriptlet is not in the loaded library, so nothing runs.".into();
    }
    if let Some(o) = option_in_reason(rule, r) {
        return format!("Argus does not support the {o} option.");
    }
    if !r.is_empty() && r.len() <= 48 && !r.contains("::") {
        return format!(
            "Argus does not support {}.",
            r.trim_end_matches('.').to_lowercase()
        );
    }
    "Argus does not support this rule.".into()
}

/// "Invalid: missing closing bracket in :has-text(."
pub fn invalid_text(reason: &str) -> String {
    let r = reason.trim();
    let low = r.to_ascii_lowercase();
    let bracket = [
        "unbalanced",
        "unterminated",
        "unclosed",
        "missing closing",
        "missing )",
        "unmatched",
    ]
    .iter()
    .any(|k| low.contains(k));
    if bracket {
        let pseudo = r
            .split_whitespace()
            .rev()
            .find(|w| w.starts_with(':') || w.contains(":has") || w.contains(":style"))
            .map(|w| w.trim_matches(|c| c == '`' || c == '\'' || c == '"' || c == ',' || c == '.'));
        return match pseudo {
            Some(p) => format!("Invalid: missing closing bracket in {p}."),
            None => "Invalid: missing closing bracket.".into(),
        };
    }
    if r.is_empty() {
        return "Invalid: the rule could not be read.".into();
    }
    let mut c = r.chars();
    let first = c
        .next()
        .map(|f| f.to_lowercase().collect::<String>())
        .unwrap_or_default();
    format!("Invalid: {}", sentence(&format!("{first}{}", c.as_str())))
}

/// The words for one line: the pill and the plain reason, in the page's vocabulary. `own_list` is
/// the list the line belongs to (empty for My rules); a duplicate of an earlier line of that same
/// list reads "Same as line N".
pub fn verdict(l: &ListLine, allowlist: bool, own_list: &str) -> Verdict {
    let mut v = verdict_of(l, allowlist, own_list);
    // A rule of an `!#if env_firefox`-style branch is only for those browsers.
    if let Some(who) = l.variant.as_deref() {
        v.text = format!("{} \u{b7} active for {who}", v.text);
    }
    v
}

fn verdict_of(l: &ListLine, allowlist: bool, own_list: &str) -> Verdict {
    let reason = l.reason.as_deref().unwrap_or("").trim().to_string();
    let syn = syntax(&l.rule);
    let mk = |pill: &'static str, text: String, tone: Tone, raw: &str| Verdict {
        pill,
        text,
        also_in: None,
        same_as: None,
        tone,
        raw: if raw.is_empty() {
            l.rule.clone()
        } else {
            raw.to_string()
        },
    };
    let kind = l.kind.as_deref().unwrap_or("");
    match l.status.as_str() {
        "network" | "cosmetic" => {
            let syn = if l.status == "cosmetic" && matches!(syn, Syntax::Block | Syntax::Allow) {
                Syntax::Hide
            } else {
                syn
            };
            mk(
                "Applied",
                effect_text(syn, allowlist, l.ip).into(),
                Tone::None,
                "",
            )
        }
        "extended" => match l.state.as_deref().unwrap_or("enforced") {
            "enforced" => {
                let text = match syn {
                    Syntax::Allow
                    | Syntax::Badfilter
                    | Syntax::Unhide
                    | Syntax::Unscript
                    | Syntax::Unstyle => effect_text(syn, allowlist, false),
                    _ => ext_effect(kind),
                };
                mk("Applied", text.into(), Tone::None, "")
            }
            "needs_trust" => mk(
                "Needs Trusted",
                "Turn on Trusted to apply this rule.".into(),
                Tone::Warn,
                "",
            ),
            "not_enforced" => mk(
                "Not enforced",
                not_enforced_text(&l.rule, l.kind.as_deref(), &reason),
                Tone::Warn,
                &reason,
            ),
            "needs_extension" => mk(
                "Needs extension",
                "Acts only in browsers with the Argus extension connected; none is connected now."
                    .into(),
                Tone::None,
                "",
            ),
            "turned_off" => mk(
                "Off",
                "Turned off in Settings: Close pop-ups and pop-unders.".into(),
                Tone::None,
                "",
            ),
            "not_applicable" => mk(
                "Ignored",
                "Does not apply to a proxy.".into(),
                Tone::None,
                &reason,
            ),
            "unsupported" => mk(
                "Unsupported",
                unsupported_text(&l.rule, &reason),
                Tone::Warn,
                &reason,
            ),
            "invalid" => mk("Invalid", invalid_text(&reason), Tone::Bad, &reason),
            other => mk("Extended", other.replace('_', " "), Tone::Warn, &reason),
        },
        "duplicate" | "covered" => {
            let covered = l.status == "covered";
            let other = l.list.clone().filter(|s| !s.is_empty());
            let mut v = mk(
                "Duplicate",
                if covered {
                    "Covered by a shorter rule".into()
                } else {
                    "Same as an earlier rule".into()
                },
                Tone::None,
                "",
            );
            match (other, l.of_line) {
                (Some(o), Some(n)) if o == own_list => v.same_as = Some(n),
                (Some(o), _) if o != own_list => v.also_in = Some(o),
                _ => {}
            }
            v
        }
        "disabled" => mk(
            "Ignored",
            "Turned off by a $badfilter rule.".into(),
            Tone::None,
            "",
        ),
        "inactive" => mk(
            "Ignored",
            "In a part of the list that is switched off.".into(),
            Tone::None,
            "",
        ),
        "comment" => mk("Comment", String::new(), Tone::None, ""),
        "unsupported" => mk(
            "Unsupported",
            unsupported_text(&l.rule, &reason),
            Tone::Warn,
            &reason,
        ),
        "invalid" => mk("Invalid", invalid_text(&reason), Tone::Bad, &reason),
        other => mk("Other", other.replace('_', " "), Tone::None, ""),
    }
}

/// `Pill` kind of a verdict's pill word.
pub fn pill_kind(pill: &str) -> &'static str {
    match pill {
        "Applied" => "ok",
        "Duplicate" => "pass",
        "Invalid" => "failed",
        "Unsupported" | "Not enforced" | "Needs Trusted" => "warn",
        _ => "neutral",
    }
}

/// A `POST /rules/validate` line as a list line, so both reports share `verdict`.
pub fn line_from_validate(r: &RuleLineResult) -> ListLine {
    let err = r.error.clone().filter(|e| !e.is_empty());
    let mut l = ListLine {
        line: r.line,
        status: "network".into(),
        rule: r.rule.clone(),
        kind: None,
        state: None,
        reason: None,
        stage: None,
        list: None,
        of_line: None,
        variant: None,
        ip: false,
    };
    match r.outcome.as_str() {
        "translated" | "accepted" => {
            if !matches!(
                syntax(&r.rule),
                Syntax::Block | Syntax::Allow | Syntax::Badfilter
            ) {
                l.status = "cosmetic".into();
            }
        }
        "handed_off" => {
            l.status = "extended".into();
            l.state = r.state.clone();
            // The server writes "kind: reason" (or just the kind).
            match err.as_deref().and_then(|e| e.split_once(": ")) {
                Some((k, why)) => {
                    l.kind = Some(k.to_string());
                    l.reason = Some(why.to_string());
                }
                None => l.kind = err,
            }
        }
        "duplicate" => {
            l.status = if err.as_deref().is_some_and(|e| e.contains("shorter")) {
                "covered"
            } else {
                "duplicate"
            }
            .into();
        }
        "skipped" => {
            l.status = if err.as_deref().is_some_and(|e| e.contains("badfilter")) {
                "disabled"
            } else {
                "unsupported"
            }
            .into();
            l.reason = err;
        }
        _ => {
            l.status = "invalid".into();
            l.reason = err;
        }
    }
    l
}

/// A line the report should draw the eye to.
pub fn is_problem(l: &ListLine) -> bool {
    matches!(verdict(l, false, "").tone, Tone::Warn | Tone::Bad)
}

/// What a failed download says, in plain words ("Couldn't download: connection refused.").
pub fn fetch_error_text(raw: &str) -> String {
    let low = raw.to_ascii_lowercase();
    let why = if low.contains("refused") {
        "connection refused".to_string()
    } else if low.contains("timed out") || low.contains("timeout") || low.contains("deadline") {
        "the server did not answer in time".to_string()
    } else if low.contains("dns")
        || low.contains("lookup")
        || low.contains("resolve")
        || low.contains("name or service")
    {
        "the host name could not be found".to_string()
    } else if low.contains("certificate") || low.contains("tls") || low.contains("ssl") {
        "the server's certificate was not accepted".to_string()
    } else if let Some(code) = low
        .split(|c: char| !c.is_ascii_digit())
        .find(|w| w.len() == 3 && matches!(w.as_bytes()[0], b'4' | b'5'))
    {
        match code {
            "404" => "the address was not found (404)".to_string(),
            c => format!("the server answered {c}"),
        }
    } else if low.contains("destination not allowed") || low.contains("not allowed") {
        "this address is not allowed".to_string()
    } else {
        return "Couldn't download this list.".to_string();
    };
    format!("Couldn't download: {why}.")
}

/// "Rules 1,201\u{2013}1,218 of 1,100,000": the rows in view (`last` is exclusive).
pub fn range_text(first: usize, last: usize, total: usize) -> String {
    if total == 0 {
        return "No lines".to_string();
    }
    format!(
        "Rules {}\u{2013}{} of {}",
        format_number(first as u64 + 1),
        format_number(last.max(first + 1) as u64),
        format_number(total as u64)
    )
}

#[cfg(test)]
pub fn showing_text(shown: usize, total: usize) -> String {
    format!(
        "Showing {} of {}",
        format_number(shown as u64),
        format_number(total as u64)
    )
}

pub fn waiting_text(n: usize) -> String {
    if n == 1 {
        "1 rule is waiting on Trusted".into()
    } else {
        format!("{} rules are waiting on Trusted", format_number(n as u64))
    }
}

// ---------------------------------------------------------------------------------------------
// Catalogue
// ---------------------------------------------------------------------------------------------

/// What the catalogue strip says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripVm {
    pub failed: bool,
    /// "signed", "built-in copy" or "saved copy" (normal state only).
    pub kind: &'static str,
    pub release: Option<String>,
    /// Text after the release in the normal state; the whole message in the failed state.
    pub rest: String,
}

impl StripVm {
    /// The modal's status line: only what the header pill does not say ("Checked 2 h ago \u{b7}
    /// next in 3 h"), or the failure.
    pub fn status_line(&self) -> String {
        if self.failed {
            return self.rest.clone();
        }
        let r = self.rest.trim_start_matches(" \u{b7} ");
        let mut c = r.chars();
        c.next()
            .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub fn plain(&self) -> String {
        if self.failed {
            return self.rest.clone();
        }
        let rel = self
            .release
            .as_deref()
            .map(|r| format!(" argus-lists {r}"))
            .unwrap_or_default();
        format!("Catalogue: {}{}{}", self.kind, rel, self.rest)
    }
}

/// "just now", "5 min ago", "3 h ago", "2 d ago".
pub fn ago_text(secs: u64) -> String {
    match secs {
        0..=44 => "just now".into(),
        45..=3599 => format!("{} min ago", (secs / 60).max(1)),
        3600..=86399 => format!("{} h ago", secs / 3600),
        _ => format!("{} d ago", secs / 86400),
    }
}

/// "in 5 min", "in 4 h"; "now" when due.
pub fn in_text(secs: i64) -> String {
    match secs {
        i64::MIN..=29 => "now".into(),
        30..=3599 => format!("in {} min", (secs / 60).max(1)),
        3600..=86399 => format!("in {} h", secs / 3600),
        _ => format!("in {} d", secs / 86400),
    }
}

/// `checked_ago` and `next_in` are seconds computed from the status timestamps.
pub fn strip_vm(s: &CatalogueStatus, checked_ago: Option<u64>, next_in: Option<i64>) -> StripVm {
    let release = s.version.clone();
    if let Some(err) = s.last_error.as_deref().filter(|e| !e.is_empty()) {
        let when = checked_ago
            .map(ago_text)
            .unwrap_or_else(|| "just now".into());
        let tail = match &release {
            Some(r) => format!("Still using verified {r}."),
            None => "No catalogue has been verified yet.".to_string(),
        };
        return StripVm {
            failed: true,
            kind: "signed",
            release,
            rest: format!(
                "Last check failed {when}: {}. {tail}",
                err.trim_end_matches('.')
            ),
        };
    }
    let (kind, checked) = match (s.origin.as_deref(), checked_ago) {
        (Some("snapshot"), None) => ("built-in copy", "not checked online yet".to_string()),
        (Some("snapshot"), Some(a)) => ("built-in copy", format!("checked {}", ago_text(a))),
        (Some("cache"), None) => ("saved copy", "not checked since start".to_string()),
        (Some("cache"), Some(a)) => ("saved copy", format!("checked {}", ago_text(a))),
        (_, None) => ("signed", "not checked yet".to_string()),
        (_, Some(a)) => ("signed", format!("checked {}", ago_text(a))),
    };
    let next = next_in
        .map(|n| format!(" \u{b7} next {}", in_text(n)))
        .unwrap_or_default();
    StripVm {
        failed: false,
        kind,
        release,
        rest: format!(" \u{b7} {checked}{next}"),
    }
}

/// How a collection card reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollCard {
    pub title: String,
    pub on_text: String,
    pub pill: &'static str,
    pub turn_on: Option<String>,
    pub can_turn_off: bool,
    pub all_on: bool,
}

pub fn collection_title(c: &CollectionResponse) -> String {
    let name = if c.id == "annoyances-social" {
        format!("{}, formerly Strict", c.name)
    } else {
        c.name.clone()
    };
    format!("{name} ({})", c.total)
}

pub fn collection_card(c: &CollectionResponse) -> CollCard {
    let remaining = c.total.saturating_sub(c.enabled);
    CollCard {
        title: collection_title(c),
        on_text: format!("{} of {} on", c.enabled, c.total),
        pill: if remaining == 0 { "ok" } else { "warn" },
        turn_on: (remaining > 0).then(|| {
            if c.enabled == 0 {
                format!("Turn on all {remaining}")
            } else {
                format!("Turn on remaining {remaining}")
            }
        }),
        can_turn_off: c.enabled > 0,
        all_on: remaining == 0,
    }
}

/// One group of the apply preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewGroup {
    pub heading: &'static str,
    pub items: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewVm {
    pub groups: Vec<PreviewGroup>,
    /// "Name: reason" per list that clashes with a catalogue id.
    pub conflicts: Vec<String>,
    pub can_apply: bool,
}

/// "Name is installed from a different URL" for the server's reason text.
fn conflict_text(name: &str, reason: &str) -> String {
    let r = reason.trim().trim_end_matches('.');
    if r.to_ascii_lowercase().contains("another url") {
        format!("{name} is installed from a different URL")
    } else {
        format!("{name}: {r}")
    }
}

pub fn preview_vm(r: &ApplyCollectionResponse, name_of: &dyn Fn(&str) -> String) -> PreviewVm {
    // A list the server leaves alone is never also listed as a change.
    let left: Vec<&str> = r.conflict.iter().map(|c| c.id.as_str()).collect();
    let names = |ids: &[String]| {
        ids.iter()
            .filter(|i| !left.contains(&i.as_str()))
            .map(|i| name_of(i))
            .collect::<Vec<_>>()
    };
    let mut groups = Vec::new();
    for (heading, ids) in [
        ("Will add", &r.add),
        ("Will turn on", &r.enable),
        ("Will become trusted", &r.trust),
    ] {
        let items = names(ids);
        if !items.is_empty() {
            groups.push(PreviewGroup { heading, items });
        }
    }
    PreviewVm {
        can_apply: !groups.is_empty(),
        conflicts: r
            .conflict
            .iter()
            .map(|c| conflict_text(&name_of(&c.id), &c.reason))
            .collect(),
        groups,
    }
}

/// One name in a result row; `extra` when the preview did not show it, `trusted` when the apply
/// also made it trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeItem {
    pub name: String,
    pub extra: bool,
    pub trusted: bool,
}

/// "Added", "Turned on" or "Left alone", with the lists it names. A list is in exactly one row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeRow {
    pub head: &'static str,
    pub items: Vec<OutcomeItem>,
}

/// What applying a collection actually did, compared with the preview the user saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeVm {
    /// One row per kind of change; lists left alone are always named.
    pub rows: Vec<OutcomeRow>,
    /// True when something happened that the preview did not show.
    pub surprised: bool,
}

impl OutcomeVm {
    fn row_len(&self, head: &str) -> usize {
        self.rows
            .iter()
            .find(|r| r.head == head)
            .map_or(0, |r| r.items.len())
    }
    /// Lists made trusted (marked on their rows).
    pub fn trusted(&self) -> usize {
        self.rows
            .iter()
            .flat_map(|r| &r.items)
            .filter(|i| i.trusted)
            .count()
    }
}

pub fn apply_outcome(
    preview: &ApplyCollectionResponse,
    actual: &ApplyCollectionResponse,
    name_of: &dyn Fn(&str) -> String,
) -> OutcomeVm {
    // Left alone wins; then Added; a list is never in two rows, nor twice in one.
    let mut taken: Vec<&str> = Vec::new();
    let mut left: Vec<OutcomeItem> = Vec::new();
    for c in &actual.conflict {
        if taken.contains(&c.id.as_str()) {
            continue;
        }
        taken.push(&c.id);
        left.push(OutcomeItem {
            name: conflict_text(&name_of(&c.id), &c.reason),
            extra: !preview.conflict.iter().any(|p| p.id == c.id),
            trusted: false,
        });
    }
    let mut rows = Vec::new();
    for (head, now, was) in [
        ("Added", &actual.add, &preview.add),
        ("Turned on", &actual.enable, &preview.enable),
    ] {
        let mut items = Vec::new();
        for i in now {
            if taken.contains(&i.as_str()) {
                continue;
            }
            taken.push(i);
            let trusted = actual.trust.contains(i);
            items.push(OutcomeItem {
                name: name_of(i),
                // Trust the preview did not promise is a surprise too.
                extra: !was.contains(i) || (trusted && !preview.trust.contains(i)),
                trusted,
            });
        }
        if !items.is_empty() {
            rows.push(OutcomeRow { head, items });
        }
    }
    if !left.is_empty() {
        rows.push(OutcomeRow {
            head: "Left alone",
            items: left,
        });
    }
    let surprised = rows.iter().any(|r| r.items.iter().any(|i| i.extra));
    OutcomeVm { rows, surprised }
}

/// Toast after applying a collection, counting exactly what the result rows list.
pub fn applied_toast(title: &str, o: &OutcomeVm) -> String {
    let mut parts = Vec::new();
    for (n, what) in [
        (o.row_len("Added"), "added"),
        (o.row_len("Turned on"), "turned on"),
        (o.trusted(), "made trusted"),
        (o.row_len("Left alone"), "left alone"),
    ] {
        if n > 0 {
            parts.push(format!("{n} {what}"));
        }
    }
    if parts.is_empty() {
        format!("{title}: nothing changed")
    } else {
        format!("{title}: {}", parts.join(", "))
    }
}

// ---------------------------------------------------------------------------------------------
// My rules
// ---------------------------------------------------------------------------------------------

/// Rules in the editor: lines that are not blank and not `!` comments.
pub fn rule_count(text: &str) -> usize {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('!'))
        .count()
}

/// UTF-16 offsets `(start, end)` of 1-based line `n` of `text` (what a textarea selection uses).
pub fn line_span(text: &str, n: usize) -> Option<(u32, u32)> {
    let mut start = 0u32;
    for (i, l) in text.split('\n').enumerate() {
        let len = l.encode_utf16().count() as u32;
        if i + 1 == n {
            return Some((start, start + len));
        }
        start += len + 1;
    }
    None
}

/// What a number box that takes only digits keeps of what was typed.
pub fn digits_only(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).take(9).collect()
}

/// The editor footer's left side.
pub fn editor_status(
    rules: usize,
    problems: Option<usize>,
    unsaved: bool,
    conflict: bool,
) -> String {
    let mut s = count_noun(rules, "rule", "rules");
    match problems {
        Some(0) | None => {}
        Some(n) => s.push_str(&format!(" \u{b7} {n} need attention")),
    }
    s.push_str(if unsaved {
        " \u{b7} unsaved changes"
    } else {
        " \u{b7} no changes to save"
    });
    if conflict {
        s.push_str(" \u{b7} choose an option above to save");
    }
    s
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::CollectionConflict;

    fn list(name: &str) -> FilterList {
        FilterList {
            id: name.into(),
            name: name.into(),
            url: format!("https://x/{name}"),
            enabled: true,
            last_updated: Some("2026-11-28T00:00:00Z".into()),
            rule_count: 61204,
            duplicate_count: Some(0),
            last_error: None,
            last_checked: None,
            format: "abp".into(),
            allowlist: false,
            trusted: false,
            attention: false,
            redundant: false,
            invalid_count: 0,
            needs_trust_count: 0,
            scriptlet_missing_count: 0,
            scriptlet_missing_names: Vec::new(),
        }
    }

    #[test]
    fn pill_priority_is_error_attention_redundant_off_ok() {
        let mut f = list("a");
        assert_eq!(RowStatus::of(&f), RowStatus::Ok);
        f.enabled = false;
        assert_eq!(RowStatus::of(&f), RowStatus::Off);
        f.redundant = true;
        assert_eq!(RowStatus::of(&f), RowStatus::Redundant);
        f.attention = true;
        assert_eq!(RowStatus::of(&f), RowStatus::Attention);
        f.last_error = Some("boom".into());
        assert_eq!(RowStatus::of(&f), RowStatus::Error);
        assert_eq!(RowStatus::Attention.text(), "Needs attention");
        assert_eq!(RowStatus::Off.text(), "Off");
    }

    #[test]
    fn count_texts_use_separators_and_the_agreed_wording() {
        let mut f = list("a");
        assert_eq!(count_text(&f).plain(), "61,204 applied");
        f.rule_count = 3;
        f.duplicate_count = Some(13929);
        assert_eq!(count_text(&f).plain(), "3 applied \u{b7} 13,929 duplicates");
        f.duplicate_count = Some(1);
        assert_eq!(count_text(&f).plain(), "3 applied \u{b7} 1 duplicate");
        f.rule_count = 0;
        f.redundant = true;
        assert_eq!(
            count_text(&f).main,
            "0 applied \u{b7} all rules are duplicates"
        );
        let mut b = list("b");
        b.invalid_count = 24;
        b.needs_trust_count = 1;
        let t = count_text(&b);
        assert_eq!(t.invalid.as_deref(), Some("24 invalid"));
        assert_eq!(t.needs_trust.as_deref(), Some("1 need Trusted"));
        assert_eq!(
            t.plain(),
            "61,204 applied \u{b7} 24 invalid \u{b7} 1 need Trusted"
        );
        // scriptlets the library lacks, with the first names; none, no text
        let mut sc = list("s");
        assert_eq!(count_text(&sc).scriptlets, None);
        sc.scriptlet_missing_count = 1;
        assert_eq!(
            count_text(&sc).scriptlets.as_deref(),
            Some("1 scriptlet missing")
        );
        sc.scriptlet_missing_count = 1204;
        sc.scriptlet_missing_names = vec!["a".into(), "b".into()];
        assert_eq!(
            count_text(&sc).scriptlets.as_deref(),
            Some("1,204 scriptlets missing (e.g. a, b)")
        );
        sc.needs_trust_count = 2;
        assert_eq!(
            count_text(&sc).plain(),
            "61,204 applied \u{b7} 2 need Trusted \u{b7} 1,204 scriptlets missing (e.g. a, b)"
        );
        let mut off = list("c");
        off.enabled = false;
        assert_eq!(count_text(&off).main, "61,204 rules when on");
        off.rule_count = 1;
        assert_eq!(count_text(&off).main, "1 rule when on");
        let mut fresh = list("d");
        fresh.last_updated = None;
        fresh.rule_count = 0;
        assert_eq!(count_text(&fresh).main, "Not fetched yet");
    }

    #[test]
    fn remove_texts_name_what_stops_and_the_way_back() {
        let mut f = list("EasyList");
        assert_eq!(remove_effect(&f), "61,204 rules stop applying");
        f.rule_count = 1;
        f.allowlist = true;
        assert_eq!(remove_effect(&f), "1 exception stop applying");
        f.enabled = false;
        assert_eq!(remove_effect(&f), "Off, so blocking does not change");
        assert_eq!(
            removed_toast("EasyList", true),
            "Removed EasyList. You can add it back from the catalogue."
        );
        assert_eq!(removed_toast("Mine", false), "Removed Mine.");
    }

    fn counts() -> BTreeMap<String, usize> {
        [
            ("all", 100),
            ("comment", 20),
            ("inactive", 5),
            ("network", 40),
            ("cosmetic", 10),
            ("extended", 6),
            ("duplicate", 12),
            ("covered", 3),
            ("issues", 4),
            ("applied", 55),
            ("ignored", 7),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    #[test]
    fn filters_map_to_status_params_and_groups() {
        assert_eq!(
            LineFilter::Duplicate.status_param(false),
            "duplicate,covered"
        );
        assert_eq!(LineFilter::Issues.status_param(true), "issues");
        assert_eq!(LineFilter::Applied.status_param(false), "applied");
        assert_eq!(LineFilter::All.status_param(true), "");
        let hidden = LineFilter::All.status_param(false);
        assert!(!hidden.contains("comment") && !hidden.contains("inactive"));
        assert!(hidden.contains("extended") && hidden.contains("invalid"));
        for f in [
            LineFilter::Network,
            LineFilter::Ignored,
            LineFilter::Duplicate,
        ] {
            assert_eq!(LineFilter::from_key(f.key()), f);
        }
        assert_eq!(LineFilter::from_key("nonsense"), LineFilter::All);
        assert_eq!(LineFilter::Applied.segment_value(), "");
        assert_eq!(LineFilter::Issues.segment_value(), "issues");
    }

    #[test]
    fn segment_counts_hide_comments_until_asked() {
        let c = counts();
        assert_eq!(segment_counts(&c, false), vec![75, 40, 10, 6, 15, 4]);
        assert_eq!(segment_counts(&c, true)[0], 100);
    }

    #[test]
    fn summary_bar_maths() {
        let bar = summary_bar(&counts());
        let by: Vec<_> = bar.iter().map(|b| (b.label, b.count)).collect();
        assert_eq!(
            by,
            vec![
                ("Applied", 55),
                ("Duplicates", 15),
                ("Not applied", 4),
                ("Ignored", 7)
            ]
        );
        assert_eq!(bar[1].filter, LineFilter::Duplicate);
        assert_eq!(bar[2].filter, LineFilter::Issues);
        // A small group is never thinner than 1.2% of the bar, so it stays clickable.
        let mut z = counts();
        z.insert("ignored".into(), 1);
        z.insert("applied".into(), 10_000);
        let b = summary_bar(&z);
        assert!((b[3].weight - 10_020.0 * 0.012).abs() < 1e-9);
        // A group with no lines has no width at all, and an empty list has an empty track.
        z.insert("ignored".into(), 0);
        assert_eq!(summary_bar(&z)[3].weight, 0.0);
        let none = summary_bar(&BTreeMap::new());
        assert!(none.iter().all(|s| s.weight == 0.0 && s.count == 0));
        assert_eq!(
            toggle_filter(LineFilter::Issues, LineFilter::Issues),
            LineFilter::All
        );
        assert_eq!(
            toggle_filter(LineFilter::All, LineFilter::Issues),
            LineFilter::Issues
        );
    }

    #[test]
    fn line_anchors_parse() {
        assert_eq!(parse_line_anchor("#L123"), Some(123));
        assert_eq!(parse_line_anchor("L7"), Some(7));
        assert_eq!(parse_line_anchor("#L0"), None);
        assert_eq!(parse_line_anchor("#section"), None);
        assert_eq!(parse_line_anchor(""), None);
    }

    fn ll(line: usize, status: &str) -> ListLine {
        ListLine {
            line,
            status: status.into(),
            rule: "r".into(),
            kind: None,
            state: None,
            reason: None,
            stage: None,
            list: None,
            of_line: None,
            variant: None,
            ip: false,
        }
    }

    #[test]
    fn only_the_list_filter_search_and_restarts_reset_the_viewer() {
        let a = ViewerKey::new("easylist", LineFilter::All, false, "ads", 0);
        // A lists-feed refresh or a build poll changes nothing the key reads.
        assert_eq!(
            a,
            ViewerKey::new("easylist", LineFilter::All, false, "ads", 0)
        );
        assert_ne!(
            a,
            ViewerKey::new("easyprivacy", LineFilter::All, false, "ads", 0)
        );
        assert_ne!(
            a,
            ViewerKey::new("easylist", LineFilter::Issues, false, "ads", 0)
        );
        assert_ne!(
            a,
            ViewerKey::new("easylist", LineFilter::All, true, "ads", 0)
        );
        assert_ne!(
            a,
            ViewerKey::new("easylist", LineFilter::All, false, "adx", 0)
        );
        assert_ne!(
            a,
            ViewerKey::new("easylist", LineFilter::All, false, "ads", 1)
        );
        assert_eq!(
            a,
            ViewerKey::new("easylist", LineFilter::All, false, " ads ", 0)
        );
        let long = "x".repeat(400);
        assert_eq!(
            ViewerKey::new("a", LineFilter::All, false, &long, 0)
                .q
                .len(),
            256
        );
    }

    fn rl(status: &str, rule: &str) -> ListLine {
        ListLine {
            rule: rule.into(),
            ..ll(1, status)
        }
    }

    fn ext(rule: &str, kind: &str, state: &str, reason: Option<&str>) -> ListLine {
        ListLine {
            kind: Some(kind.into()),
            state: Some(state.into()),
            reason: reason.map(str::to_string),
            ..rl("extended", rule)
        }
    }

    /// A `##+js()` rule the build leaves out reads as waiting on Trusted, or as unsupported with
    /// the library as the reason; it never reads as applied.
    #[test]
    fn scriptlet_rules_left_out_are_not_shown_as_applied() {
        let waits = verdict(
            &ext(
                "a.test##+js(trusted-set-cookie, a, b)",
                "scriptlet",
                "needs_trust",
                Some("the list is not trusted"),
            ),
            false,
            "",
        );
        assert_eq!(
            (waits.pill, waits.text.as_str()),
            ("Needs Trusted", "Turn on Trusted to apply this rule.")
        );
        assert_eq!(pill_kind(waits.pill), "warn");
        let missing = verdict(
            &ext(
                "a.test##+js(nope)",
                "scriptlet",
                "unsupported",
                Some("scriptlet not in the loaded library"),
            ),
            false,
            "",
        );
        assert_eq!(
            (missing.pill, missing.text.as_str()),
            (
                "Unsupported",
                "The scriptlet is not in the loaded library, so nothing runs."
            )
        );
    }

    #[test]
    fn reasons_follow_the_rule_kind_in_one_place() {
        let t = |l: &ListLine, allow: bool| verdict(l, allow, "").text;
        // Network rules.
        assert_eq!(
            t(&rl("network", "||ads.example^"), false),
            "Blocks matching requests"
        );
        assert_eq!(
            t(&rl("network", "||ads.example^"), true),
            "Allows matching requests"
        );
        assert_eq!(
            t(&rl("network", "@@||ok.example^"), false),
            "Allows matching requests"
        );
        assert_eq!(
            t(&rl("network", "@@||ok.example^$script"), true),
            "Allows matching requests"
        );
        assert_eq!(
            t(&rl("network", "||ads.example^$badfilter"), false),
            "Turns off the matching rule"
        );
        assert_eq!(
            t(&rl("network", "@@||x^$important,badfilter"), false),
            "Turns off the matching rule"
        );
        let mut ip = rl("network", "10.0.0.0/8");
        ip.ip = true;
        assert_eq!(
            (t(&ip, false), t(&ip, true)),
            ("Blocks this address".into(), "Allows this address".into())
        );
        // Cosmetic rules, scriptlets and their exceptions, on either page.
        for (rule, want) in [
            ("example.com##.sponsor", "Hides elements on matching pages"),
            ("##.ad", "Hides elements on matching pages"),
            (
                "example.com#?#div:has(> .ad)",
                "Hides elements on matching pages",
            ),
            (
                "example.com#@#.sponsor",
                "Stops hiding elements on matching pages",
            ),
            (
                "example.com##+js(abort-on-property-read, x)",
                "Runs a script on matching pages",
            ),
            (
                "example.com#%#//scriptlet('abort-on-property-read', 'x')",
                "Runs a script on matching pages",
            ),
            (
                "example.com#$#abort-on-property-read x",
                "Runs a script on matching pages",
            ),
            (
                "example.com#@#+js(abort-on-property-read, x)",
                "Stops a script from running on matching pages",
            ),
            (
                "example.com#$#.a { color: red !important }",
                "Changes how matching pages look",
            ),
            (
                "example.com#@$#.a { color: red }",
                "Stops changing how matching pages look",
            ),
        ] {
            for status in ["cosmetic", "network"] {
                assert_eq!(t(&rl(status, rule), false), want, "{status}: {rule}");
            }
            assert_eq!(
                t(&rl("cosmetic", rule), true),
                want,
                "allowlist list: {rule}"
            );
        }
        // The "Allows"/"Hides" words never describe a rule of the other kind.
        assert!(!t(&rl("cosmetic", "a.com##.x"), false).contains("Blocks"));
        assert!(!t(&rl("network", "$$||x^"), false).contains("Hides"));
    }

    #[test]
    fn needs_extension_label() {
        let v = verdict(
            &ext(
                "*$popunder,domain=a.test",
                "popunder",
                "needs_extension",
                None,
            ),
            false,
            "",
        );
        assert_eq!(
            (v.pill, v.text.as_str()),
            (
                "Needs extension",
                "Acts only in browsers with the Argus extension connected; none is connected now."
            )
        );
        let v = verdict(
            &ext("*$popunder,domain=a.test", "popunder", "turned_off", None),
            false,
            "",
        );
        assert_eq!(
            (v.pill, v.text.as_str()),
            (
                "Off",
                "Turned off in Settings: Close pop-ups and pop-unders."
            )
        );
        let v = verdict(
            &ext("*$popunder,domain=a.test", "popunder", "enforced", None),
            false,
            "",
        );
        assert_eq!(
            v.text,
            "Closes the ad tab a matching page swaps in behind new content"
        );
    }

    #[test]
    fn extended_rules_are_applied_with_a_plain_reason_not_a_status() {
        let v = verdict(
            &ext("||a.test^$popup", "popup", "enforced", None),
            false,
            "",
        );
        assert_eq!(
            (v.pill, v.text.as_str()),
            (
                "Applied",
                "Blocks pop-ups opened by matching pages and closes their tab"
            )
        );
        assert_ne!(
            v.pill, "Extended",
            "'Extended' is a rule type, not a status"
        );
        for (kind, want) in [
            ("replace", "Rewrites the text of matching responses"),
            ("cookie", "Removes or changes cookies on matching requests"),
            ("scriptlet", "Runs a script on matching pages"),
            (
                "html-filter",
                "Removes parts of matching pages before they load",
            ),
            ("removeheader", "Removes a header from matching responses"),
        ] {
            assert_eq!(
                verdict(&ext("r", kind, "enforced", None), false, "").text,
                want
            );
        }
        // Exceptions and $badfilter keep their own meaning.
        assert_eq!(
            verdict(
                &ext("@@||a.test^$replace=/a/b/", "replace", "enforced", None),
                false,
                ""
            )
            .text,
            "Allows matching requests"
        );
        assert_eq!(
            verdict(
                &ext(
                    "||a.test^$replace=/a/b/,badfilter",
                    "replace",
                    "enforced",
                    None
                ),
                false,
                ""
            )
            .text,
            "Turns off the matching rule"
        );
        assert_eq!(
            verdict(
                &ext("a.com#@#+js(x)", "scriptlet", "enforced", None),
                false,
                ""
            )
            .text,
            "Stops a script from running on matching pages"
        );
    }

    #[test]
    fn every_extended_state_has_one_plain_sentence() {
        let nt = verdict(
            &ext("||a^$replace=/a/b/", "replace", "needs_trust", None),
            false,
            "",
        );
        assert_eq!(
            (nt.pill, nt.text.as_str(), nt.tone),
            (
                "Needs Trusted",
                "Turn on Trusted to apply this rule.",
                Tone::Warn
            )
        );
        let ne = verdict(
            &ext(
                "||a^$urlskip=?u",
                "unsupported-option",
                "not_enforced",
                Some("ExtIndex::urlskip_target is not wired"),
            ),
            false,
            "",
        );
        assert_eq!(
            (ne.pill, ne.text.as_str()),
            (
                "Not enforced",
                "Recognised, but Argus does not apply $urlskip yet."
            )
        );
        assert_eq!(
            ne.raw, "ExtIndex::urlskip_target is not wired",
            "raw text only for the title"
        );
        assert_eq!(
            verdict(
                &ext(
                    "||a^$weird",
                    "scriptlet",
                    "not_enforced",
                    Some("no resource")
                ),
                false,
                ""
            )
            .text,
            "Recognised, but Argus does not apply $scriptlet yet."
        );
        let un = verdict(
            &ext(
                "||a^$csp=x",
                "unsupported-option",
                "unsupported",
                Some("unsupported option: csp"),
            ),
            false,
            "",
        );
        assert_eq!(
            (un.pill, un.text.as_str()),
            ("Unsupported", "Argus does not support the csp option.")
        );
        let inv = verdict(
            &ext(
                "a.com##div:has-text(",
                "extended-css",
                "invalid",
                Some("unterminated bracket in :has-text("),
            ),
            false,
            "",
        );
        assert_eq!(
            (inv.pill, inv.text.as_str(), inv.tone),
            (
                "Invalid",
                "Invalid: missing closing bracket in :has-text(.",
                Tone::Bad
            )
        );
        assert_eq!(
            verdict(&ext("x", "other", "not_applicable", None), false, "").text,
            "Does not apply to a proxy."
        );
        // Plain statuses of the line list.
        let mut u = rl("unsupported", "||a^$x");
        u.reason = Some("look-around".into());
        assert_eq!(
            verdict(&u, false, "").text,
            "Argus does not support look-around."
        );
        let mut bad = rl("invalid", "||bad$$");
        bad.reason = Some("empty domain= value".into());
        assert_eq!(
            verdict(&bad, false, "").text,
            "Invalid: empty domain= value."
        );
        assert_eq!(
            verdict(&rl("disabled", "||a^"), false, "").text,
            "Turned off by a $badfilter rule."
        );
        assert_eq!(verdict(&rl("comment", "! x"), false, "").pill, "Comment");
        assert_eq!(pill_kind("Invalid"), "failed");
        assert_eq!(pill_kind("Applied"), "ok");
    }

    #[test]
    fn duplicates_name_the_other_list_or_the_earlier_line() {
        let mut d = rl("duplicate", "||a^");
        d.list = Some("easylist".into());
        let v = verdict(&d, false, "mine");
        assert_eq!(
            (v.pill, v.also_in.as_deref(), v.same_as),
            ("Duplicate", Some("easylist"), None)
        );
        // Inside its own list: "Same as line N", never a link to the list it is on.
        let mut same = rl("duplicate", "||a^");
        same.list = Some("mine".into());
        same.of_line = Some(4);
        let v = verdict(&same, false, "mine");
        assert_eq!((v.also_in, v.same_as), (None, Some(4)));
        // In My rules (no list) a repeat reads as a repeat.
        let mine = rl("duplicate", "||a^");
        assert_eq!(verdict(&mine, false, "").text, "Same as an earlier rule");
        assert_eq!(
            verdict(&rl("covered", "||a.b^"), false, "").text,
            "Covered by a shorter rule"
        );
    }

    #[test]
    fn no_status_uses_internal_words() {
        for banned in [
            "handed off",
            "deduped",
            "skipped",
            "rejected",
            "compressed",
            "extindex",
            "enforced",
        ] {
            for s in [
                "network",
                "cosmetic",
                "extended",
                "duplicate",
                "covered",
                "disabled",
                "inactive",
                "unsupported",
                "invalid",
            ] {
                let t = verdict(&ll(1, s), false, "").text.to_lowercase();
                assert!(!t.contains(banned), "{s}: {t}");
            }
        }
    }

    #[test]
    fn download_errors_read_in_plain_words() {
        assert_eq!(
            fetch_error_text(
                "error sending request: tcp connect error: Connection refused (os error 111)"
            ),
            "Couldn't download: connection refused."
        );
        assert_eq!(
            fetch_error_text("operation timed out"),
            "Couldn't download: the server did not answer in time."
        );
        assert_eq!(
            fetch_error_text("HTTP status client error (404 Not Found)"),
            "Couldn't download: the address was not found (404)."
        );
        assert_eq!(
            fetch_error_text("HTTP 503"),
            "Couldn't download: the server answered 503."
        );
        assert_eq!(
            fetch_error_text("dns error: failed to lookup address"),
            "Couldn't download: the host name could not be found."
        );
        assert_eq!(fetch_error_text("???"), "Couldn't download this list.");
    }

    #[test]
    fn an_overlong_q_is_cut_on_read_and_the_range_reads_plainly() {
        assert_eq!(cap_q(&"x".repeat(1000)).chars().count(), MAX_Q);
        assert_eq!(cap_q("short"), "short");
        assert_eq!(
            range_text(1200, 1218, 1_100_000),
            "Rules 1,201\u{2013}1,218 of 1,100,000"
        );
        assert_eq!(range_text(0, 0, 0), "No lines");
    }

    #[test]
    fn validate_lines_become_list_lines() {
        let r = |o: &str, st: Option<&str>, e: Option<&str>| RuleLineResult {
            line: 4,
            rule: "x".into(),
            outcome: o.into(),
            state: st.map(str::to_string),
            accepted: o != "rejected",
            error: e.map(str::to_string),
        };
        assert_eq!(
            line_from_validate(&r("translated", None, None)).status,
            "network"
        );
        let cos = RuleLineResult {
            rule: "example.com##.x".into(),
            ..r("accepted", None, None)
        };
        assert_eq!(line_from_validate(&cos).status, "cosmetic");
        let h = line_from_validate(&r(
            "handed_off",
            Some("unsupported"),
            Some("replace: not enforced"),
        ));
        assert_eq!(
            (h.status.as_str(), h.kind.as_deref(), h.reason.as_deref()),
            ("extended", Some("replace"), Some("not enforced"))
        );
        assert_eq!(
            line_from_validate(&r("handed_off", Some("enforced"), Some("scriptlet")))
                .kind
                .as_deref(),
            Some("scriptlet")
        );
        assert_eq!(
            line_from_validate(&r(
                "duplicate",
                None,
                Some("covered by a shorter domain rule")
            ))
            .status,
            "covered"
        );
        assert_eq!(
            line_from_validate(&r("skipped", None, Some("disabled by a $badfilter rule"))).status,
            "disabled"
        );
        assert_eq!(
            line_from_validate(&r("skipped", None, Some("look-around"))).status,
            "unsupported"
        );
        let bad = line_from_validate(&r("rejected", None, Some("empty domain= value")));
        assert!(is_problem(&bad));
        assert!(!is_problem(&line_from_validate(&r("accepted", None, None))));
    }

    #[test]
    fn editor_counts_rules_and_finds_lines() {
        let t = "! mine\n\n||ads.example^\nexample.com##.x\n  \n";
        assert_eq!(rule_count(t), 2);
        assert_eq!(rule_count(""), 0);
        assert_eq!(digits_only("12a,3\u{663}4"), "1234");
        assert_eq!(digits_only("1234567890123"), "123456789");
        assert_eq!(line_span(t, 1), Some((0, 6)));
        assert_eq!(line_span(t, 3), Some((8, 22)));
        assert_eq!(line_span(t, 99), None);
        // Offsets count UTF-16 units, as the textarea does.
        assert_eq!(line_span("\u{1F600}x\nb", 2), Some((4, 5)));
        assert_eq!(
            editor_status(1, Some(0), false, false),
            "1 rule \u{b7} no changes to save"
        );
        assert_eq!(
            editor_status(1200, Some(2), true, false),
            "1,200 rules \u{b7} 2 need attention \u{b7} unsaved changes"
        );
        assert_eq!(
            editor_status(3, None, true, false),
            "3 rules \u{b7} unsaved changes"
        );
        assert_eq!(
            editor_status(3, None, true, true),
            "3 rules \u{b7} unsaved changes \u{b7} choose an option above to save"
        );
    }

    #[test]
    fn showing_and_waiting_texts() {
        assert_eq!(showing_text(100, 4210), "Showing 100 of 4,210");
        assert_eq!(waiting_text(1), "1 rule is waiting on Trusted");
        assert_eq!(waiting_text(1204), "1,204 rules are waiting on Trusted");
    }

    fn status(origin: &str, err: Option<&str>) -> CatalogueStatus {
        CatalogueStatus {
            url: "https://github.com/metril/argus-lists".into(),
            version: Some("v2026.11.27.4".into()),
            origin: Some(origin.into()),
            fetched_at: None,
            last_checked: None,
            next_check: None,
            last_ok: None,
            last_error: err.map(str::to_string),
        }
    }

    #[test]
    fn strip_texts_for_each_origin_and_the_failure() {
        let s = strip_vm(&status("fetched", None), Some(7200), Some(14400));
        assert!(!s.failed);
        assert_eq!(
            s.plain(),
            "Catalogue: signed argus-lists v2026.11.27.4 \u{b7} checked 2 h ago \u{b7} next in 4 h"
        );
        let s = strip_vm(&status("snapshot", None), None, Some(300));
        assert_eq!(
            s.plain(),
            "Catalogue: built-in copy argus-lists v2026.11.27.4 \u{b7} not checked online yet \u{b7} next in 5 min"
        );
        let s = strip_vm(&status("cache", None), Some(30), None);
        assert_eq!(
            s.plain(),
            "Catalogue: saved copy argus-lists v2026.11.27.4 \u{b7} checked just now"
        );
        let f = strip_vm(
            &status("fetched", Some("signature invalid")),
            Some(10800),
            None,
        );
        assert!(f.failed);
        assert_eq!(
            f.plain(),
            "Last check failed 3 h ago: signature invalid. Still using verified v2026.11.27.4."
        );
        let mut none = status("snapshot", Some("offline."));
        none.version = None;
        assert_eq!(
            strip_vm(&none, None, None).plain(),
            "Last check failed just now: offline. No catalogue has been verified yet."
        );
        assert_eq!(in_text(-5), "now");
        assert_eq!(ago_text(90_000), "1 d ago");
    }

    fn coll(id: &str, enabled: usize, total: usize) -> CollectionResponse {
        CollectionResponse {
            id: id.into(),
            name: if id == "recommended" {
                "Recommended".into()
            } else {
                "Annoyances & social".into()
            },
            description: String::new(),
            warning: None,
            lists: vec![],
            installed: enabled,
            enabled,
            total,
        }
    }

    #[test]
    fn collection_cards_read_from_the_counts() {
        let c = collection_card(&coll("annoyances-social", 2, 6));
        assert_eq!(c.title, "Annoyances & social, formerly Strict (6)");
        assert_eq!(c.on_text, "2 of 6 on");
        assert_eq!(c.turn_on.as_deref(), Some("Turn on remaining 4"));
        assert!(c.can_turn_off && !c.all_on);
        let none = collection_card(&coll("annoyances-social", 0, 6));
        assert_eq!(none.turn_on.as_deref(), Some("Turn on all 6"));
        assert!(!none.can_turn_off);
        let all = collection_card(&coll("recommended", 13, 13));
        assert_eq!(all.title, "Recommended (13)");
        assert!(all.all_on && all.turn_on.is_none() && all.can_turn_off);
        assert_eq!(all.pill, "ok");
    }

    #[test]
    fn preview_lists_changes_and_conflicts() {
        let r = ApplyCollectionResponse {
            dry_run: true,
            add: vec!["a".into(), "b".into()],
            enable: vec!["c".into()],
            trust: vec!["a".into()],
            already: vec!["d".into()],
            conflict: vec![CollectionConflict {
                id: "e".into(),
                reason: "URL differs from the catalogue.".into(),
            }],
        };
        let p = preview_vm(&r, &|i| i.to_uppercase());
        assert_eq!(p.groups.len(), 3);
        assert_eq!(p.groups[0].items, vec!["A", "B"]);
        assert_eq!(p.groups[2].heading, "Will become trusted");
        assert_eq!(p.conflicts, vec!["E: URL differs from the catalogue"]);
        assert!(p.can_apply);
        let only = ApplyCollectionResponse {
            add: vec![],
            enable: vec![],
            trust: vec![],
            ..r.clone()
        };
        assert!(!preview_vm(&only, &|i| i.into()).can_apply);
        let name = |i: &str| i.to_uppercase();
        assert_eq!(
            applied_toast("Recommended (13)", &apply_outcome(&r, &r, &name)),
            "Recommended (13): 2 added, 1 turned on, 1 made trusted, 1 left alone"
        );
    }

    fn resp(
        add: &[&str],
        enable: &[&str],
        trust: &[&str],
        conflict: &[(&str, &str)],
    ) -> ApplyCollectionResponse {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        ApplyCollectionResponse {
            dry_run: false,
            add: v(add),
            enable: v(enable),
            trust: v(trust),
            already: vec![],
            conflict: conflict
                .iter()
                .map(|(id, reason)| CollectionConflict {
                    id: id.to_string(),
                    reason: reason.to_string(),
                })
                .collect(),
        }
    }

    #[test]
    fn a_list_left_alone_is_never_also_listed_as_added() {
        let r = resp(
            &["a", "social"],
            &[],
            &["a"],
            &[(
                "social",
                "A list with this id but another URL is installed; it is left unchanged",
            )],
        );
        let p = preview_vm(&r, &|i| i.to_uppercase());
        assert_eq!(p.groups.len(), 2, "add and trust only");
        assert_eq!(p.groups[0].items, vec!["A"], "SOCIAL is not under Will add");
        assert!(p
            .groups
            .iter()
            .all(|g| !g.items.contains(&"SOCIAL".to_string())));
        assert_eq!(
            p.conflicts,
            vec!["SOCIAL is installed from a different URL"]
        );
        let only_conflict = resp(
            &["social"],
            &[],
            &[],
            &[("social", "another URL is installed")],
        );
        assert!(!preview_vm(&only_conflict, &|i| i.into()).can_apply);
    }

    #[test]
    fn the_apply_result_says_what_the_preview_did_not() {
        let name = |i: &str| i.to_uppercase();
        let shown = resp(&["a"], &["b"], &[], &[]);
        let row = |o: &OutcomeVm, head: &str| {
            o.rows.iter().find(|r| r.head == head).map(|r| {
                r.items
                    .iter()
                    .map(|i| (i.name.clone(), i.extra))
                    .collect::<Vec<_>>()
            })
        };
        // As previewed: plain rows, nothing surprising.
        let same = apply_outcome(&shown, &resp(&["a"], &["b"], &[], &[]), &name);
        assert!(!same.surprised);
        assert_eq!(row(&same, "Added"), Some(vec![("A".into(), false)]));
        assert_eq!(row(&same, "Turned on"), Some(vec![("B".into(), false)]));
        // A new signed release landed in between: more added, a trust grant, a conflict. Each
        // name appears once per row, marked as extra.
        let got = resp(
            &["a", "c"],
            &["b", "d"],
            &["c"],
            &[("e", "another URL is installed")],
        );
        let out = apply_outcome(&shown, &got, &name);
        assert!(out.surprised);
        assert_eq!(
            row(&out, "Added"),
            Some(vec![("A".into(), false), ("C".into(), true)])
        );
        assert_eq!(
            row(&out, "Turned on"),
            Some(vec![("B".into(), false), ("D".into(), true)])
        );
        assert_eq!(out.trusted(), 1, "trust is named on its row");
        assert!(out.rows[0].items[1].trusted);
        assert_eq!(
            row(&out, "Left alone"),
            Some(vec![("E is installed from a different URL".into(), true)]),
            "so are conflicts"
        );
        // A conflict the preview showed is named but is not a surprise.
        let seen = resp(&["a"], &[], &[], &[("e", "another URL is installed")]);
        let out = apply_outcome(&seen, &seen.clone(), &name);
        assert!(!out.surprised);
        assert!(row(&out, "Left alone").is_some());
        assert!(apply_outcome(&shown, &resp(&[], &[], &[], &[]), &name)
            .rows
            .is_empty());
    }

    #[test]
    fn trust_the_preview_did_not_show_is_flagged() {
        let name = |i: &str| i.to_uppercase();
        let shown = resp(&["a"], &[], &[], &[]);
        let same = apply_outcome(&shown, &resp(&["a"], &[], &["a"], &[]), &name);
        assert!(same.surprised, "a is now trusted but the preview said not");
        assert!(same.rows[0].items[0].extra && same.rows[0].items[0].trusted);
        let both = resp(&["a"], &[], &["a"], &[]);
        assert!(!apply_outcome(&both, &both.clone(), &name).surprised);
    }

    #[test]
    fn a_list_repeated_in_the_response_is_named_once() {
        let name = |i: &str| i.to_uppercase();
        let dup = resp(&["x", "x", "y"], &[], &["x", "x"], &[]);
        let out = apply_outcome(&dup, &dup.clone(), &name);
        let added: Vec<_> = out.rows[0].items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(added, ["X", "Y"]);
        assert_eq!(out.trusted(), 1);
    }

    #[test]
    fn toast_and_rows_come_from_one_outcome() {
        // The case from the screenshot: "social" is both added and left alone, and "old" is turned
        // on, not added.
        let name = |i: &str| i.to_uppercase();
        let r = resp(
            &["a", "b", "social"],
            &["old"],
            &["a", "old"],
            &[("social", "another URL is installed")],
        );
        let o = apply_outcome(&r, &r, &name);
        let all: Vec<&str> = o
            .rows
            .iter()
            .flat_map(|r| r.items.iter().map(|i| i.name.as_str()))
            .collect();
        assert_eq!(all.len(), 4, "each list is in exactly one row: {all:?}");
        assert_eq!(
            all.iter().filter(|n| n.starts_with("SOCIAL")).count(),
            1,
            "left alone wins"
        );
        let heads: Vec<_> = o.rows.iter().map(|r| (r.head, r.items.len())).collect();
        assert_eq!(heads, [("Added", 2), ("Turned on", 1), ("Left alone", 1)]);
        assert_eq!(
            applied_toast("Rec", &o),
            "Rec: 2 added, 1 turned on, 2 made trusted, 1 left alone"
        );
        assert_eq!(
            applied_toast("Rec", &apply_outcome(&r, &resp(&[], &[], &[], &[]), &name)),
            "Rec: nothing changed"
        );
    }

    #[test]
    fn the_modal_status_line_does_not_repeat_the_header_pill() {
        let s = strip_vm(&status("fetched", None), Some(7200), Some(10800));
        assert_eq!(s.status_line(), "Checked 2 h ago \u{b7} next in 3 h");
        let f = strip_vm(
            &status("fetched", Some("signature invalid")),
            Some(10800),
            None,
        );
        assert!(f.status_line().starts_with("Last check failed 3 h ago"));
    }
}
