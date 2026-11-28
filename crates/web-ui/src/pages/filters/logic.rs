//! Pure logic of the Filters pages: statuses, texts, filter/query state and card state. Nothing
//! here touches the DOM, so it is covered by plain unit tests.

use std::collections::BTreeMap;

use api_types::{
    ApplyCollectionResponse, CatalogueStatus, CollectionResponse, FilterListResponse as FilterList,
    ListLine, ListReport, RuleLineResult,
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

/// What the build report adds to a row (fetched on demand, absent until then).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RowExtra {
    pub invalid: usize,
    pub needs_trust: usize,
}

impl RowExtra {
    pub fn of(r: &ListReport) -> Self {
        Self {
            invalid: r.conversion_errors + r.rejected + r.ext_invalid,
            needs_trust: r.ext_needs_trust,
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
}

impl CountText {
    #[cfg(test)]
    pub fn plain(&self) -> String {
        let mut s = self.main.clone();
        for x in [&self.invalid, &self.needs_trust].into_iter().flatten() {
            s.push_str(" \u{b7} ");
            s.push_str(x);
        }
        s
    }
}

pub fn count_text(f: &FilterList, extra: RowExtra) -> CountText {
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
        "0 active \u{b7} all rules already in other lists".to_string()
    } else if also > 0 {
        format!(
            "{} active \u{b7} {} also in other lists",
            format_number(active as u64),
            format_number(also as u64)
        )
    } else {
        format!("{} active", format_number(active as u64))
    };
    CountText {
        main,
        invalid: (extra.invalid > 0)
            .then(|| format!("{} invalid", format_number(extra.invalid as u64))),
        needs_trust: (extra.needs_trust > 0)
            .then(|| format!("{} need Trusted", format_number(extra.needs_trust as u64))),
    }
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
            Self::Duplicate => "Duplicate",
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
    /// visible and clickable.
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
            "Also in other lists",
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
            weight: (count as f64).max(total as f64 * 0.012),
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

/// What to do next while looking for a deep-linked line in the pages loaded so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorStep {
    Found(usize),
    FetchMore,
    NotHere,
}

pub fn anchor_step(items: &[ListLine], target: usize, has_more: bool) -> AnchorStep {
    if let Some(i) = items.iter().position(|l| l.line == target) {
        AnchorStep::Found(i)
    } else if has_more && items.last().is_none_or(|l| l.line < target) {
        AnchorStep::FetchMore
    } else {
        AnchorStep::NotHere
    }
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
            q: q.trim().chars().take(256).collect(),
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

/// How a line shows: pill, reason text and, for a duplicate, the list that has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub pill: &'static str,
    pub text: String,
    /// Render "Also in <link>" with this list id.
    pub also_in: Option<String>,
    pub tone: Tone,
}

fn join_reason(head: &str, reason: &str) -> String {
    if reason.is_empty() {
        head.to_string()
    } else {
        format!("{head}: {reason}")
    }
}

/// The words for one line: the pill and the reason, in the page's vocabulary.
pub fn verdict(l: &ListLine, allowlist: bool) -> Verdict {
    let reason = l.reason.as_deref().unwrap_or("").trim().to_string();
    let v = |pill: &'static str, text: String, tone: Tone| Verdict {
        pill,
        text,
        also_in: None,
        tone,
    };
    match l.status.as_str() {
        "network" => v(
            "Applied",
            match (l.ip, allowlist) {
                (true, true) => "Allows this address",
                (true, false) => "Blocks this address",
                (false, true) => "Allows matching requests",
                (false, false) => "Blocks matching requests",
            }
            .into(),
            Tone::None,
        ),
        "cosmetic" => v(
            "Applied",
            "Hides elements on matching pages".into(),
            Tone::None,
        ),
        "extended" => match l.state.as_deref().unwrap_or("enforced") {
            "enforced" => v(
                "Extended",
                match l.kind.as_deref() {
                    Some(k) if !k.is_empty() => format!("Extended rule ({k}), applied"),
                    _ => "Extended rule, applied".into(),
                },
                Tone::None,
            ),
            "needs_trust" => v("Needs Trusted", "Needs Trusted".into(), Tone::Warn),
            "not_enforced" => v(
                "Not enforced",
                if reason.is_empty() {
                    "Not enforced yet".into()
                } else {
                    format!("Not enforced yet: {reason}")
                },
                Tone::Warn,
            ),
            "not_applicable" => v("Ignored", "Not applicable to a proxy".into(), Tone::None),
            "unsupported" => v(
                "Unsupported",
                join_reason("Unsupported", &reason),
                Tone::Warn,
            ),
            "invalid" => v("Invalid", join_reason("Invalid", &reason), Tone::Bad),
            other => v("Extended", other.replace('_', " "), Tone::Warn),
        },
        "duplicate" | "covered" => Verdict {
            pill: "Duplicate",
            text: if l.status == "covered" {
                "Also covered by a shorter rule in another list".into()
            } else {
                "Also in another list".into()
            },
            also_in: l.list.clone().filter(|s| !s.is_empty()),
            tone: Tone::None,
        },
        "disabled" => v(
            "Ignored",
            "Disabled by a $badfilter rule".into(),
            Tone::None,
        ),
        "inactive" => v(
            "Ignored",
            "In a part of the list that is switched off".into(),
            Tone::None,
        ),
        "comment" => v("Comment", String::new(), Tone::None),
        "unsupported" => v(
            "Unsupported",
            join_reason("Unsupported", &reason),
            Tone::Warn,
        ),
        "invalid" => v("Invalid", join_reason("Invalid", &reason), Tone::Bad),
        other => v("Other", other.replace('_', " "), Tone::None),
    }
}

/// `Pill` kind of a verdict's pill word.
pub fn pill_kind(pill: &str) -> &'static str {
    match pill {
        "Applied" => "ok",
        "Extended" | "Duplicate" => "pass",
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
        ip: false,
    };
    match r.outcome.as_str() {
        "translated" | "accepted" => {}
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
    matches!(verdict(l, false).tone, Tone::Warn | Tone::Bad)
}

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

pub fn preview_vm(r: &ApplyCollectionResponse, name_of: &dyn Fn(&str) -> String) -> PreviewVm {
    let names = |ids: &[String]| ids.iter().map(|i| name_of(i)).collect::<Vec<_>>();
    let mut groups = Vec::new();
    for (heading, ids) in [
        ("Will add", &r.add),
        ("Will turn on", &r.enable),
        ("Will become trusted", &r.trust),
    ] {
        if !ids.is_empty() {
            groups.push(PreviewGroup {
                heading,
                items: names(ids),
            });
        }
    }
    PreviewVm {
        can_apply: !r.add.is_empty() || !r.enable.is_empty() || !r.trust.is_empty(),
        conflicts: r
            .conflict
            .iter()
            .map(|c| format!("{}: {}", name_of(&c.id), c.reason.trim_end_matches('.')))
            .collect(),
        groups,
    }
}

/// Toast after applying a collection.
pub fn applied_toast(title: &str, r: &ApplyCollectionResponse) -> String {
    let n = r.add.len() + r.enable.len();
    format!("{title}: {} turned on", count_noun(n, "list", "lists"))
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

/// The editor footer's left side.
pub fn editor_status(rules: usize, problems: Option<usize>, unsaved: bool) -> String {
    let mut s = count_noun(rules, "rule", "rules");
    match problems {
        Some(0) | None => {}
        Some(n) => s.push_str(&format!(" \u{b7} {n} need attention")),
    }
    if unsaved {
        s.push_str(" \u{b7} unsaved changes");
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
        assert_eq!(count_text(&f, RowExtra::default()).plain(), "61,204 active");
        f.rule_count = 3;
        f.duplicate_count = Some(13929);
        assert_eq!(
            count_text(&f, RowExtra::default()).plain(),
            "3 active \u{b7} 13,929 also in other lists"
        );
        f.rule_count = 0;
        f.redundant = true;
        assert_eq!(
            count_text(&f, RowExtra::default()).main,
            "0 active \u{b7} all rules already in other lists"
        );
        let t = count_text(
            &list("b"),
            RowExtra {
                invalid: 24,
                needs_trust: 1,
            },
        );
        assert_eq!(t.invalid.as_deref(), Some("24 invalid"));
        assert_eq!(t.needs_trust.as_deref(), Some("1 need Trusted"));
        assert_eq!(
            t.plain(),
            "61,204 active \u{b7} 24 invalid \u{b7} 1 need Trusted"
        );
        let mut off = list("c");
        off.enabled = false;
        assert_eq!(
            count_text(&off, RowExtra::default()).main,
            "61,204 rules when on"
        );
        off.rule_count = 1;
        assert_eq!(count_text(&off, RowExtra::default()).main, "1 rule when on");
        let mut fresh = list("d");
        fresh.last_updated = None;
        fresh.rule_count = 0;
        assert_eq!(
            count_text(&fresh, RowExtra::default()).main,
            "Not fetched yet"
        );
    }

    #[test]
    fn invalid_counts_conversion_errors_rejections_and_invalid_extended() {
        let r = ListReport {
            conversion_errors: 2,
            rejected: 3,
            ext_invalid: 4,
            ext_needs_trust: 5,
            ..Default::default()
        };
        assert_eq!(
            RowExtra::of(&r),
            RowExtra {
                invalid: 9,
                needs_trust: 5
            }
        );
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
                ("Also in other lists", 15),
                ("Not applied", 4),
                ("Ignored", 7)
            ]
        );
        assert_eq!(bar[1].filter, LineFilter::Duplicate);
        assert_eq!(bar[2].filter, LineFilter::Issues);
        // A zero group is still 1.2% of the bar wide so it stays clickable.
        let mut z = counts();
        z.insert("ignored".into(), 0);
        let b = summary_bar(&z);
        assert!((b[3].weight - 74.0 * 0.012).abs() < 1e-9);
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
            ip: false,
        }
    }

    #[test]
    fn anchor_search_pages_until_the_line_is_found_or_passed() {
        let items = vec![ll(3, "network"), ll(9, "network")];
        assert_eq!(anchor_step(&items, 9, true), AnchorStep::Found(1));
        assert_eq!(anchor_step(&items, 50, true), AnchorStep::FetchMore);
        assert_eq!(anchor_step(&items, 50, false), AnchorStep::NotHere);
        assert_eq!(
            anchor_step(&items, 5, true),
            AnchorStep::NotHere,
            "passed it: hidden by the filter"
        );
        assert_eq!(anchor_step(&[], 5, true), AnchorStep::FetchMore);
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

    #[test]
    fn verdicts_use_the_agreed_vocabulary() {
        let mut l = ll(1, "extended");
        l.state = Some("not_enforced".into());
        l.reason = Some("urlskip is matched but not applied".into());
        let v = verdict(&l, false);
        assert_eq!(v.pill, "Not enforced");
        assert_eq!(
            v.text,
            "Not enforced yet: urlskip is matched but not applied"
        );
        l.state = Some("not_applicable".into());
        assert_eq!(verdict(&l, false).text, "Not applicable to a proxy");
        l.state = Some("needs_trust".into());
        assert_eq!(verdict(&l, false).text, "Needs Trusted");
        l.state = Some("invalid".into());
        l.reason = Some("unterminated :style(".into());
        let v = verdict(&l, false);
        assert_eq!(
            (v.pill, v.text.as_str(), v.tone),
            ("Invalid", "Invalid: unterminated :style(", Tone::Bad)
        );
        let mut d = ll(2, "duplicate");
        d.list = Some("easylist".into());
        let v = verdict(&d, false);
        assert_eq!(
            (v.pill, v.also_in.as_deref()),
            ("Duplicate", Some("easylist"))
        );
        assert_eq!(
            verdict(&ll(3, "disabled"), false).text,
            "Disabled by a $badfilter rule"
        );
        let mut u = ll(4, "unsupported");
        u.reason = Some("look-around".into());
        assert_eq!(verdict(&u, false).text, "Unsupported: look-around");
        assert_eq!(
            verdict(&ll(5, "network"), true).text,
            "Allows matching requests"
        );
        assert_eq!(pill_kind("Invalid"), "failed");
        for banned in ["handed off", "deduped", "skipped", "rejected", "compressed"] {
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
                let t = verdict(&ll(1, s), false).text.to_lowercase();
                assert!(!t.contains(banned), "{s}: {t}");
            }
        }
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
        assert_eq!(line_span(t, 1), Some((0, 6)));
        assert_eq!(line_span(t, 3), Some((8, 22)));
        assert_eq!(line_span(t, 99), None);
        // Offsets count UTF-16 units, as the textarea does.
        assert_eq!(line_span("\u{1F600}x\nb", 2), Some((4, 5)));
        assert_eq!(editor_status(1, Some(0), false), "1 rule");
        assert_eq!(
            editor_status(1200, Some(2), true),
            "1,200 rules \u{b7} 2 need attention \u{b7} unsaved changes"
        );
        assert_eq!(
            editor_status(3, None, true),
            "3 rules \u{b7} unsaved changes"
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
        assert_eq!(
            applied_toast("Recommended (13)", &r),
            "Recommended (13): 3 lists turned on"
        );
    }
}
