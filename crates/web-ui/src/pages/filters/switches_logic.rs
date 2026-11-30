//! Site switches: what needs no browser. Row order and grouping, the hint under the host field,
//! the plan for an edit, filtering, and the words for each state.

use api_types::{SiteSwitches, SwitchEntry, SwitchKind, SwitchState};

/// The switches in uBlock Origin's order, as the server lists them.
pub const KINDS: [SwitchKind; 6] = [
    SwitchKind::NoPopups,
    SwitchKind::NoCosmeticFiltering,
    SwitchKind::NoRemoteFonts,
    SwitchKind::NoLargeMedia,
    SwitchKind::NoCspReports,
    SwitchKind::NoScripting,
];

/// uBlock Origin's name of a switch (what the API takes in its path).
pub fn name(k: SwitchKind) -> &'static str {
    crate::api::switches::kind_name(k)
}

/// What a switch does when it is on, in a few words.
pub fn describe(k: SwitchKind) -> &'static str {
    match k {
        SwitchKind::NoPopups => "Close pop-ups the site opens",
        SwitchKind::NoCosmeticFiltering => "Hide nothing on the page",
        SwitchKind::NoRemoteFonts => "Block fonts from other sites",
        SwitchKind::NoLargeMedia => "Hold back large images and media",
        SwitchKind::NoCspReports => "Block CSP violation reports",
        SwitchKind::NoScripting => "Run no script on the page",
    }
}

fn order(k: SwitchKind) -> usize {
    KINDS.iter().position(|x| *x == k).unwrap_or(KINDS.len())
}

/// `*` first, then by host, then in the switches' own order.
pub fn sort_rows(rows: &mut [SwitchEntry]) {
    rows.sort_by(|a, b| {
        (a.host != "*", &a.host, order(a.switch)).cmp(&(b.host != "*", &b.host, order(b.switch)))
    });
}

/// Rows of one host, in order. `rows` must be sorted ([`sort_rows`]).
pub fn host_groups(rows: &[SwitchEntry]) -> Vec<(String, Vec<SwitchEntry>)> {
    let mut out: Vec<(String, Vec<SwitchEntry>)> = Vec::new();
    for r in rows {
        match out.last_mut() {
            Some((h, v)) if *h == r.host => v.push(r.clone()),
            _ => out.push((r.host.clone(), vec![r.clone()])),
        }
    }
    out
}

/// Does `row` match the filter text? Every word must appear in the host, the switch name or its
/// label, or in `on` / `off`; case does not matter. Empty text matches everything.
pub fn matches(row: &SwitchEntry, q: &str) -> bool {
    let hay = format!(
        "{} {} {} {}",
        row.host,
        name(row.switch),
        describe(row.switch),
        if row.on { "on" } else { "off" }
    )
    .to_lowercase();
    q.split_whitespace()
        .all(|w| hay.contains(&w.to_lowercase()))
}

/// The host as the server will store it, as far as the browser can tell: trimmed, lowercase,
/// no trailing dot. (The server also converts IDNs to punycode and refuses what is not a host.)
pub fn normalize(host: &str) -> String {
    let h = host.trim().to_lowercase();
    if h == "*" {
        return h;
    }
    h.strip_suffix('.').unwrap_or(&h).to_string()
}

/// What the host field says about what is typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hint {
    Empty,
    /// `*`: every site.
    Everywhere,
    /// An IPv4 address, or a leading part of one.
    Address(String),
    Prefix(String),
    /// A host name; also covers its subdomains.
    Host(String),
    /// Not ASCII: the server converts it.
    Idn,
    /// Cannot be a host; the message says why.
    Bad(&'static str),
}

/// Is `s` an IPv4 address or its leading numbers (`1.2.3.4`, `1.2`, `10`)?
fn ipv4_parts(s: &str) -> Option<usize> {
    let parts: Vec<&str> = s.split('.').collect();
    let ok = (1..=4).contains(&parts.len())
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        });
    ok.then_some(parts.len())
}

pub fn host_hint(input: &str) -> Hint {
    let h = normalize(input);
    if h.is_empty() {
        return Hint::Empty;
    }
    if h == "*" {
        return Hint::Everywhere;
    }
    if h.chars().any(|c| c.is_whitespace()) {
        return Hint::Bad("A host name has no spaces.");
    }
    if h.contains("://") || h.contains('/') {
        return Hint::Bad("Type only the host name, without http:// or a path.");
    }
    if h.contains('@') || h.contains('[') || h.contains(':') {
        return Hint::Bad("Type only the host name, without a port or a user name.");
    }
    if h.contains("..") || h.starts_with('.') {
        return Hint::Bad("A host name has no empty parts.");
    }
    if h.len() > 253 {
        return Hint::Bad("A host name is at most 253 characters.");
    }
    if h.chars().next().is_some_and(|c| c.is_ascii_digit())
        && h.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return match ipv4_parts(&h) {
            Some(4) => Hint::Address(h),
            Some(_) => Hint::Prefix(h),
            None => Hint::Bad("That is not an IPv4 address."),
        };
    }
    if !h.is_ascii() {
        return Hint::Idn;
    }
    Hint::Host(h)
}

impl Hint {
    /// The line under the field; `None` when there is nothing to say.
    pub fn text(&self) -> Option<String> {
        match self {
            Hint::Empty => None,
            Hint::Everywhere => Some("Every site, unless a site says otherwise.".into()),
            Hint::Address(a) => Some(format!("The address {a}.")),
            Hint::Prefix(p) => Some(format!("Every address starting with {p}.")),
            Hint::Host(h) => Some(format!("{h} and every site under it.")),
            Hint::Idn => Some("Stored in its ASCII (punycode) form.".into()),
            Hint::Bad(m) => Some((*m).to_string()),
        }
    }

    pub fn is_bad(&self) -> bool {
        matches!(self, Hint::Bad(_))
    }

    /// Can the form be sent?
    pub fn can_save(&self) -> bool {
        !matches!(self, Hint::Empty | Hint::Bad(_))
    }
}

/// One request of an edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Put {
        host: String,
        switch: SwitchKind,
        on: bool,
    },
    Delete {
        host: String,
        switch: SwitchKind,
    },
}

/// The requests that turn the entry `old` (none for a new one) into `host` / `switch` / `on`.
/// The same host and switch is one PUT. A changed host or switch PUTs the new entry first and only
/// then deletes the old one, so a failure never loses the rule.
pub fn plan_edit(
    old: Option<(&str, SwitchKind)>,
    host: &str,
    switch: SwitchKind,
    on: bool,
) -> Vec<Step> {
    let host = normalize(host);
    let mut steps = vec![Step::Put {
        host: host.clone(),
        switch,
        on,
    }];
    if let Some((oh, ok)) = old {
        let oh = normalize(oh);
        if oh != host || ok != switch {
            steps.push(Step::Delete {
                host: oh,
                switch: ok,
            });
        }
    }
    steps
}

/// Where an action started: the profile selected and the page's load sequence. Every request of
/// the action goes to `profile`, and its result may touch the rows only while the page still shows
/// that profile's load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub profile: String,
    pub seq: u32,
}

impl Origin {
    pub fn new(profile: impl Into<String>, seq: u32) -> Self {
        Self {
            profile: profile.into(),
            seq,
        }
    }

    /// Is the page still on the profile and load this action started on?
    pub fn holds(&self, profile: &str, seq: u32) -> bool {
        self.profile == profile && self.seq == seq
    }
}

/// The requests of an edit, all aimed at the profile the edit started on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub origin: Origin,
    pub steps: Vec<Step>,
}

/// [`plan_edit`] pinned to `origin`.
pub fn plan_in(
    origin: Origin,
    old: Option<(&str, SwitchKind)>,
    host: &str,
    switch: SwitchKind,
    on: bool,
) -> Plan {
    Plan {
        origin,
        steps: plan_edit(old, host, switch, on),
    }
}

/// Apply what an action finished to the rows, unless the page moved on (another profile or a newer
/// load): then the result belongs to rows that are gone. Returns whether the rows changed.
pub fn apply_if_current(
    rows: &mut Vec<SwitchEntry>,
    origin: &Origin,
    now_profile: &str,
    now_seq: u32,
    done: &[Step],
) -> bool {
    if !origin.holds(now_profile, now_seq) {
        return false;
    }
    apply_steps(rows, done);
    true
}

/// Does saving `host` / `switch` replace a different entry that exists already?
pub fn replaces(
    rows: &[SwitchEntry],
    old: Option<(&str, SwitchKind)>,
    host: &str,
    switch: SwitchKind,
) -> bool {
    let host = normalize(host);
    let is_old = old.is_some_and(|(h, k)| normalize(h) == host && k == switch);
    !is_old && rows.iter().any(|r| r.host == host && r.switch == switch)
}

/// Apply a finished edit to the rows without asking the server again.
pub fn apply_steps(rows: &mut Vec<SwitchEntry>, steps: &[Step]) {
    for s in steps {
        match s {
            Step::Put { host, switch, on } => {
                match rows
                    .iter_mut()
                    .find(|r| &r.host == host && r.switch == *switch)
                {
                    Some(r) => r.on = *on,
                    None => rows.push(SwitchEntry {
                        host: host.clone(),
                        switch: *switch,
                        on: *on,
                    }),
                }
            }
            Step::Delete { host, switch } => {
                rows.retain(|r| !(&r.host == host && r.switch == *switch))
            }
        }
    }
    sort_rows(rows);
}

pub fn state_text(on: bool) -> &'static str {
    if on {
        "On"
    } else {
        "Off"
    }
}

/// The note of the threshold card.
pub const LARGE_MEDIA_NOTE: &str = "Images and media at or above this size (KiB) are held back where no-large-media is on. 0 holds back all of them.";

/// Shown when there is nothing to list.
pub const EMPTY: &str = "No switches yet. Sites follow your filters.";

/// "3 switches on 2 sites" for the footer of the table.
pub fn summary(rows: &[SwitchEntry]) -> String {
    let sites = host_groups(rows).len();
    format!(
        "{} on {}",
        crate::pages::filters::logic::count_noun(rows.len(), "switch", "switches"),
        crate::pages::filters::logic::count_noun(sites, "site", "sites")
    )
}

/// What the server said when the profile could hold no more sites.
pub fn too_large_text(max_sites: u32) -> String {
    format!(
        "This profile holds switches for {max_sites} sites already, the most it can. Remove a site's switches first."
    )
}

/// The text of a failed write: the server's own for a refused host, the limit for a full table.
pub fn error_text(code: Option<&str>, text: &str, max_sites: u32) -> String {
    match code {
        Some("too_large") => too_large_text(max_sites),
        _ => text.to_string(),
    }
}

/// Where one switch's state comes from, for the site check.
pub fn source_text(s: &SwitchState) -> String {
    match (s.explicit, s.source.as_deref()) {
        (Some(_), _) => "set for this site".to_string(),
        (None, Some("*")) => "from all sites".to_string(),
        (None, Some(h)) => format!("from {h}"),
        (None, None) => "not set".to_string(),
    }
}

/// The rows of the site check, in the switches' order: what each says and why.
pub fn check_rows(site: &SiteSwitches) -> Vec<(SwitchKind, bool, String, Option<String>)> {
    let mut v: Vec<&SwitchState> = site.switches.iter().collect();
    v.sort_by_key(|s| order(s.switch));
    v.into_iter()
        .map(|s| (s.switch, s.on, source_text(s), s.inert.clone()))
        .collect()
}

/// Parse the large-media threshold (KiB): whole numbers from 0 to 1,048,576.
pub fn parse_kib(s: &str) -> Result<u32, &'static str> {
    let t = s.trim();
    let n: u64 = t.parse().map_err(|_| "Type a whole number of KiB.")?;
    if n > 1 << 20 {
        return Err("At most 1,048,576 KiB (1 GiB).");
    }
    Ok(n as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use SwitchKind::*;

    fn e(host: &str, switch: SwitchKind, on: bool) -> SwitchEntry {
        SwitchEntry {
            host: host.into(),
            switch,
            on,
        }
    }

    #[test]
    fn plan_carries_the_start_profile_for_every_step() {
        let o = Origin::new("A", 3);
        let p = plan_in(
            o.clone(),
            Some(("a.test", NoPopups)),
            "b.test",
            NoPopups,
            true,
        );
        assert_eq!(p.origin, o);
        assert_eq!(p.steps.len(), 2);
        assert_eq!(p.origin.profile, "A");
    }

    #[test]
    fn stale_result_is_dropped() {
        let o = Origin::new("A", 3);
        let done = [Step::Put {
            host: "a.test".into(),
            switch: NoPopups,
            on: true,
        }];
        let mut rows = vec![e("x.test", NoScripting, true)];
        // Profile switched to B (and B loaded: seq 4).
        assert!(!apply_if_current(&mut rows, &o, "B", 4, &done));
        // Same profile reloaded meanwhile.
        assert!(!apply_if_current(&mut rows, &o, "A", 4, &done));
        // Back on A but a different load.
        assert!(!apply_if_current(&mut rows, &o, "B", 3, &done));
        assert_eq!(rows, vec![e("x.test", NoScripting, true)]);
        assert!(apply_if_current(&mut rows, &o, "A", 3, &done));
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn rows_sort_star_first_then_host_then_switch_order() {
        let mut v = vec![
            e("b.test", NoScripting, true),
            e("a.test", NoRemoteFonts, true),
            e("*", NoScripting, false),
            e("b.test", NoPopups, false),
            e("*", NoPopups, true),
            e("192.168", NoCosmeticFiltering, true),
        ];
        sort_rows(&mut v);
        let got: Vec<(&str, &str)> = v
            .iter()
            .map(|r| (r.host.as_str(), name(r.switch)))
            .collect();
        assert_eq!(
            got,
            [
                ("*", "no-popups"),
                ("*", "no-scripting"),
                ("192.168", "no-cosmetic-filtering"),
                ("a.test", "no-remote-fonts"),
                ("b.test", "no-popups"),
                ("b.test", "no-scripting"),
            ]
        );
        let g = host_groups(&v);
        assert_eq!(
            g.iter()
                .map(|(h, r)| (h.as_str(), r.len()))
                .collect::<Vec<_>>(),
            [("*", 2), ("192.168", 1), ("a.test", 1), ("b.test", 2)]
        );
        assert!(host_groups(&[]).is_empty());
    }

    #[test]
    fn filter_matches_every_word_in_host_switch_label_or_state() {
        let r = e("Ads.Example.com", NoScripting, true);
        assert!(matches(&r, ""));
        assert!(matches(&r, "example"));
        assert!(matches(&r, "ADS scripting"));
        assert!(matches(&r, "no-scripting on"));
        assert!(matches(&r, "run no script"));
        assert!(!matches(&r, "example popups"));
        assert!(!matches(&r, "off"));
        assert!(matches(&e("x.test", NoPopups, false), "off"));
    }

    #[test]
    fn host_hint_covers_star_ipv4_prefixes_idn_and_junk() {
        assert_eq!(host_hint("  "), Hint::Empty);
        assert_eq!(host_hint("*"), Hint::Everywhere);
        assert_eq!(
            host_hint(" Example.COM. "),
            Hint::Host("example.com".into())
        );
        assert_eq!(host_hint("1.2.3.4"), Hint::Address("1.2.3.4".into()));
        assert_eq!(host_hint("192.168"), Hint::Prefix("192.168".into()));
        assert_eq!(host_hint("10"), Hint::Prefix("10".into()));
        assert!(host_hint("256.1").is_bad());
        assert!(host_hint("1.2.3.4.5").is_bad());
        assert!(host_hint("1..2").is_bad());
        // punycode passes through as a host; the unicode form is converted by the server
        assert_eq!(
            host_hint("xn--bcher-kva.example"),
            Hint::Host("xn--bcher-kva.example".into())
        );
        assert_eq!(host_hint("bücher.example"), Hint::Idn);
        for bad in [
            "http://a.test",
            "a.test/x",
            "a.test:8080",
            "u@a.test",
            "[::1]",
            "a b.test",
            ".a.test",
            "a..test",
        ] {
            assert!(host_hint(bad).is_bad(), "{bad}");
        }
        assert!(host_hint(&"a".repeat(254)).is_bad());
        assert!(host_hint("*").can_save() && host_hint("a.test").can_save());
        assert!(!host_hint("").can_save() && !host_hint("a/b").can_save());
        assert_eq!(
            host_hint("a.test").text().as_deref(),
            Some("a.test and every site under it.")
        );
        assert_eq!(host_hint("").text(), None);
    }

    #[test]
    fn an_edit_is_one_put_when_the_key_is_kept_and_put_then_delete_when_it_changes() {
        let put = |h: &str, k, on| Step::Put {
            host: h.into(),
            switch: k,
            on,
        };
        // new entry
        assert_eq!(
            plan_edit(None, "A.test", NoPopups, true),
            [put("a.test", NoPopups, true)]
        );
        // the state only (the host typed with other case or a trailing dot is the same key)
        assert_eq!(
            plan_edit(Some(("a.test", NoPopups)), "A.TEST.", NoPopups, false),
            [put("a.test", NoPopups, false)]
        );
        // another host: PUT first, DELETE after
        assert_eq!(
            plan_edit(Some(("a.test", NoPopups)), "b.test", NoPopups, true),
            [
                put("b.test", NoPopups, true),
                Step::Delete {
                    host: "a.test".into(),
                    switch: NoPopups
                }
            ]
        );
        // another switch on the same host
        assert_eq!(
            plan_edit(Some(("a.test", NoPopups)), "a.test", NoScripting, true),
            [
                put("a.test", NoScripting, true),
                Step::Delete {
                    host: "a.test".into(),
                    switch: NoPopups
                }
            ]
        );
    }

    #[test]
    fn replacing_another_entry_is_noticed_and_an_edit_applies_to_the_rows() {
        let mut rows = vec![e("a.test", NoPopups, true), e("b.test", NoPopups, false)];
        assert!(!replaces(&rows, None, "c.test", NoPopups));
        assert!(replaces(&rows, None, "A.test", NoPopups));
        assert!(!replaces(
            &rows,
            Some(("a.test", NoPopups)),
            "a.test",
            NoPopups
        ));
        assert!(replaces(
            &rows,
            Some(("a.test", NoPopups)),
            "b.test",
            NoPopups
        ));
        let steps = plan_edit(Some(("a.test", NoPopups)), "b.test", NoPopups, true);
        apply_steps(&mut rows, &steps);
        assert_eq!(rows, [e("b.test", NoPopups, true)]);
        apply_steps(&mut rows, &plan_edit(None, "*", NoScripting, true));
        assert_eq!(rows[0], e("*", NoScripting, true));
        assert_eq!(summary(&rows), "2 switches on 2 sites");
    }

    #[test]
    fn site_check_says_where_each_state_comes_from() {
        let st = |switch, on, explicit, source: Option<&str>, inert: Option<&str>| SwitchState {
            switch,
            on,
            explicit,
            source: source.map(str::to_string),
            inert: inert.map(str::to_string),
        };
        let site = SiteSwitches {
            site: "www.a.test".into(),
            switches: vec![
                st(NoScripting, true, None, Some("a.test"), None),
                st(
                    NoPopups,
                    true,
                    None,
                    Some("*"),
                    Some("Close pop-ups is off"),
                ),
                st(NoRemoteFonts, false, Some(false), Some("www.a.test"), None),
                st(NoCspReports, false, None, None, None),
            ],
        };
        let rows = check_rows(&site);
        assert_eq!(
            rows.iter()
                .map(|r| (name(r.0), r.1, r.2.as_str()))
                .collect::<Vec<_>>(),
            [
                ("no-popups", true, "from all sites"),
                ("no-remote-fonts", false, "set for this site"),
                ("no-csp-reports", false, "not set"),
                ("no-scripting", true, "from a.test"),
            ]
        );
        assert_eq!(rows[0].3.as_deref(), Some("Close pop-ups is off"));
        // no-large-media is shown by its uBO name and what it does, with no "not enforced" note
        assert_eq!(name(NoLargeMedia), "no-large-media");
        assert_eq!(describe(NoLargeMedia), "Hold back large images and media");
        let note = LARGE_MEDIA_NOTE.to_lowercase();
        assert!(!note.contains("not enforced") && !note.contains("stored"));
        assert!(
            note.contains("no-large-media")
                && note.contains("kib")
                && note.contains("0 holds back all")
        );
    }

    #[test]
    fn errors_and_thresholds() {
        assert!(error_text(Some("too_large"), "at most 4096 sites", 4096).contains("4096 sites"));
        assert_eq!(
            error_text(Some("validation_error"), "host is empty", 4096),
            "host is empty"
        );
        assert_eq!(parse_kib(" 50 "), Ok(50));
        assert_eq!(parse_kib("0"), Ok(0));
        assert_eq!(parse_kib("1048576"), Ok(1_048_576));
        assert!(parse_kib("1048577").is_err());
        assert!(parse_kib("-1").is_err());
        assert!(parse_kib("5.5").is_err());
        assert!(parse_kib("").is_err());
        assert_eq!(EMPTY, "No switches yet. Sites follow your filters.");
        assert_eq!(state_text(true), "On");
        assert_eq!(KINDS.len(), 6);
    }
}
