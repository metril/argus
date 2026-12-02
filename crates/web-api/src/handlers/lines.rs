//! `GET /lists/{id}/lines`: every source line of a list and what the build makes of it.

use std::sync::Arc;

use api_types::{ListLine, ListLinesPage};
use axum::{extract::State, Json};
use filter_engine::inspect::{matches_any, Classified, ExtState, Filter, Kind, Record, Stage};
use serde::Deserialize;
use utoipa::IntoParams;

use super::paging::ci_contains;
use crate::auth::profile::{ProfileParam, ProfileQuery};
use crate::error::{ApiError, ApiPath, ApiQuery, ApiResult};
use crate::state::{blocking, AppState};
use list_service::inspect::Scope;

#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LinesQuery {
    /// Comma-separated statuses to keep: `comment`, `inactive`, `network`, `cosmetic`,
    /// `extended`, `duplicate`, `covered`, `unsupported`, `invalid`, an extended-rule state
    /// (`enforced`, `needs_trust`, `not_enforced`, `not_applicable`), or the groups `issues`
    /// (unsupported, invalid, needs_trust, not_enforced), `applied` (network, cosmetic, enforced)
    /// and `ignored` (inactive, not_applicable). Default: all.
    pub status: Option<String>,
    /// Case-insensitive substring of the rule text.
    pub q: Option<String>,
    /// `next_cursor` or `prev_cursor` of a previous page.
    pub cursor: Option<String>,
    /// Start at the first record at or after this source line (1-based) that matches `status`
    /// and `q`. Excludes `cursor` and `offset`.
    pub from_line: Option<u32>,
    /// Start at this position (0-based) among the matching records. Excludes `cursor` and
    /// `from_line`.
    pub offset: Option<usize>,
    /// Page size, 1..=500 (default 100).
    pub limit: Option<u32>,
}

/// Where a page starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seek {
    First,
    /// Records after this record index.
    After(usize),
    /// The page that ends just before this record index.
    Before(usize),
    /// First match at or after this source line.
    FromLine(u32),
    /// This position among the matches.
    Offset(usize),
}

fn encode_cursor(generation: u64, digest: &str, seq: usize, back: bool) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!(
        "{generation}:{}:{seq}{}",
        digest.get(..16).unwrap_or(digest),
        if back { ":p" } else { "" }
    ))
}

fn decode_cursor(c: &str) -> ApiResult<(u64, String, Seek)> {
    use base64::Engine;
    let bad = || ApiError::ValidationError("invalid cursor".into());
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(c)
        .map_err(|_| bad())?;
    let s = String::from_utf8(raw).map_err(|_| bad())?;
    let mut it = s.splitn(4, ':');
    let (g, d, i, dir) = (it.next(), it.next(), it.next(), it.next());
    let seek = |i: usize| match dir {
        Some("p") => Ok(Seek::Before(i)),
        None => Ok(Seek::After(i)),
        Some(_) => Err(bad()),
    };
    match (g, d, i) {
        (Some(g), Some(d), Some(i)) => Ok((
            g.parse().map_err(|_| bad())?,
            d.to_string(),
            seek(i.parse().map_err(|_| bad())?)?,
        )),
        _ => Err(bad()),
    }
}

/// The records a page holds, found over `n` records of which `matches(i)` are wanted.
#[derive(Debug, PartialEq, Eq)]
struct Selection {
    /// Matching records in all.
    total: usize,
    /// Position of the first picked record among the matches.
    offset: usize,
    picked: Vec<usize>,
}

/// Pick up to `limit` matching records from `seek`. `line_of(i)` is record `i`'s source line.
fn select(
    n: usize,
    matches: impl Fn(usize) -> bool,
    line_of: impl Fn(usize) -> u32,
    seek: Seek,
    limit: usize,
) -> Selection {
    let (mut total, mut before) = (0usize, 0usize);
    for i in 0..n {
        if !matches(i) {
            continue;
        }
        total += 1;
        let is_before = match seek {
            Seek::First | Seek::Offset(_) => false,
            Seek::After(a) => i <= a,
            Seek::Before(b) => i < b,
            Seek::FromLine(f) => line_of(i) < f,
        };
        before += usize::from(is_before);
    }
    let start = match seek {
        Seek::First => 0,
        Seek::After(_) | Seek::FromLine(_) => before,
        Seek::Before(_) => before.saturating_sub(limit),
        Seek::Offset(o) => o.min(total),
    };
    // A page before a record ends where that record's position begins.
    let end = match seek {
        Seek::Before(_) => before,
        _ => start + limit,
    };
    let mut picked = Vec::with_capacity(limit);
    let mut pos = 0usize;
    for i in 0..n {
        if pos >= end {
            break;
        }
        if matches(i) {
            if pos >= start {
                picked.push(i);
            }
            pos += 1;
        }
    }
    Selection {
        total,
        offset: start,
        picked,
    }
}

fn parse_filters(status: Option<&str>) -> ApiResult<Vec<Filter>> {
    let mut out = Vec::new();
    for name in status
        .unwrap_or("")
        .split(',')
        .filter(|n| !n.trim().is_empty())
    {
        match Filter::parse(name) {
            Some(f) => out.extend(f),
            None => {
                return Err(ApiError::ValidationError(format!(
                    "unknown status '{}' (one of {}, or issues, applied, ignored)",
                    name.trim(),
                    Filter::all()
                        .iter()
                        .map(|f| f.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )))
            }
        }
    }
    Ok(out)
}

/// The API's name for a list id (the custom rules are stored under an internal id).
fn display_id(id: &str) -> &str {
    if id == list_service::CUSTOM_REPORT_ID {
        filter_engine::origins::CUSTOM_API_ID
    } else {
        id
    }
}

fn status_of(r: &Record) -> &'static str {
    match r.kind {
        Kind::Comment => "comment",
        Kind::Inactive => "inactive",
        Kind::Network => "network",
        Kind::Cosmetic => "cosmetic",
        Kind::Extended => "extended",
        Kind::Duplicate => "duplicate",
        Kind::Covered => "covered",
        Kind::Disabled => "disabled",
        Kind::Unsupported => "unsupported",
        Kind::Invalid => "invalid",
    }
}

/// What the live extension bridge and the `close_popups` setting change about the pop-up rules:
/// they act only through the browser extension, so the index's `enforced` is not the whole story.
#[derive(Clone, Copy)]
struct PopState {
    /// An extension session is connected.
    extension: bool,
    /// `proxy.close_popups`.
    close: bool,
}

impl PopState {
    fn of(state: &AppState) -> Self {
        Self {
            extension: state.ext.get().is_some_and(|e| e.session_count() > 0),
            close: state.proxy_state.config.read().proxy.close_popups,
        }
    }

    /// The state to report for an `enforced` rule of `kind`, when it is not simply active:
    /// `$popunder` rules do nothing with the setting off, and neither kind does anything without
    /// a connected extension (a `$popup` rule still blocks the document itself, not the tab).
    fn state_for(self, kind: Option<&str>) -> Option<&'static str> {
        match kind {
            Some("popunder") if !self.close => Some("turned_off"),
            Some("popup" | "popunder") if !self.extension => Some("needs_extension"),
            _ => None,
        }
    }
}

fn line_of(c: &Classified, r: &Record, pop: PopState) -> ListLine {
    let other = matches!(r.kind, Kind::Duplicate | Kind::Covered)
        .then(|| c.list_name(r.other).map(|n| display_id(n).to_string()))
        .flatten();
    ListLine {
        line: r.line as usize,
        status: status_of(r).into(),
        rule: c.rule(r).trim().to_string(),
        kind: r.ext_kind.map(|k| k.as_str().to_string()),
        state: r.ext_state().map(|s: ExtState| {
            let kind = r.ext_kind.map(|k| k.as_str());
            match pop.state_for(kind) {
                Some(p) if s == ExtState::ENFORCED => p.to_string(),
                _ => s.as_str().to_string(),
            }
        }),
        reason: match r.kind {
            Kind::Disabled => Some("disabled by a $badfilter rule".to_string()),
            _ => c.reason(r).map(str::to_string),
        },
        stage: (r.kind == Kind::Invalid).then(|| {
            match r.stage {
                Stage::Conversion => "conversion",
                Stage::Compile => "compile",
            }
            .to_string()
        }),
        list: other,
        of_line: (r.kind == Kind::Duplicate && r.dup_of > 0).then_some(r.dup_of as usize),
        ip: r.ip,
        variant: (r.variant != 0).then(|| filter_engine::variant::describe(r.variant)),
    }
}

fn counts_of(c: &Classified) -> std::collections::BTreeMap<String, usize> {
    let mut m: std::collections::BTreeMap<String, usize> = Filter::all()
        .into_iter()
        .map(|f| (f.as_str().to_string(), c.count(f)))
        .collect();
    m.insert("all".into(), c.records.len());
    m.insert("issues".into(), c.group_counts[0]);
    m.insert("applied".into(), c.group_counts[1]);
    m.insert("ignored".into(), c.group_counts[2]);
    m
}

/// Longest accepted `q`.
const MAX_Q: usize = 256;

/// Where the lines come from.
enum Target {
    List(String),
    Custom,
}

async fn lines_for(
    state: Arc<AppState>,
    profile: ProfileParam,
    target: Target,
    q: LinesQuery,
) -> ApiResult<Json<ListLinesPage>> {
    let filters = parse_filters(q.status.as_deref())?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500) as usize;
    let needle = q.q.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    if needle.chars().count() > MAX_Q {
        return Err(ApiError::ValidationError(format!(
            "q is longer than {MAX_Q} characters"
        )));
    }
    // The profile's list set (the default profile uses the global engine).
    let record = if profile.id == 0 {
        None
    } else {
        let st = state.clone();
        let id = profile.id;
        blocking(move || Ok(st.profiles.get(id)?)).await?
    };
    let scope = match &record {
        Some(r) => Scope::Profile(r.lists.clone()),
        None => Scope::Global,
    };
    let internal_err = |e: list_service::Error| ApiError::Internal(e.to_string());
    let classified = match &target {
        Target::List(id) => {
            if !state.filter_store.exists(id)? {
                return Err(ApiError::NotFound(format!("Filter list '{id}' not found")));
            }
            state
                .list_service
                .classified(id, &scope)
                .await
                .map_err(internal_err)?
        }
        // A profile's own rules are its overlay; the default profile's are the custom rules.
        Target::Custom => match &record {
            Some(r) if r.rules.trim().is_empty() => None,
            Some(r) => Some(
                state
                    .list_service
                    .classified_rules(r.rules.clone())
                    .await
                    .map_err(internal_err)?,
            ),
            None => state
                .list_service
                .classified(list_service::CUSTOM_REPORT_ID, &Scope::Global)
                .await
                .map_err(internal_err)?,
        },
    };
    let Some((c, generation)) = classified else {
        if matches!(target, Target::Custom) {
            return Ok(Json(ListLinesPage {
                items: Vec::new(),
                total: 0,
                limit: limit as u32,
                has_more: false,
                next_cursor: None,
                prev_cursor: None,
                offset: 0,
                counts: Default::default(),
                format: "abp".into(),
                in_build: false,
                total_lines: 0,
            }));
        }
        return Err(ApiError::NotFound(
            "The list has no downloaded text yet".into(),
        ));
    };
    let seeks = [
        q.cursor.as_deref().is_some_and(|c| !c.is_empty()),
        q.from_line.is_some(),
        q.offset.is_some(),
    ];
    if seeks.iter().filter(|b| **b).count() > 1 {
        return Err(ApiError::ValidationError(
            "use only one of cursor, from_line and offset".into(),
        ));
    }
    let seek = match (
        q.cursor.as_deref().filter(|c| !c.is_empty()),
        q.from_line,
        q.offset,
    ) {
        (Some(cur), _, _) => {
            let (g, d, seek) = decode_cursor(cur)?;
            if g != generation || !c.digest.starts_with(&d) {
                return Err(ApiError::conflict(
                    "lines_changed",
                    "The list or the build changed since this cursor was issued; restart from the first page",
                ));
            }
            seek
        }
        (None, Some(0), _) => {
            return Err(ApiError::ValidationError(
                "from_line is 1-based (at least 1)".into(),
            ))
        }
        (None, Some(f), _) => Seek::FromLine(f),
        (None, None, Some(o)) => Seek::Offset(o),
        _ => Seek::First,
    };
    // The scan over a very large list runs off the async threads.
    let cc = c.clone();
    let sel = blocking(move || {
        let c = &*cc;
        Ok(select(
            c.records.len(),
            |i| {
                let r = &c.records[i];
                matches_any(&filters, r) && (needle.is_empty() || ci_contains(c.rule(r), &needle))
            },
            |i| c.records[i].line,
            seek,
            limit,
        ))
    })
    .await?;
    let Selection {
        total,
        offset,
        picked,
    } = sel;
    let next_cursor = (offset + picked.len() < total)
        .then(|| {
            picked
                .last()
                .map(|&i| encode_cursor(generation, &c.digest, i, false))
        })
        .flatten();
    // Past the last record (an offset or a line beyond the end): the page before is the tail.
    let prev_cursor = (offset > 0).then(|| {
        let at = picked.first().copied().unwrap_or(c.records.len());
        encode_cursor(generation, &c.digest, at, true)
    });
    let pop = PopState::of(&state);
    Ok(Json(ListLinesPage {
        items: picked
            .iter()
            .map(|&i| line_of(&c, &c.records[i], pop))
            .collect(),
        total,
        limit: limit as u32,
        has_more: next_cursor.is_some(),
        next_cursor,
        prev_cursor,
        offset,
        counts: counts_of(&c),
        format: c.format.as_str().into(),
        in_build: c.in_build,
        total_lines: c.counts.lines,
    }))
}

/// Every line of a list's source text with the build's verdict: the rule's status (comment,
/// inactive, network, cosmetic, extended, duplicate, covered, disabled, unsupported, invalid),
/// true source line numbers, and counts per status for the whole list. The custom rules are
/// `GET /rules/custom/lines` (they need `rules:read`).
///
/// `profile` judges the list against that profile's engine and list set (default: the global
/// engine). A list that is disabled, not in the profile, or changed since the last build is
/// judged on its own (`in_build` false). Pages come from a cache of classified lists; a cursor
/// from another build or text gets 409 `lines_changed`; `q` is at most 256 characters.
///
/// Seeking: `from_line=<n>` starts at the first matching record at or after source line n,
/// `offset=<k>` at the k-th matching record. Every page carries `offset` (its position among the
/// `total` matches), `next_cursor` (more after it) and `prev_cursor` (more before it), so a
/// viewer can page in both directions from a seek.
///
/// Limits: `disabled` is reported for pure domain rules only (a `$badfilter` rule of another
/// list is invisible for engine rules: the build keeps rule texts as hashes and the engine
/// resolves `$badfilter` on parsed filters, so such a rule is shown as `network`). The extended
/// rules' state is judged per list, so a `$badfilter` in another list does not change it, and a
/// rule in the same list that an `@@` exception of another list neutralises is still `enforced`.
#[utoipa::path(
    get, path = "/lists/{id}/lines", tag = "lists",
    security(("bearer_auth" = ["lists:read"])),
    params(("id" = String, Path, description = "List id"), ProfileQuery, LinesQuery),
    responses(
        (status = 200, description = "A page of lines", body = ListLinesPage),
        (status = 404, description = "No such list, or it has no text yet"),
        (status = 409, description = "The cursor belongs to another build (`lines_changed`)"),
    )
)]
pub async fn get_list_lines(
    State(state): State<Arc<AppState>>,
    profile: ProfileParam,
    ApiPath(id): ApiPath<String>,
    ApiQuery(q): ApiQuery<LinesQuery>,
) -> ApiResult<Json<ListLinesPage>> {
    lines_for(state, profile, Target::List(id), q).await
}

/// The lines of the custom rules (of the profile's own rules with `profile`), as
/// `GET /lists/{id}/lines`. Needs `rules:read`, like `GET /rules/custom`.
#[utoipa::path(
    get, path = "/rules/custom/lines", tag = "rules",
    security(("bearer_auth" = ["rules:read"])),
    params(ProfileQuery, LinesQuery),
    responses(
        (status = 200, description = "A page of lines", body = ListLinesPage),
        (status = 409, description = "The cursor belongs to another build (`lines_changed`)"),
    )
)]
pub async fn get_custom_lines(
    State(state): State<Arc<AppState>>,
    profile: ProfileParam,
    ApiQuery(q): ApiQuery<LinesQuery>,
) -> ApiResult<Json<ListLinesPage>> {
    lines_for(state, profile, Target::Custom, q).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records with source lines 1,1,2,4,4,4,7,... and a filter that keeps those not divisible by 3.
    fn world(n: usize) -> (Vec<u32>, Vec<bool>) {
        let lines: Vec<u32> = (0..n).map(|i| (i as u32) * 2 / 3 + 1).collect();
        let keep: Vec<bool> = (0..n).map(|i| i % 3 != 0 && i % 7 != 5).collect();
        (lines, keep)
    }

    fn page(lines: &[u32], keep: &[bool], seek: Seek, limit: usize) -> Selection {
        select(lines.len(), |i| keep[i], |i| lines[i], seek, limit)
    }

    /// Walk in one direction from `seek`, following the cursors the way the handler issues them.
    fn walk(lines: &[u32], keep: &[bool], first: Seek, limit: usize, forward: bool) -> Vec<usize> {
        let mut out = Vec::new();
        let mut seek = first;
        loop {
            let s = page(lines, keep, seek, limit);
            if forward {
                out.extend(&s.picked);
                match (s.offset + s.picked.len() < s.total, s.picked.last()) {
                    (true, Some(&l)) => seek = Seek::After(l),
                    _ => return out,
                }
            } else {
                let mut p = s.picked.clone();
                p.extend(out);
                out = p;
                match (s.offset > 0, s.picked.first()) {
                    (true, Some(&f)) => seek = Seek::Before(f),
                    (true, None) => seek = Seek::Before(lines.len()),
                    _ => return out,
                }
            }
        }
    }

    #[test]
    fn a_seek_then_both_directions_returns_every_match_once_with_true_lines() {
        let (lines, keep) = world(500);
        let all: Vec<usize> = (0..500).filter(|&i| keep[i]).collect();
        for limit in [1, 7, 100] {
            for from in [1u32, 2, 37, 150, 330, 333, 999] {
                let s = page(&lines, &keep, Seek::FromLine(from), limit);
                assert_eq!(s.total, all.len());
                let want_first = all.iter().position(|&i| lines[i] >= from);
                match want_first {
                    Some(p) => {
                        assert_eq!(s.offset, p, "from_line {from} lands at the first match");
                        assert!(lines[s.picked[0]] >= from);
                        assert_eq!(s.picked[0], all[p]);
                    }
                    None => {
                        assert_eq!(s.offset, all.len(), "past the end");
                        assert!(s.picked.is_empty());
                    }
                }
                // Forward from the seek, then backward from the seek's own first record.
                let fwd = walk(&lines, &keep, Seek::FromLine(from), limit, true);
                assert_eq!(fwd, all[s.offset..], "forward covers the rest exactly once");
                if s.offset > 0 {
                    let at = s.picked.first().copied().unwrap_or(lines.len());
                    let back = walk(&lines, &keep, Seek::Before(at), limit, false);
                    assert_eq!(
                        back,
                        all[..s.offset],
                        "backward covers the start exactly once"
                    );
                }
            }
        }
    }

    #[test]
    fn offset_and_cursor_pages_agree_and_the_first_page_has_no_prev() {
        let (lines, keep) = world(300);
        let all: Vec<usize> = (0..300).filter(|&i| keep[i]).collect();
        let first = page(&lines, &keep, Seek::First, 10);
        assert_eq!((first.offset, first.picked.len()), (0, 10));
        for off in [0usize, 5, 50, all.len() - 1, all.len(), all.len() + 40] {
            let s = page(&lines, &keep, Seek::Offset(off), 10);
            let o = off.min(all.len());
            assert_eq!(s.offset, o);
            assert_eq!(s.picked, all[o..(o + 10).min(all.len())]);
        }
        // The tail via Before(end) is the last `limit` matches.
        let tail = page(&lines, &keep, Seek::Before(lines.len()), 10);
        assert_eq!(tail.picked, all[all.len() - 10..]);
    }

    #[test]
    fn cursors_round_trip_with_their_direction() {
        let c = encode_cursor(7, "abcdef0123456789abcd", 42, false);
        let (g, d, s) = decode_cursor(&c).unwrap();
        assert_eq!((g, d.as_str(), s), (7, "abcdef0123456789", Seek::After(42)));
        let c = encode_cursor(7, "abcdef0123456789abcd", 42, true);
        assert_eq!(decode_cursor(&c).unwrap().2, Seek::Before(42));
        assert!(decode_cursor("%%").is_err());
    }
}
