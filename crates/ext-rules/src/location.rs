//! Page-location scope of cosmetic / scriptlet / HTML-filter rules: AdGuard `[$path=…]`,
//! `[$domain=…]` and `[$url=…]` prefixes (the document's hostname, its path plus query, and its
//! whole URL), and `[$app=…]` (the process, which a proxy cannot see).

use crate::re::{JsFlags, JsRegex};

use crate::parse::{unsupported_or_invalid, RuleError};
use crate::pattern::Pattern;
use crate::util::{compile_slash_regex, DomainSet, REGEX_SIZE_LIMIT};

/// A `$path` condition.
#[derive(Debug, Clone)]
pub(crate) enum PathCond {
    /// `[$path]` without a pattern: the site's main page only (AdGuard KB).
    Main,
    /// Plain pattern (`|` anchors, `*`, `^`) or `/regex/`, matched against path plus query.
    Re(JsRegex),
}

impl PathCond {
    /// `pattern` is the `$path=` value (`None` or empty for the main page).
    pub fn parse(pattern: Option<&str>) -> Result<Self, String> {
        let p = pattern.unwrap_or("").trim();
        if p.is_empty() {
            return Ok(Self::Main);
        }
        if p.len() > 1 && p.starts_with('/') && p.ends_with('/') {
            return compile_slash_regex(p, false).map(Self::Re);
        }
        let (start, p) = match p.strip_prefix('|') {
            Some(r) => (true, r),
            None => (false, p),
        };
        let (end, p) = match p.strip_suffix('|') {
            Some(r) => (true, r),
            None => (false, p),
        };
        let body: Vec<String> = p
            .split('*')
            .map(|part| {
                part.split('^')
                    .map(regex::escape)
                    .collect::<Vec<_>>()
                    .join(r"(?:[^\w.%-]|$)")
            })
            .collect();
        let re = format!(
            "{}{}{}",
            if start { "^" } else { "" },
            body.join(".*"),
            if end { "$" } else { "" }
        );
        JsRegex::new(&re, JsFlags::new(REGEX_SIZE_LIMIT))
            .map(Self::Re)
            .map_err(|e| format!("unsupported path pattern: {e}"))
    }

    /// uBO `:matches-path(arg)`: `/regex/` (flags `i`, `s`), else the text as a case-sensitive
    /// substring of the path plus query.
    pub fn from_matches_path(arg: &str) -> Result<Self, String> {
        let a = arg.trim();
        let regex_literal = a.starts_with('/')
            && a.rfind('/')
                .is_some_and(|i| i > 1 && a[i + 1..].chars().all(|c| "imu".contains(c)));
        if regex_literal {
            return compile_slash_regex(a, false).map(Self::Re);
        }
        JsRegex::new(&regex::escape(a), JsFlags::new(REGEX_SIZE_LIMIT))
            .map(Self::Re)
            .map_err(|e| format!("unsupported path pattern: {e}"))
    }

    pub fn matches(&self, path_and_query: &str) -> bool {
        match self {
            Self::Main => path_and_query.split('?').next() == Some("/"),
            Self::Re(r) => r.is_match(path_and_query),
        }
    }
}

/// Why a rule scoped to an application cannot be judged.
pub const APP_BLIND_WHY: &str = "`$app` names the application that sent the request; a proxy sees only the connection, so a rule limited to an application never applies here";

/// How a `$app` value reads for a proxy. The syntax is the same for `$app` on a basic rule
/// (AdGuard KB "$app"): `|`-separated names, `org.example.*` prefixes and `/regex/`; each entry may
/// be negated with `~`, but negated and plain entries cannot be mixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppScope {
    /// Only these applications: unknowable here, the rule never applies.
    Only,
    /// Every application but these: the proxied client is not one of them, so the rule applies as
    /// if `$app` were absent.
    Except,
}

impl AppScope {
    pub fn parse(val: Option<&str>) -> Result<Self, RuleError> {
        let v = val
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| RuleError::Invalid("`app` modifier needs a value".into()))?;
        // `|` splits entries; `\|` is a literal bar inside a regular expression.
        let mut entries: Vec<&str> = Vec::new();
        let (mut start, b) = (0, v.as_bytes());
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'\\' => i += 1,
                b'|' => {
                    entries.push(&v[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
            i += 1;
        }
        entries.push(&v[start..]);
        if entries.iter().any(|e| e.trim().is_empty() || *e == "~") {
            return Err(RuleError::Invalid("empty `app` entry".into()));
        }
        let neg = entries
            .iter()
            .filter(|e| e.trim_start().starts_with('~'))
            .count();
        if neg == entries.len() {
            Ok(Self::Except)
        } else if neg == 0 {
            Ok(Self::Only)
        } else {
            Err(RuleError::Invalid(
                "`app` cannot mix negated and plain entries".into(),
            ))
        }
    }
}

/// The `[$…]` prefix conditions, ANDed with the rule's ordinary domain list.
#[derive(Debug, Clone, Default)]
pub(crate) struct Location {
    pub path: Option<PathCond>,
    pub domain: Option<DomainSet>,
    /// `[$url=…]`: a basic-rule pattern matched against the document's whole URL.
    pub url: Option<Pattern>,
    pub app: Option<AppScope>,
}

impl Location {
    /// Parse the `[$…]` modifiers. `path`, `domain`, `url` and `app` are understood; anything else
    /// makes the rule unsupported, never silently ignored.
    pub fn parse(mods: &[&str]) -> Result<Self, RuleError> {
        let mut loc = Location::default();
        for m in mods {
            let m = m.trim();
            let (name, val) = match m.split_once('=') {
                Some((n, v)) => (n.trim().to_ascii_lowercase(), Some(v)),
                None => (m.to_ascii_lowercase(), None),
            };
            match name.as_str() {
                "path" => {
                    if loc.path.is_some() {
                        return Err(RuleError::Invalid("duplicate `path` modifier".into()));
                    }
                    loc.path = Some(PathCond::parse(val).map_err(unsupported_or_invalid)?);
                }
                "domain" => {
                    if loc.domain.is_some() {
                        return Err(RuleError::Invalid("duplicate `domain` modifier".into()));
                    }
                    let v = val.filter(|v| !v.trim().is_empty()).ok_or_else(|| {
                        RuleError::Invalid("`domain` modifier needs a value".into())
                    })?;
                    loc.domain = Some(DomainSet::parse(v, '|').map_err(unsupported_or_invalid)?);
                }
                "url" => {
                    if loc.url.is_some() {
                        return Err(RuleError::Invalid("duplicate `url` modifier".into()));
                    }
                    let v = val
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| {
                            RuleError::Invalid("`url` modifier needs a pattern".into())
                        })?;
                    // `\[`, `\]`, `\,` escape the prefix's own syntax; a regex keeps its escapes.
                    let v = if v.starts_with('/') && v.len() > 1 && v.ends_with('/') {
                        v.to_string()
                    } else {
                        v.replace("\\[", "[")
                            .replace("\\]", "]")
                            .replace("\\,", ",")
                    };
                    loc.url = Some(Pattern::parse(&v, false).map_err(unsupported_or_invalid)?);
                }
                "app" => {
                    if loc.app.is_some() {
                        return Err(RuleError::Invalid("duplicate `app` modifier".into()));
                    }
                    loc.app = Some(AppScope::parse(val)?);
                }
                other => {
                    return Err(RuleError::Unsupported(format!(
                        "unsupported cosmetic modifier `{other}`"
                    )))
                }
            }
        }
        Ok(loc)
    }

    /// Does the rule's scope hold for the document at `url` (host `host`, path plus query `pq`)?
    pub fn matches(&self, url: &str, host: &str, path_and_query: &str) -> bool {
        self.domain.as_ref().is_none_or(|d| d.matches(host))
            && self.path.as_ref().is_none_or(|p| p.matches(path_and_query))
            && self
                .url
                .as_ref()
                .is_none_or(|u| crate::util::host_range(url).is_some_and(|hr| u.matches(url, hr)))
    }

    /// Why the rule cannot be enforced, when it is limited to applications.
    pub fn not_enforced(&self) -> Option<&'static str> {
        (self.app == Some(AppScope::Only)).then_some(APP_BLIND_WHY)
    }

    /// Anything beyond what the rule's domain list already says?
    pub fn is_scoped(&self) -> bool {
        self.path.is_some() || self.domain.is_some() || self.url.is_some() || self.app.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pc(p: &str) -> PathCond {
        PathCond::parse(Some(p)).unwrap()
    }

    #[test]
    fn path_patterns_follow_the_adguard_kb() {
        // KB examples.
        assert!(
            pc("page.html").matches("/sub/page.html")
                && pc("page.html").matches("/another_page.html")
        );
        assert!(
            pc("/page.html").matches("/sub/page.html")
                && !pc("/page.html").matches("/another_page.html")
        );
        assert!(
            pc("|/page.html").matches("/page.html?x")
                && !pc("|/page.html").matches("/sub/page.html")
        );
        assert!(
            pc("/page.html|").matches("/sub/page.html")
                && !pc("/page.html|").matches("/page.html?x")
        );
        assert!(pc("/page*.html").matches("/page2.html"));
        assert!(pc(r"/\/(sub1|sub2)\/page\.html/").matches("/sub2/page.html"));
        assert!(pc(r"/^\/$/").matches("/") && !pc(r"/^\/$/").matches("/a"));
        assert!(PathCond::parse(None).unwrap().matches("/?q=1") && !PathCond::Main.matches("/a"));
        assert!(PathCond::parse(Some("/(?<=x+)y/"))
            .unwrap_err()
            .contains("unsupported"));
    }

    #[test]
    fn modifiers() {
        let l = Location::parse(&["domain=a.com|~b.a.com", "path=/x"]).unwrap();
        let m = |l: &Location, h: &str, pq: &str| l.matches(&format!("https://{h}{pq}"), h, pq);
        assert!(m(&l, "a.com", "/x") && !m(&l, "b.a.com", "/x") && !m(&l, "a.com", "/y"));
        assert!(matches!(
            Location::parse(&["bogus=x"]),
            Err(RuleError::Unsupported(_))
        ));
        assert!(matches!(
            Location::parse(&["path=/a", "path=/b"]),
            Err(RuleError::Invalid(_))
        ));
    }
}
