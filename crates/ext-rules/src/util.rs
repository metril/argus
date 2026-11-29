//! Small allocation-free helpers: hashing, URL splitting, host-suffix walking, domain sets.

use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use crate::re::{Budget, JsFlags, JsRegex};

/// Fx-style hasher: fast for short strings and integer keys. Keys are rule-derived; request data
/// is only ever probed, never inserted, so hash flooding is not a concern.
#[derive(Default, Clone, Copy)]
pub(crate) struct Fx(u64);

impl Hasher for Fx {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ b as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

pub(crate) type FxMap<K, V> = HashMap<K, V, BuildHasherDefault<Fx>>;

/// Byte range of the host in `url` (`scheme://[user@]host[:port]/...`), or `None`.
pub(crate) fn host_range(url: &str) -> Option<(usize, usize)> {
    let b = url.as_bytes();
    let s = url.find("://")? + 3;
    let end = s + b[s..]
        .iter()
        .position(|&c| matches!(c, b'/' | b'?' | b'#'))
        .unwrap_or(b.len() - s);
    let mut start = s;
    if let Some(at) = b[s..end].iter().rposition(|&c| c == b'@') {
        start = s + at + 1;
    }
    let mut stop = end;
    if b.get(start) == Some(&b'[') {
        if let Some(close) = b[start..end].iter().position(|&c| c == b']') {
            return Some((start, start + close + 1));
        }
    } else if let Some(colon) = b[start..end].iter().rposition(|&c| c == b':') {
        stop = start + colon;
    }
    (stop > start).then_some((start, stop))
}

#[cfg(test)]
pub(crate) fn host_of(url: &str) -> Option<&str> {
    host_range(url).map(|(a, b)| &url[a..b])
}

/// Lowercase only when needed (hosts are normally lowercase already).
pub(crate) fn lower(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|c| c.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

/// `host`, then each parent domain: `a.b.c` -> `a.b.c`, `b.c`, `c`.
pub(crate) fn suffixes(host: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(host);
    std::iter::from_fn(move || {
        let cur = next?;
        next = cur
            .find('.')
            .map(|i| &cur[i + 1..])
            .filter(|s| !s.is_empty());
        Some(cur)
    })
}

/// Size limit of every regex compiled from a rule (matches the other rule regexes).
pub(crate) const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Index of the unescaped `/` closing the regex literal opening at `b[start]`, honouring `\`
/// escapes and `[...]` classes.
fn regex_end(b: &[u8], start: usize) -> Option<usize> {
    let (mut i, mut class) = (start + 1, false);
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' => class = true,
            b']' => class = false,
            b'/' if !class => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

/// Compile a `/regex/flags` literal (flags: `i`, `s`). `force_ci` makes it case-insensitive
/// (hostnames). Every failure message contains "unsupported" so callers report the rule as
/// unsupported.
pub(crate) fn compile_slash_regex(lit: &str, force_ci: bool) -> Result<JsRegex, String> {
    let lit = lit.trim();
    let end = lit
        .starts_with('/')
        .then(|| lit.rfind('/'))
        .flatten()
        .filter(|&e| e > 0)
        .ok_or_else(|| "unsupported regex: unterminated /regex/".to_string())?;
    let (src, flags) = (&lit[1..end], &lit[end + 1..]);
    if src.is_empty() {
        return Err("unsupported regex: empty regular expression".into());
    }
    if !flags.bytes().all(|c| matches!(c, b'i' | b's')) {
        return Err(format!("unsupported regex flags `{flags}`"));
    }
    JsRegex::new(
        src,
        JsFlags::new(REGEX_SIZE_LIMIT)
            .icase(force_ci || flags.contains('i'))
            .dotall(flags.contains('s')),
    )
    .map_err(|msg| {
        let first = msg.lines().last().unwrap_or("").trim().to_string();
        if msg.starts_with("Its regular expression") {
            format!("unsupported regex: {first}")
        } else {
            format!("unsupported regex (pattern does not compile): {first}")
        }
    })
}

/// Split `list` on `sep`, keeping `/regex/flags` items (optionally `~`-prefixed) whole, so a
/// separator inside a regex (`{0,1}`, `a|b`) does not split it.
pub(crate) fn split_items(list: &str, sep: char) -> Vec<&str> {
    let b = list.as_bytes();
    let sep = sep as u8;
    let (mut out, mut start, mut i) = (Vec::new(), 0usize, 0usize);
    while i <= b.len() {
        if i == start {
            let s = if b.get(i) == Some(&b'~') { i + 1 } else { i };
            if b.get(s) == Some(&b'/') {
                if let Some(e) = regex_end(b, s) {
                    i = e + 1;
                    while i < b.len() && b[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                }
            }
        }
        if i >= b.len() || b[i] == sep {
            out.push(&list[start..i.min(b.len())]);
            start = i + 1;
        }
        i += 1;
    }
    out
}

/// Path and query of an absolute URL (`/` when empty; the fragment is dropped).
pub(crate) fn path_and_query(url: &str) -> Cow<'_, str> {
    let Some((_, e)) = host_range(url) else {
        return Cow::Borrowed("/");
    };
    let rest = &url[e..];
    let rest = &rest[rest.find(['/', '?']).unwrap_or(rest.len())..];
    let rest = rest.split('#').next().unwrap_or("");
    match rest {
        "" => Cow::Borrowed("/"),
        r if r.starts_with('?') => Cow::Owned(format!("/{r}")),
        r => Cow::Borrowed(r),
    }
}

/// `host == d` or `host` is a subdomain of `d`.
pub(crate) fn host_is_or_under(host: &str, d: &str) -> bool {
    host == d
        || (host.len() > d.len()
            && host.ends_with(d)
            && host.as_bytes()[host.len() - d.len() - 1] == b'.')
}

/// `None`: the regex gave up.
#[inline(never)]
fn regex_dom(r: &HostRe, host: &str) -> Option<bool> {
    r.re.try_match(host, &mut Budget::new())
}

/// A `/regex/` hostname entry; compared by its source text.
#[derive(Debug, Clone)]
pub(crate) struct HostRe {
    src: Box<str>,
    re: JsRegex,
}

impl PartialEq for HostRe {
    fn eq(&self, o: &Self) -> bool {
        self.src == o.src
    }
}
impl Eq for HostRe {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Dom {
    /// `/regex/` matched against the whole hostname (case-insensitive).
    Regex(HostRe),
    /// `example.com` (and its subdomains).
    Suffix(Box<str>),
    /// `example.*`: `example` followed by any 1-3 label suffix (`.com`, `.co.uk`).
    Entity(Box<str>),
}

impl Dom {
    fn parse(s: &str) -> Option<Dom> {
        let s = s.trim().to_ascii_lowercase();
        if s.is_empty() || s.contains(['/', ' ']) {
            return None;
        }
        Some(match s.strip_suffix(".*") {
            Some(base) if !base.is_empty() => Dom::Entity(base.into()),
            _ => Dom::Suffix(s.into()),
        })
    }
    #[inline(always)]
    fn matches_plain(&self, host: &str) -> bool {
        match self {
            Dom::Regex(r) => regex_dom(r, host).unwrap_or(false),
            Dom::Suffix(d) => host_is_or_under(host, d),
            Dom::Entity(base) => suffixes(host).any(|s| {
                s.strip_prefix(&**base)
                    .and_then(|r| r.strip_prefix('.'))
                    .is_some_and(|rest| (1..=3).contains(&rest.split('.').count()))
            }),
        }
    }
    /// Specificity. A regex is the least specific positive entry but beats any plain entry when
    /// it excludes, so `b.com,~/^m\.b\.com$/` leaves `m.b.com` out.
    fn weight(&self, exclude: bool) -> usize {
        match self {
            Dom::Regex(_) => {
                if exclude {
                    usize::MAX / 2
                } else {
                    1
                }
            }
            Dom::Suffix(d) => d.len(),
            Dom::Entity(d) => d.len() + 2,
        }
    }
}

/// `a.com|~b.a.com` style list. The most specific entry matching the host wins (uBO "Static
/// filter syntax", `domain=` option); with no matching entry the set matches only when it has no
/// positive entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DomainSet {
    pub include: Box<[Dom]>,
    pub exclude: Box<[Dom]>,
    /// Some entry is a `/regex/` (the only kind that can give up).
    can_give_up: bool,
    /// Hash form of a long include-only list, for the rules the budgeted path visits.
    quick: Option<Box<Quick>>,
}

/// Longest `domain=` / `to=` list scanned linearly by a budgeted-path rule; longer include-only
/// lists without a regex are looked up by label suffix instead.
const QUICK_MIN: usize = 16;

/// An include-only list of plain and `base.*` entries as hash sets: a host matches when one of its
/// label suffixes is a plain entry, or splits at a dot into a `base` entry and one to three labels.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Quick {
    suffix: FxMap<Box<str>, ()>,
    entity: FxMap<Box<str>, ()>,
}

impl Quick {
    fn new(include: &[Dom]) -> Self {
        let mut q = Quick::default();
        for d in include {
            match d {
                Dom::Suffix(s) => q.suffix.insert(s.clone(), ()),
                Dom::Entity(b) => q.entity.insert(b.clone(), ()),
                Dom::Regex(_) => None,
            };
        }
        q
    }

    fn matches(&self, host: &str) -> bool {
        suffixes(host).any(|s| {
            self.suffix.contains_key(s)
                || (!self.entity.is_empty()
                    && s.match_indices('.').any(|(p, _)| {
                        self.entity.contains_key(&s[..p]) && s[p + 1..].split('.').count() <= 3
                    }))
        })
    }
}

impl DomainSet {
    /// Parse entries separated by `sep`; `Err` on a malformed entry.
    pub fn parse(list: &str, sep: char) -> Result<Self, String> {
        let mut out = DomainSet::default();
        let (mut include, mut exclude) = (Vec::new(), Vec::new());
        for part in split_items(list, sep) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (neg, name) = match part.strip_prefix('~') {
                Some(n) => (true, n),
                None => (false, part),
            };
            let d = if name.starts_with('/') {
                Dom::Regex(HostRe {
                    src: name.into(),
                    re: compile_slash_regex(name, true)?,
                })
            } else {
                Dom::parse(name).ok_or_else(|| format!("bad domain `{part}`"))?
            };
            out.can_give_up |= matches!(&d, Dom::Regex(r) if r.re.is_gated());
            if neg {
                exclude.push(d)
            } else {
                include.push(d)
            }
        }
        if exclude.is_empty()
            && include.len() >= QUICK_MIN
            && include.iter().all(|d| !matches!(d, Dom::Regex(_)))
        {
            out.quick = Some(Box::new(Quick::new(&include)));
        }
        out.include = include.into_boxed_slice();
        out.exclude = exclude.into_boxed_slice();
        Ok(out)
    }
    pub fn is_unrestricted(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }
    /// Some entry is a regex that needs more than the plain engine (the only kind that can give
    /// up).
    pub fn can_give_up(&self) -> bool {
        self.can_give_up
    }
    /// Does the set include `host`? A regex entry that gave up makes the whole set "no match"
    /// (each call has its own allowance; a caller with a request-wide one uses
    /// [`Self::matches_cell`]).
    pub fn matches(&self, host: &str) -> bool {
        let mut best: Option<(usize, bool)> = None;
        for (set, inc) in [(&self.include, true), (&self.exclude, false)] {
            for d in set.iter() {
                let hit = match d {
                    Dom::Regex(r) => match regex_dom(r, host) {
                        Some(h) => h,
                        None => return false,
                    },
                    _ => d.matches_plain(host),
                };
                if hit {
                    let w = d.weight(!inc);
                    if best.is_none_or(|(b, _)| w > b) {
                        best = Some((w, inc));
                    }
                }
            }
        }
        match best {
            Some((_, inc)) => inc,
            None => self.include.is_empty(),
        }
    }
    /// [`Self::matches`] for a set that cannot give up (no gated regex entry).
    #[inline]
    pub fn matches_plain_set(&self, host: &str) -> bool {
        let mut best: Option<(usize, bool)> = None;
        for (set, inc) in [(&self.include, true), (&self.exclude, false)] {
            for d in set.iter() {
                if d.matches_plain(host) {
                    let w = d.weight(!inc);
                    if best.is_none_or(|(b, _)| w > b) {
                        best = Some((w, inc));
                    }
                }
            }
        }
        match best {
            Some((_, inc)) => inc,
            None => self.include.is_empty(),
        }
    }

    /// [`Self::matches`] for a caller that keeps its budget in a cell (a give-up reads as "no
    /// match", for an included regex and for an excluded one alike, because the rule that carries
    /// the set then counts as absent); sets without a regex entry never touch it.
    #[inline]
    pub fn matches_cell(&self, host: &str, budget: &std::cell::RefCell<Budget>) -> bool {
        if !self.can_give_up {
            return match &self.quick {
                Some(q) => q.matches(host),
                None => self.matches_plain_set(host),
            };
        }
        self.matches_regex(host, &mut budget.borrow_mut())
            .unwrap_or(false)
    }

    #[inline(never)]
    fn matches_regex(&self, host: &str, budget: &mut Budget) -> Option<bool> {
        let mut best: Option<(usize, bool)> = None;
        for (set, inc) in [(&self.include, true), (&self.exclude, false)] {
            for d in set.iter() {
                // Only a regex entry can give up; the plain entries (the long lists) take the
                // same path as in a set without one.
                let hit = match d {
                    Dom::Regex(r) => r.re.try_match(host, budget)?,
                    _ => d.matches_plain(host),
                };
                if hit {
                    let w = d.weight(!inc);
                    if best.is_none_or(|(b, _)| w > b) {
                        best = Some((w, inc));
                    }
                }
            }
        }
        Some(match best {
            Some((_, inc)) => inc,
            None => self.include.is_empty(),
        })
    }
    /// Host-bucket plan for page-scoped rules: the plain-suffix keys, the entity bases
    /// (`example.*` -> `example`), and whether the rule must also be scanned for every page (it
    /// has a regex entry or no positive entry). Candidates are a superset of the matches;
    /// exclusions are applied by [`Self::matches`].
    pub fn bucket_plan(&self) -> (Vec<&str>, Vec<&str>, bool) {
        let (mut keys, mut entities) = (Vec::new(), Vec::new());
        let mut generic = self.include.is_empty();
        for d in &self.include {
            match d {
                Dom::Suffix(s) => keys.push(&**s),
                Dom::Entity(b) => entities.push(&**b),
                Dom::Regex(_) => generic = true,
            }
        }
        (keys, entities, generic)
    }
    /// Plain-suffix keys usable for host bucketing, or `None` if any positive entry is an entity
    /// or the set has no positive entries.
    pub fn bucket_keys(&self) -> Option<Vec<&str>> {
        if self.include.is_empty() {
            return None;
        }
        self.include
            .iter()
            .map(|d| match d {
                Dom::Suffix(s) => Some(&**s),
                Dom::Entity(_) | Dom::Regex(_) => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(host_of("https://u:p@a.b.com:8080/x?y"), Some("a.b.com"));
        assert_eq!(host_of("http://[::1]:80/"), Some("[::1]"));
        assert_eq!(host_of("nope"), None);
        assert_eq!(suffixes("a.b.c").collect::<Vec<_>>(), ["a.b.c", "b.c", "c"]);
    }

    #[test]
    fn a_long_include_list_looks_up_like_the_linear_scan() {
        let mut list: Vec<String> = (0..20).map(|i| format!("site{i}.example")).collect();
        list.extend(["mixdrop.*".into(), "a.b.*".into(), "x.co.uk".into()]);
        let d = DomainSet::parse(&list.join("|"), '|').unwrap();
        assert!(d.quick.is_some());
        let budget = std::cell::RefCell::new(Budget::new());
        for h in [
            "site3.example",
            "www.site19.example",
            "site20.example",
            "mixdrop.to",
            "www.mixdrop.co.uk",
            "mixdrop.a.b.c.d",
            "xmixdrop.to",
            "a.b.org",
            "q.a.b.co.uk",
            "x.co.uk",
            "y.x.co.uk",
            "co.uk",
            "example",
            "",
        ] {
            assert_eq!(d.matches_cell(h, &budget), d.matches_plain_set(h), "{h}");
        }
        // a short list, or one with an exclusion, stays linear
        assert!(DomainSet::parse("a.com|b.com", '|')
            .unwrap()
            .quick
            .is_none());
        let with_ex = format!("{}|~a.site0.example", list.join("|"));
        assert!(DomainSet::parse(&with_ex, '|').unwrap().quick.is_none());
    }

    #[test]
    fn regex_domains() {
        let d = DomainSet::parse(r"b.com,~/^m\.b\.com$/", ',').unwrap();
        assert!(d.matches("b.com") && d.matches("www.b.com") && !d.matches("m.b.com"));
        let d = DomainSet::parse(r"/(\d{0,1})?tamilprint(\d{1,2})?\.[a-z]{3,7}/", ',').unwrap();
        assert!(
            d.matches("tamilprint12.com") && d.matches("TAMILPRINT.net") && !d.matches("x.org")
        );
        assert!(d.bucket_keys().is_none());
        let d = DomainSet::parse(r"/^a\.(b|c)\.com$/|x.org", '|').unwrap();
        assert!(d.matches("a.c.com") && d.matches("x.org") && !d.matches("a.d.com"));
        for bad in [r"/(?<=x+)y/", r"/(a)\2/", "/(/", "/x"] {
            let e = DomainSet::parse(bad, ',').unwrap_err();
            assert!(e.contains("unsupported"), "{bad}: {e}");
        }
        assert_eq!(
            split_items(r"a,/x{1,2}/,~/y,z/i,b", ','),
            ["a", "/x{1,2}/", "~/y,z/i", "b"]
        );
    }

    #[test]
    fn path_query() {
        assert_eq!(path_and_query("https://a.com"), "/");
        assert_eq!(path_and_query("https://a.com/x/y?z=1#f"), "/x/y?z=1");
        assert_eq!(path_and_query("https://a.com:81?z=1"), "/?z=1");
        assert_eq!(path_and_query("https://a.com/#f"), "/");
    }

    #[test]
    fn domain_specificity() {
        let d = DomainSet::parse("~a.com|b.a.com", '|').unwrap();
        assert!(d.matches("b.a.com") && !d.matches("a.com") && !d.matches("x.a.com"));
        assert!(!d.matches("other.org"));
        let d = DomainSet::parse("~a.com", '|').unwrap();
        assert!(d.matches("other.org") && !d.matches("w.a.com"));
        let d = DomainSet::parse("google.*", '|').unwrap();
        assert!(d.matches("www.google.co.uk") && d.matches("google.com") && !d.matches("google"));
    }
}
