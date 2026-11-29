//! One regular-expression type for every rule site, with three tiers.
//!
//! 1. **Fast**: the `regex` crate with exactly the options the site always used. Every pattern
//!    that compiles that way stays there and behaves byte for byte as before.
//! 2. **Fast, JS meaning**: only when tier 1 fails with a size-limit error. The source is
//!    rewritten to JavaScript's meaning of `\d`, `\w`, `\b`, `.`, `[^]`, `\uXXXX`, `\cX` (ASCII
//!    classes are much smaller than Unicode ones) and rebuilt with larger limits.
//! 3. **Backtracking**: only when tier 1 fails because the pattern uses look-around or
//!    back-references. `fancy-regex` with a backtrack limit. A linear prefilter (the same pattern
//!    with look-arounds removed and back-references widened to "anything") skips the real match
//!    whenever it cannot succeed.
//!
//! Failing closed: a match that hits the backtrack limit (or the per-response [`Budget`]) is "no
//! match" and is counted, so a blocking rule does not block and an exception does not except.

use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fancy_regex::Expr;

#[cfg(test)]
mod real;
#[cfg(test)]
mod tests;

/// Backtracking steps one fallback match may take before it is given up.
pub(crate) const FALLBACK_STEPS: usize = 1_000_000;
/// Fallback match attempts one response may spend, over all its `$replace` rules.
pub(crate) const MAX_FALLBACK_ATTEMPTS: u32 = 20_000;
/// Wall-clock time one response may spend in fallback matching (checked between attempts).
#[cfg(not(test))]
pub(crate) const FALLBACK_DEADLINE: Duration = Duration::from_millis(50);
/// Unoptimised test builds are far slower; the deadline itself is tested on its own.
#[cfg(test)]
pub(crate) const FALLBACK_DEADLINE: Duration = Duration::from_secs(30);
const TIER2_SIZE: usize = 16 << 20;
const TIER2_DFA: usize = 1 << 20;

/// What a site wants from its regex: JS flags plus the limits it always used.
#[derive(Debug, Clone, Copy)]
pub struct JsFlags {
    pub icase: bool,
    pub dotall: bool,
    pub multiline: bool,
    pub size_limit: usize,
    pub dfa_limit: Option<usize>,
}

impl JsFlags {
    /// `size_limit` is the site's own limit (tier 1).
    pub fn new(size_limit: usize) -> Self {
        Self {
            icase: false,
            dotall: false,
            multiline: false,
            size_limit,
            dfa_limit: None,
        }
    }
    pub fn icase(mut self, v: bool) -> Self {
        self.icase = v;
        self
    }
    pub fn dotall(mut self, v: bool) -> Self {
        self.dotall = v;
        self
    }
    pub fn multiline(mut self, v: bool) -> Self {
        self.multiline = v;
        self
    }
    pub fn dfa(mut self, v: usize) -> Self {
        self.dfa_limit = Some(v);
        self
    }
}

/// Time and attempt allowance for the fallback matches of one response, shared by all its rules.
#[derive(Debug, Default)]
pub struct Budget {
    start: Option<Instant>,
    attempts: u32,
    tripped: bool,
}

impl Budget {
    pub fn new() -> Self {
        Self::default()
    }
    /// Spend one attempt; false when the allowance is gone (and stays gone).
    fn charge(&mut self) -> bool {
        if self.tripped {
            return false;
        }
        let start = *self.start.get_or_insert_with(Instant::now);
        self.attempts += 1;
        if self.attempts > MAX_FALLBACK_ATTEMPTS || start.elapsed() > FALLBACK_DEADLINE {
            self.tripped = true;
        }
        !self.tripped
    }
}

thread_local! {
    static COLLECT: RefCell<Option<Vec<Arc<AtomicU32>>>> = const { RefCell::new(None) };
}

/// Run `f` and return the trip counters of every backtracking regex built on this thread meanwhile.
pub(crate) fn collecting<T>(f: impl FnOnce() -> T) -> (T, Vec<Arc<AtomicU32>>) {
    COLLECT.with(|c| *c.borrow_mut() = Some(Vec::new()));
    let out = f();
    let got = COLLECT.with(|c| c.borrow_mut().take()).unwrap_or_default();
    (out, got)
}

/// `regex` or `regex::bytes` built from a source and limits.
pub(crate) trait Fast: Sized {
    fn build(src: &str, f: &JsFlags, size: usize, dfa: Option<usize>)
        -> Result<Self, regex::Error>;
}

macro_rules! impl_fast {
    ($re:ty, $rb:ty) => {
        impl Fast for $re {
            fn build(
                src: &str,
                f: &JsFlags,
                size: usize,
                dfa: Option<usize>,
            ) -> Result<Self, regex::Error> {
                let mut b = <$rb>::new(src);
                b.case_insensitive(f.icase)
                    .dot_matches_new_line(f.dotall)
                    .multi_line(f.multiline)
                    .size_limit(size);
                if let Some(d) = dfa {
                    b.dfa_size_limit(d);
                }
                b.build()
            }
        }
    };
}
impl_fast!(regex::Regex, regex::RegexBuilder);
impl_fast!(regex::bytes::Regex, regex::bytes::RegexBuilder);

/// The backtracking engine and its prefilter.
#[derive(Debug)]
struct Fallback {
    re: fancy_regex::Regex,
    /// Accepts everything `re` accepts (and more); `None` when no safe widening exists.
    prefilter: Option<regex::Regex>,
    trips: Arc<AtomicU32>,
}

/// The plain regex sits inline (no extra pointer to chase per match); a backtracking one is shared.
#[derive(Debug, Clone)]
enum Engine<R> {
    Fast(R),
    Fancy(Arc<Fallback>),
}

fn first_line(msg: &str) -> String {
    msg.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string()
}

fn neither(msg: &str) -> String {
    format!(
        "Its regular expression uses syntax neither regex engine understands: {}",
        first_line(msg)
    )
}

const TOO_BIG: &str =
    "Its regular expression is too large to compile safely (over 16 MiB); the rule is skipped.";

fn build_engine<R: Fast>(src: &str, f: &JsFlags) -> Result<Engine<R>, String> {
    let e = match R::build(src, f, f.size_limit, f.dfa_limit) {
        Ok(r) => return Ok(Engine::Fast(r)),
        Err(e) => e,
    };
    match e {
        regex::Error::CompiledTooBig(_) => {
            let js = js_translate(src, f.dotall, false);
            match R::build(&js, f, TIER2_SIZE, Some(f.dfa_limit.unwrap_or(TIER2_DFA))) {
                Ok(r) => Ok(Engine::Fast(r)),
                Err(regex::Error::CompiledTooBig(_)) => Err(TOO_BIG.into()),
                Err(e) => Err(neither(&e.to_string())),
            }
        }
        e => {
            let msg = e.to_string();
            if msg.contains("look-around") || msg.contains("backreferences") {
                build_fancy(src, f).map(|fb| Engine::Fancy(Arc::new(fb)))
            } else {
                Err(msg)
            }
        }
    }
}

fn build_fancy(src: &str, f: &JsFlags) -> Result<Fallback, String> {
    let mut flags = String::new();
    for (on, c) in [(f.icase, 'i'), (f.dotall, 's'), (f.multiline, 'm')] {
        if on {
            flags.push(c);
        }
    }
    let mut full = if flags.is_empty() {
        String::new()
    } else {
        format!("(?{flags})")
    };
    full.push_str(&js_translate(src, f.dotall, true));
    let re = fancy_regex::RegexBuilder::new(&full)
        .backtrack_limit(FALLBACK_STEPS)
        .delegate_size_limit(TIER2_SIZE)
        .delegate_dfa_size_limit(TIER2_DFA)
        .build()
        .map_err(|e| neither(&e.to_string()))?;
    let prefilter = prefilter_of(&full);
    let trips = Arc::new(AtomicU32::new(0));
    COLLECT.with(|c| {
        if let Some(v) = c.borrow_mut().as_mut() {
            v.push(trips.clone());
        }
    });
    Ok(Fallback {
        re,
        prefilter,
        trips,
    })
}

/// The pattern with look-arounds removed and back-references widened to "anything": it accepts
/// a superset of what the real pattern accepts, so a failed prefilter proves the real one fails.
fn prefilter_of(full: &str) -> Option<regex::Regex> {
    let tree = Expr::parse_tree(full).ok()?;
    let wide = widen(tree.expr)?;
    let mut s = String::new();
    wide.to_str(&mut s, 0);
    regex::RegexBuilder::new(&s)
        .size_limit(TIER2_SIZE)
        .dfa_size_limit(TIER2_DFA)
        .build()
        .ok()
}

fn widen(e: Expr) -> Option<Expr> {
    use fancy_regex::Assertion as A;
    Some(match e {
        Expr::Empty | Expr::Any { .. } | Expr::Literal { .. } | Expr::Delegate { .. } => e,
        Expr::Assertion(a) => match a {
            A::StartText | A::EndText | A::StartLine { .. } | A::EndLine { .. } => {
                Expr::Assertion(a)
            }
            // Dropping a zero-width assertion only widens.
            _ => Expr::Empty,
        },
        Expr::Concat(v) => Expr::Concat(v.into_iter().map(widen).collect::<Option<_>>()?),
        Expr::Alt(v) => Expr::Alt(v.into_iter().map(widen).collect::<Option<_>>()?),
        Expr::Group(c) => Expr::Group(Box::new(widen(*c)?)),
        Expr::LookAround(..) => Expr::Empty,
        Expr::Repeat {
            child,
            lo,
            hi,
            greedy,
        } => match widen(*child)? {
            Expr::Empty => Expr::Empty,
            c => Expr::Repeat {
                child: Box::new(c),
                lo,
                hi,
                greedy,
            },
        },
        Expr::Backref(_) => Expr::Repeat {
            child: Box::new(Expr::Any { newline: true }),
            lo: 0,
            hi: usize::MAX,
            greedy: false,
        },
        // An atomic group accepts a subset of what the same group accepts without atomicity.
        Expr::AtomicGroup(c) => widen(*c)?,
        Expr::KeepOut
        | Expr::ContinueFromPreviousMatchEnd
        | Expr::BackrefExistsCondition(_)
        | Expr::Conditional { .. } => return None,
    })
}

/// Rewrite JavaScript's meaning into the engines' syntax: `\d`, `\w`/`\W`, `\b`/`\B`, `.`,
/// `[^]`, `\uXXXX`, `\cX`. `fancy` spells `\b` with look-arounds, because `fancy-regex` does not
/// parse `(?-u:…)`.
pub(crate) fn js_translate(src: &str, dotall: bool, fancy: bool) -> String {
    const WB: &str = "(?:(?<=[0-9A-Za-z_])(?![0-9A-Za-z_])|(?<![0-9A-Za-z_])(?=[0-9A-Za-z_]))";
    const NWB: &str = "(?:(?<=[0-9A-Za-z_])(?=[0-9A-Za-z_])|(?<![0-9A-Za-z_])(?![0-9A-Za-z_]))";
    let cs: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len() + 16);
    let (mut i, mut in_class) = (0, false);
    let hex4 = |s: &[char]| -> Option<u32> {
        (s.len() == 4 && s.iter().all(char::is_ascii_hexdigit))
            .then(|| u32::from_str_radix(&s.iter().collect::<String>(), 16).ok())
            .flatten()
    };
    while i < cs.len() {
        let c = cs[i];
        i += 1;
        match c {
            '\\' => {
                let Some(&d) = cs.get(i) else {
                    out.push('\\');
                    break;
                };
                i += 1;
                match d {
                    'd' if in_class => out.push_str("0-9"),
                    'd' => out.push_str("[0-9]"),
                    'D' => out.push_str("[^0-9]"),
                    'w' if in_class => out.push_str("0-9A-Za-z_"),
                    'w' => out.push_str("[0-9A-Za-z_]"),
                    'W' => out.push_str("[^0-9A-Za-z_]"),
                    'b' if in_class => out.push_str("\\x08"),
                    'b' if fancy => out.push_str(WB),
                    'b' => out.push_str("(?-u:\\b)"),
                    'B' if !in_class && fancy => out.push_str(NWB),
                    'B' if !in_class => out.push_str("(?-u:\\B)"),
                    'u' => match cs.get(i..i + 4).and_then(hex4) {
                        Some(v) => {
                            out.push_str(&format!("\\x{{{v:X}}}"));
                            i += 4;
                        }
                        None => out.push_str("\\u"),
                    },
                    'c' => match cs.get(i) {
                        Some(l) if l.is_ascii_alphabetic() => {
                            out.push_str(&format!("\\x{{{:X}}}", (*l as u32) % 32));
                            i += 1;
                        }
                        _ => out.push_str("\\c"),
                    },
                    '0' if !cs.get(i).is_some_and(char::is_ascii_digit) => out.push_str("\\x00"),
                    d => {
                        out.push('\\');
                        out.push(d);
                    }
                }
            }
            '[' if !in_class => {
                // `[\w\W]` and friends are JS's "any character"; spelled as one, they compile to
                // a fraction of the size of a union of two huge classes.
                let any = [
                    "\\w\\W]", "\\W\\w]", "\\d\\D]", "\\D\\d]", "\\s\\S]", "\\S\\s]",
                ];
                if any.iter().any(|a| {
                    cs.get(i..i + 5)
                        .is_some_and(|w| w.iter().copied().eq(a.chars()))
                }) {
                    out.push_str("(?s:.)");
                    i += 5;
                } else if cs.get(i) == Some(&'^') && cs.get(i + 1) == Some(&']') {
                    out.push_str("[\\s\\S]");
                    i += 2;
                } else if cs.get(i) == Some(&']') {
                    out.push_str("[^\\s\\S]");
                    i += 1;
                } else {
                    in_class = true;
                    out.push('[');
                    if cs.get(i) == Some(&'^') {
                        out.push('^');
                        i += 1;
                    }
                }
            }
            // A `[` inside a JS class is a literal; the engines would open a nested class.
            '[' => out.push_str("\\["),
            ']' if in_class => {
                in_class = false;
                out.push(']');
            }
            '.' if !in_class && !dotall => out.push_str("[^\\n\\r\\x{2028}\\x{2029}]"),
            c => out.push(c),
        }
    }
    out
}

fn tripped(t: &AtomicU32) {
    t.fetch_add(1, Ordering::Relaxed);
}

/// A regular expression over `&str`.
#[derive(Debug, Clone)]
pub struct JsRegex(Engine<regex::Regex>);

impl JsRegex {
    /// Build with the tiers described in the module docs. A plain syntax error is returned as
    /// the `regex` crate reports it; the other failures are plain-words sentences.
    pub fn new(src: &str, f: JsFlags) -> Result<Self, String> {
        build_engine(src, &f).map(Self)
    }

    /// Uses the backtracking engine?
    pub fn is_fallback(&self) -> bool {
        matches!(self.0, Engine::Fancy(_))
    }

    /// Times a match was given up (backtrack limit); 0 for fast patterns.
    #[cfg(test)]
    pub fn trips(&self) -> u32 {
        match &self.0 {
            Engine::Fancy(fb) => fb.trips.load(Ordering::Relaxed),
            Engine::Fast(_) => 0,
        }
    }

    /// Cheap necessary condition: false proves there is no match. Always true for plain
    /// patterns and for backtracking ones without a prefilter.
    pub fn may_match(&self, s: &str) -> bool {
        match &self.0 {
            Engine::Fast(_) => true,
            Engine::Fancy(fb) => fb.prefilter.as_ref().is_none_or(|p| p.is_match(s)),
        }
    }

    pub fn is_match(&self, s: &str) -> bool {
        match &self.0 {
            Engine::Fast(r) => r.is_match(s),
            Engine::Fancy(fb) => {
                if fb.prefilter.as_ref().is_some_and(|p| !p.is_match(s)) {
                    return false;
                }
                fb.re.is_match(s).unwrap_or_else(|_| {
                    tripped(&fb.trips);
                    false
                })
            }
        }
    }

    /// Text of capture group `n` of the first match.
    pub fn group(&self, s: &str, n: usize) -> Option<String> {
        match &self.0 {
            Engine::Fast(r) => Some(r.captures(s)?.get(n)?.as_str().to_string()),
            Engine::Fancy(fb) => {
                if fb.prefilter.as_ref().is_some_and(|p| !p.is_match(s)) {
                    return None;
                }
                match fb.re.captures(s) {
                    Ok(c) => Some(c?.get(n)?.as_str().to_string()),
                    Err(_) => {
                        tripped(&fb.trips);
                        None
                    }
                }
            }
        }
    }

    /// `replace_all` with a `regex`-style template (`${1}`, `${name}`, `$$`). A fallback pattern
    /// spends `budget`; when it runs out or a match hits the backtrack limit, `s` is returned
    /// untouched.
    pub fn replace_all<'a>(&self, s: &'a str, tpl: &str, budget: &mut Budget) -> Cow<'a, str> {
        match &self.0 {
            Engine::Fast(r) => r.replace_all(s, tpl),
            Engine::Fancy(fb) => fb
                .replace_all(s, tpl, budget)
                .map_or(Cow::Borrowed(s), Cow::Owned),
        }
    }
}

impl Fallback {
    /// The whole replaced text, or `None` for "no match" and for "given up".
    fn replace_all(&self, text: &str, tpl: &str, budget: &mut Budget) -> Option<String> {
        let (mut pos, mut last) = (0usize, 0usize);
        let mut out = String::new();
        let mut any = false;
        while pos <= text.len() {
            let start = match &self.prefilter {
                Some(p) => match p.find_at(text, pos) {
                    Some(m) => m.start(),
                    None => break,
                },
                None => pos,
            };
            if !budget.charge() {
                tripped(&self.trips);
                return None;
            }
            // One search from the candidate returns the leftmost real match at or after it, so
            // a miss means there is none further on.
            let caps = match self.re.captures_from_pos(text, start) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    tripped(&self.trips);
                    return None;
                }
            };
            let m = caps.get(0)?;
            any = true;
            out.push_str(&text[last..m.start()]);
            caps.expand(tpl, &mut out);
            last = m.end();
            pos = m.end();
            if m.start() == m.end() {
                match text[pos..].chars().next() {
                    Some(c) => pos += c.len_utf8(),
                    None => break,
                }
            }
        }
        if !any {
            return None;
        }
        out.push_str(&text[last..]);
        Some(out)
    }
}

/// A regular expression over bytes (`$replace` bodies). The backtracking tier needs valid UTF-8
/// and leaves other bodies untouched.
#[derive(Debug, Clone)]
pub struct JsBytesRegex(Engine<regex::bytes::Regex>);

impl JsBytesRegex {
    pub fn new(src: &str, f: JsFlags) -> Result<Self, String> {
        build_engine(src, &f).map(Self)
    }

    pub fn captures_len(&self) -> usize {
        match &self.0 {
            Engine::Fast(r) => r.captures_len(),
            Engine::Fancy(fb) => fb.re.captures_len(),
        }
    }

    pub fn replace_all<'a>(
        &self,
        body: &'a [u8],
        tpl: &[u8],
        budget: &mut Budget,
    ) -> Cow<'a, [u8]> {
        match &self.0 {
            Engine::Fast(r) => r.replace_all(body, tpl),
            Engine::Fancy(fb) => {
                let (Ok(text), Ok(tpl)) = (std::str::from_utf8(body), std::str::from_utf8(tpl))
                else {
                    return Cow::Borrowed(body);
                };
                match fb.replace_all(text, tpl, budget) {
                    Some(s) => Cow::Owned(s.into_bytes()),
                    None => Cow::Borrowed(body),
                }
            }
        }
    }
}
