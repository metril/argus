//! One regular-expression type for every rule site, with three tiers.
//!
//! 1. **Fast**: the `regex` crate with exactly the options the site always used. Every pattern
//!    that compiles that way stays there and behaves byte for byte as before.
//! 2. **Fast, JS meaning**: only when tier 1 fails with a size-limit error (or a syntax error JS
//!    reads differently). The source is rewritten to JavaScript's meaning of `\d`, `\w`, `\s`,
//!    `\b`, `.`, `[^]`, `\uXXXX`, `\cX` and rebuilt with larger limits.
//! 3. **Backtracking**: only when tier 1 fails because the pattern uses look-around or
//!    back-references. `fancy-regex` with a backtrack limit. A linear prefilter (the same pattern
//!    with look-arounds removed and back-references widened to "anything") skips the real match
//!    whenever it cannot succeed.
//!
//! Failing closed: a match that hits the backtrack limit (or the [`Budget`]) is *given up*, which
//! every call site reads as "as if the rule were absent": a block rule does not block, an `@@`
//! does not except, a positive or negated condition (`~/re/`) does not hold either way. The
//! tri-state [`JsRegex::try_match`] reports it as `None`.
//!
//! Memory: a tier 2 or tier 3 pattern whose compiled form is over [`EAGER_BYTES`] is validated at
//! parse and then dropped; it is compiled again on first use (after the caller's cheap checks)
//! into a process-wide byte-capped LRU ([`cache_cap`]), so a rule for a site nobody visits costs
//! no resident memory.

use std::any::Any;
use std::borrow::Cow;
use std::cell::RefCell;
use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use fancy_regex::Expr;
use regex_syntax::hir::{Class, Hir, HirKind};

#[cfg(test)]
pub(crate) mod real;
#[cfg(test)]
mod tests;

/// Backtracking steps one fallback match may take on a body (`$replace`, `$hls`, html text).
pub(crate) const FALLBACK_STEPS: usize = 1_000_000;
/// ... and on a URL, header value, cookie name, host or query parameter (a few KB at most).
pub(crate) const SHORT_STEPS: usize = 100_000;
/// Fallback match attempts one response (or one request evaluation) may spend.
pub(crate) const MAX_FALLBACK_ATTEMPTS: u32 = 20_000;
/// Wall-clock time one response or request evaluation may spend in fallback matching and in
/// compiling a lazy pattern (checked between attempts), plus [`FALLBACK_PER_MIB`] for every MiB
/// of body it is asked to scan.
pub(crate) const FALLBACK_DEADLINE: Duration = Duration::from_millis(50);
/// The bound in force, in microseconds (see [`set_time_bound`]). Unoptimised unit-test builds are
/// far slower; the deadline itself is tested on its own.
static TIME_BOUND_US: AtomicU64 = AtomicU64::new(if cfg!(test) {
    30_000_000
} else {
    FALLBACK_DEADLINE.as_micros() as u64
});

/// The per-request time bound ([`FALLBACK_DEADLINE`] unless changed).
pub fn time_bound() -> Duration {
    Duration::from_micros(TIME_BOUND_US.load(Ordering::Relaxed))
}

/// Change the bound (tests that compile big patterns in an unoptimised build, which takes
/// longer than the default allows).
pub fn set_time_bound(d: Duration) {
    TIME_BOUND_US.store(
        d.as_micros().min(u64::MAX as u128) as u64,
        Ordering::Relaxed,
    );
}
#[cfg(not(test))]
const FALLBACK_PER_MIB: Duration = Duration::from_millis(50);
#[cfg(test)]
const FALLBACK_PER_MIB: Duration = Duration::from_secs(30);
/// Compile-size ladder of the second tier; the rung a pattern fits in is its cost in the cache.
const RUNGS: [usize; 4] = [256 << 10, 1 << 20, 4 << 20, 16 << 20];
/// Compiled patterns up to this size stay resident; larger ones compile on first use.
pub const EAGER_BYTES: usize = RUNGS[0];
/// Lazy-DFA cache a second-tier pattern gets by default (per thread that runs it).
const TIER2_DFA: usize = 256 << 10;
/// Size of the window a backtracking `$replace` searches at a time on a big body.
const WINDOW: usize = 256 << 10;

/// Executions of a gated regex since the last reset: `[regex-crate prefilter, plain engine,
/// backtracking, start gate, backtracking of a lazily compiled pattern]`. The start gate is a table-driven automaton that rejects a URL
/// within its first few bytes, without any regex machinery.
#[cfg(feature = "regex-stats")]
static STATS: [AtomicU64; 5] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

#[cfg(feature = "regex-stats")]
pub fn regex_stats() -> [u64; 5] {
    [0, 1, 2, 3, 4].map(|i| STATS[i].load(Ordering::Relaxed))
}

#[cfg(feature = "regex-stats")]
pub fn reset_regex_stats() {
    STATS.iter().for_each(|s| s.store(0, Ordering::Relaxed));
}

/// Prefilter runs per rule (keyed by the pattern's minimum length), for the benchmarks.
#[cfg(feature = "regex-stats")]
static BY_RULE: Mutex<std::collections::BTreeMap<usize, u64>> =
    Mutex::new(std::collections::BTreeMap::new());

#[cfg(feature = "regex-stats")]
pub fn regex_stats_by_rule() -> Vec<(usize, u64)> {
    let mut m = BY_RULE.lock().unwrap_or_else(PoisonError::into_inner);
    let v = m.iter().map(|(k, v)| (*k, *v)).collect();
    m.clear();
    v
}

macro_rules! stat_rule {
    ($g:expr) => {
        #[cfg(feature = "regex-stats")]
        {
            *BY_RULE
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry($g.min_len)
                .or_default() += 1;
        }
    };
}

macro_rules! stat {
    ($i:expr) => {
        #[cfg(feature = "regex-stats")]
        STATS[$i].fetch_add(1, Ordering::Relaxed);
    };
}

static CACHE_CAP: AtomicUsize = AtomicUsize::new(24 << 20);

/// Byte cap of the lazily compiled patterns kept resident (all patterns together).
pub fn cache_cap() -> usize {
    CACHE_CAP.load(Ordering::Relaxed)
}

/// Change the cap (a test or a setting); evicts nothing until the next compile.
pub fn set_cache_cap(bytes: usize) {
    CACHE_CAP.store(bytes, Ordering::Relaxed);
}

/// What the lazy cache holds right now: `(patterns, accounted bytes)`.
pub fn cache_stats() -> (usize, usize) {
    let l = LRU.lock().unwrap_or_else(PoisonError::into_inner);
    (l.entries.len(), l.used)
}

/// What a site wants from its regex: JS flags plus the limits it always used.
#[derive(Debug, Clone, Copy)]
pub struct JsFlags {
    pub icase: bool,
    pub dotall: bool,
    pub multiline: bool,
    pub size_limit: usize,
    pub dfa_limit: Option<usize>,
    /// Backtracking steps per match (backtracking tier only).
    pub steps: usize,
    /// Runs over a response body: a look-around or back-reference whose length has no upper
    /// bound is refused at build (its cost is outside the step count).
    pub body: bool,
}

impl JsFlags {
    /// `size_limit` is the site's own limit (tier 1). Short inputs (URL, header, cookie) by
    /// default; see [`Self::body`].
    pub fn new(size_limit: usize) -> Self {
        Self {
            icase: false,
            dotall: false,
            multiline: false,
            size_limit,
            dfa_limit: None,
            steps: SHORT_STEPS,
            body: false,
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
    /// A pattern run over response bodies: the larger step limit and the build-time refusal of
    /// unbounded look-around / back-references.
    pub fn body(mut self) -> Self {
        self.steps = FALLBACK_STEPS;
        self.body = true;
        self
    }
}

/// Time and attempt allowance for the backtracking matches of one response or one request
/// evaluation, shared by every rule and every loop iteration of it.
#[derive(Debug, Default)]
pub struct Budget {
    start: Option<Instant>,
    attempts: u32,
    tripped: bool,
    extra: Duration,
    /// Bytes of body this allowance was asked to cover; every whole MiB of them adds
    /// [`MAX_FALLBACK_ATTEMPTS`] attempts (see [`Self::allow_bytes`]).
    scanned: u64,
}

impl Budget {
    pub fn new() -> Self {
        Self::default()
    }
    /// An allowance with `left` of the time bound remaining (tests).
    #[cfg(test)]
    pub(crate) fn with_left(left: Duration) -> Self {
        Self {
            start: Instant::now().checked_sub(time_bound().saturating_sub(left)),
            ..Self::default()
        }
    }
    /// An allowance of `n` attempts (tests: the deadline is far away).
    #[cfg(test)]
    pub(crate) fn limited(n: u32) -> Self {
        Self {
            attempts: MAX_FALLBACK_ATTEMPTS - n,
            ..Self::default()
        }
    }
    /// Spend one attempt; false when the allowance is gone (and stays gone).
    fn charge(&mut self) -> bool {
        if self.tripped {
            return false;
        }
        let start = *self.start.get_or_insert_with(Instant::now);
        self.attempts += 1;
        let cap =
            MAX_FALLBACK_ATTEMPTS.saturating_mul(1 + (self.scanned >> 20).min(1 << 10) as u32);
        if self.attempts > cap || start.elapsed() > time_bound() + self.extra {
            self.tripped = true;
        }
        !self.tripped
    }
    /// `d` of wall-clock time went into work the allowance pays for (a lazy compile, or waiting
    /// for another thread's): counted whether or not the clock was already running.
    fn spend(&mut self, d: Duration) {
        let now = Instant::now();
        let start = *self
            .start
            .get_or_insert_with(|| now.checked_sub(d).unwrap_or(now));
        if start.elapsed() > time_bound() + self.extra {
            self.tripped = true;
        }
    }
    /// A body of `n` bytes is about to be scanned: the time allowance grows with it
    /// ([`FALLBACK_PER_MIB`] per MiB) and so does the attempt allowance (every whole MiB, counted
    /// over all the elements asked about, adds [`MAX_FALLBACK_ATTEMPTS`]), so a big body is not
    /// given up for being big.
    pub fn allow_bytes(&mut self, n: usize) {
        self.extra += FALLBACK_PER_MIB.mul_f64(n as f64 / (1 << 20) as f64);
        self.scanned = self.scanned.saturating_add(n as u64);
    }
    /// Has the allowance run out?
    pub fn exhausted(&self) -> bool {
        self.tripped
    }
}

/// What the patterns built on this thread under [`collecting`] reported.
#[derive(Default)]
pub(crate) struct Collected {
    /// Trip counters of the backtracking regexes.
    pub trips: Vec<Arc<AtomicU32>>,
    /// Compile rungs (bytes) of the lazy patterns whose rung is over half the cache cap: two of
    /// them cannot both stay resident, so a page that reaches both recompiles on every hit.
    pub heavy: Vec<usize>,
}

/// One [`Budget`] shared by several evaluations of the same request (or the same response): hand
/// it to every call through [`crate::RequestInfo::budget`].
pub type SharedBudget = Mutex<Budget>;

/// Lock `b` (a poisoned allowance is still an allowance).
pub(crate) fn lock(b: &SharedBudget) -> std::sync::MutexGuard<'_, Budget> {
    b.lock().unwrap_or_else(PoisonError::into_inner)
}

thread_local! {
    static COLLECT: RefCell<Option<Collected>> = const { RefCell::new(None) };
}

/// Run `f` and return what every regex built on this thread meanwhile reported.
pub(crate) fn collecting<T>(f: impl FnOnce() -> T) -> (T, Collected) {
    COLLECT.with(|c| *c.borrow_mut() = Some(Collected::default()));
    let out = f();
    let got = COLLECT.with(|c| c.borrow_mut().take()).unwrap_or_default();
    (out, got)
}

/// `regex` or `regex::bytes` built from a source and limits.
pub(crate) trait Fast: Sized + Send + Sync + 'static {
    fn build(src: &str, f: &JsFlags, size: usize, dfa: Option<usize>)
        -> Result<Self, regex::Error>;
    fn caps_len(&self) -> usize;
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
            fn caps_len(&self) -> usize {
                self.captures_len()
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
    /// The same language as `prefilter` for a pattern anchored at the start, as a dense DFA run
    /// from offset 0: a URL that cannot match dies within its first bytes. When present it
    /// replaces `prefilter`.
    gate: Option<Arc<Gate>>,
    /// The widened pattern both are built from (tests compare them).
    #[cfg(test)]
    pre_src: Option<String>,
    trips: Arc<AtomicU32>,
    /// How far past the end of a match a look-ahead or `$` may read (window margin).
    look: usize,
    /// Times the engine itself ran (what the allowance pays for); read by tests.
    runs: AtomicU32,
}

/// Largest table (bytes) a start gate may take.
const GATE_BYTES: usize = 48 << 10;

/// A dense DFA of a start-anchored pattern, walked from offset 0 byte by byte: a URL that cannot
/// match reaches the dead state within its first few bytes.
struct Gate {
    dfa: regex_automata::dfa::dense::DFA<Vec<u32>>,
    start: regex_automata::util::primitives::StateID,
}

impl std::fmt::Debug for Gate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Gate({} B)", self.dfa.memory_usage())
    }
}

impl Gate {
    /// `None` when the pattern is not anchored at the start, or its table is over
    /// [`GATE_BYTES`], or the automaton cannot be built.
    fn build(src: &str) -> Option<Self> {
        use regex_automata::dfa::{dense, Automaton, StartKind};
        use regex_automata::{util::start, Anchored};
        let hir = regex_syntax::Parser::new().parse(src).ok()?;
        if !hir
            .properties()
            .look_set_prefix()
            .contains(regex_syntax::hir::Look::Start)
        {
            return None;
        }
        let dfa = dense::Builder::new()
            .configure(
                dense::Config::new()
                    .start_kind(StartKind::Anchored)
                    .dfa_size_limit(Some(GATE_BYTES))
                    .determinize_size_limit(Some(4 * GATE_BYTES)),
            )
            .build(src)
            .ok()
            .filter(|d| d.memory_usage() <= GATE_BYTES)?;
        // The haystack's start has no byte before it, whatever the haystack is.
        let start = dfa
            .start_state(&start::Config::new().anchored(Anchored::Yes))
            .ok()?;
        Some(Self { dfa, start })
    }

    /// Could `s` match? (Exactly the pattern it was built from, which widens the real one.)
    #[inline]
    fn accepts(&self, s: &str) -> bool {
        use regex_automata::dfa::Automaton;
        let d = &self.dfa;
        let mut sid = self.start;
        for &b in s.as_bytes() {
            sid = d.next_state(sid, b);
            if d.is_special_state(sid) {
                if d.is_dead_state(sid) {
                    return false;
                }
                if d.is_match_state(sid) {
                    return true;
                }
            }
        }
        d.is_match_state(d.next_eoi_state(sid))
    }
}

/// Repeat bounds above this are widened to "this many or more" in a [`Front`], so a pattern
/// like `[a-z]{35,2000}` costs 35 states, not 2,000.
const FRONT_REPEAT: u32 = 64;

/// The cheap necessary condition of a lazily compiled backtracking pattern, built without
/// compiling the pattern: a start gate (URL sites) or a small linear prefilter, from the widened
/// pattern with its big repeat bounds opened up. It stays resident (a few tens of KB at most,
/// like an eager pattern) and is consulted before the pattern compiles and after.
#[derive(Debug, Clone)]
struct Front {
    gate: Option<Arc<Gate>>,
    prefilter: Option<regex::Regex>,
    /// What both were built from (tests compare them).
    #[cfg(test)]
    src: String,
}

impl Front {
    /// `None` when neither a gate nor a prefilter within [`EAGER_BYTES`] exists (then the pattern
    /// has to compile before anything can be said about an input).
    fn build(pre_src: &str, f: &JsFlags) -> Option<Self> {
        let src = cap_repeats(pre_src).unwrap_or_else(|| pre_src.to_string());
        let gate = if f.body {
            None
        } else {
            Gate::build(&src).map(Arc::new)
        };
        let prefilter = if gate.is_some() {
            None
        } else {
            regex::RegexBuilder::new(&src)
                .size_limit(EAGER_BYTES)
                .dfa_size_limit(TIER2_DFA)
                .build()
                .ok()
        };
        (gate.is_some() || prefilter.is_some()).then_some(Self {
            gate,
            prefilter,
            #[cfg(test)]
            src,
        })
    }

    /// False proves the pattern cannot match `s`.
    #[inline]
    fn may_match(&self, s: &str) -> bool {
        if let Some(g) = &self.gate {
            stat!(3);
            return g.accepts(s);
        }
        self.prefilter.as_ref().is_none_or(|p| {
            stat!(0);
            p.is_match(s)
        })
    }
}

/// `src` with every repeat bound over [`FRONT_REPEAT`] opened to "that many or more" (a
/// superset), or `None` when nothing needed it.
fn cap_repeats(src: &str) -> Option<String> {
    let hir = regex_syntax::Parser::new().parse(src).ok()?;
    let mut changed = false;
    let out = cap_hir(hir, &mut changed);
    changed.then(|| out.to_string())
}

fn cap_hir(h: Hir, changed: &mut bool) -> Hir {
    use regex_syntax::hir::{Capture, Repetition};
    match h.into_kind() {
        HirKind::Repetition(r) => {
            let sub = cap_hir(*r.sub, changed);
            let (min, max) = if r.min > FRONT_REPEAT || r.max.is_some_and(|m| m > FRONT_REPEAT) {
                *changed = true;
                (r.min.min(FRONT_REPEAT), None)
            } else {
                (r.min, r.max)
            };
            Hir::repetition(Repetition {
                min,
                max,
                greedy: r.greedy,
                sub: Box::new(sub),
            })
        }
        HirKind::Capture(c) => Hir::capture(Capture {
            index: c.index,
            name: c.name,
            sub: Box::new(cap_hir(*c.sub, changed)),
        }),
        HirKind::Concat(v) => Hir::concat(v.into_iter().map(|x| cap_hir(x, changed)).collect()),
        HirKind::Alternation(v) => {
            Hir::alternation(v.into_iter().map(|x| cap_hir(x, changed)).collect())
        }
        HirKind::Empty => Hir::empty(),
        HirKind::Literal(l) => Hir::literal(l.0),
        HirKind::Class(c) => Hir::class(c),
        HirKind::Look(l) => Hir::look(l),
    }
}

impl Fallback {
    /// False proves the pattern cannot match `s`: the start gate if there is one, else the
    /// linear prefilter, else no opinion.
    #[inline]
    fn may_match(&self, s: &str) -> bool {
        if let Some(g) = &self.gate {
            stat!(3);
            return g.accepts(s);
        }
        self.prefilter.as_ref().is_none_or(|p| {
            stat!(0);
            p.is_match(s)
        })
    }
}

/// The compiled forms. `Count(n)`: the pattern is exactly "any `n` or more characters".
// Tests keep one more field in a backtracking engine (`Fallback::pre_src`).
#[derive(Debug)]
#[cfg_attr(test, allow(clippy::large_enum_variant))]
enum Engine<R> {
    Fast(R),
    Fancy(Fallback),
    Count(usize),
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
const UNBOUNDED: &str = "Its regular expression has a look-around or back-reference of unbounded length; on a response body its cost cannot be limited, so the rule is skipped.";

/// What a pattern is, known without compiling it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Facts {
    /// Fewest bytes any match has (0 when unknown).
    pub min_len: usize,
    /// A whole URL token (lowercase alphanumeric run of 3+ bytes, bounded inside a required
    /// literal) every match contains, for index bucketing.
    pub token: Option<Box<str>>,
    /// The longest literal runs (4+ bytes, lowercase) every match contains. A lazy pattern is
    /// only compiled for an input that has all of them.
    pub runs: Vec<Box<[u8]>>,
}

/// The result of building one pattern.
struct Built<R> {
    engine: Engine<R>,
    /// 1 plain, 2 size-retry, 3 backtracking.
    tier: u8,
    /// Smallest rung (bytes) the compiled form fits in; its cost in the lazy cache.
    cost: usize,
    facts: Facts,
    caps: usize,
    /// Regexes a thread keeps a lazy-DFA cache for while it runs this pattern.
    regexes: usize,
    /// The widened pattern of a backtracking one (its [`Front`] is built from it).
    pre: Option<String>,
}

fn is_size_error(e: &regex::Error) -> bool {
    matches!(e, regex::Error::CompiledTooBig(_))
}

fn build_engine<R: Fast>(
    src: &str,
    f: &JsFlags,
    trips: &Arc<AtomicU32>,
    count_ok: bool,
    first_rung: usize,
    front: Option<&Front>,
) -> Result<Built<R>, String> {
    let e = match R::build(src, f, f.size_limit, f.dfa_limit) {
        Ok(r) => {
            let caps = r.caps_len();
            return Ok(Built {
                engine: Engine::Fast(r),
                tier: 1,
                cost: 0,
                facts: Facts::default(),
                caps,
                regexes: 1,
                pre: None,
            });
        }
        Err(e) => e,
    };
    if is_size_error(&e) {
        return second_tier::<R>(src, f, count_ok, first_rung);
    }
    let msg = e.to_string();
    if msg.contains("look-around") || msg.contains("backreferences") {
        return build_fancy::<R>(src, f, trips, first_rung, front);
    }
    // A syntax error JS reads differently (`[\w-.]`, `\u00e9`, `[^]`): try JS's meaning.
    match second_tier::<R>(src, f, count_ok, first_rung) {
        Ok(b) => Ok(b),
        Err(_) => Err(msg),
    }
}

fn second_tier<R: Fast>(
    src: &str,
    f: &JsFlags,
    count_ok: bool,
    first_rung: usize,
) -> Result<Built<R>, String> {
    let js = js_translate(src, f.dotall, false);
    let dfa = Some(f.dfa_limit.unwrap_or(TIER2_DFA));
    let (facts, count) = facts_of(&js, f);
    if let (Some(c), true) = (count, count_ok) {
        // "Any `c` or more characters" is a length test: nothing is compiled (the automaton
        // for 14,000 is 13.6 MB) and matching it costs nothing.
        return Ok(Built {
            engine: Engine::Count(c),
            tier: 2,
            cost: 0,
            facts,
            caps: 1,
            regexes: 0,
            pre: None,
        });
    }
    for (n, &rung) in RUNGS.iter().enumerate().skip(first_rung.saturating_sub(1)) {
        match R::build(&js, f, rung, dfa) {
            Ok(r) => {
                let caps = r.caps_len();
                return Ok(Built {
                    engine: Engine::Fast(r),
                    tier: 2,
                    cost: if n == 0 { 0 } else { rung },
                    facts,
                    caps,
                    regexes: 1,
                    pre: None,
                });
            }
            Err(e) if is_size_error(&e) => continue,
            Err(e) => return Err(neither(&e.to_string())),
        }
    }
    Err(TOO_BIG.into())
}

fn build_fancy<R: Fast>(
    src: &str,
    f: &JsFlags,
    trips: &Arc<AtomicU32>,
    first_rung: usize,
    front: Option<&Front>,
) -> Result<Built<R>, String> {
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
    let tree = Expr::parse_tree(&full).map_err(|e| neither(&e.to_string()))?;
    let bounds = bounds_of(&tree.expr);
    if f.body && (bounds.unbounded_look || bounds.unbounded_backref) {
        return Err(UNBOUNDED.into());
    }
    let delegates = count_delegates(&tree.expr);
    let wide = widen(tree.expr);
    let pre_src = wide.map(|w| {
        let mut s = String::new();
        w.to_str(&mut s, 0);
        s
    });
    // A URL-site pattern anchored at the start gets the table-driven gate, which then stands in
    // for the linear prefilter (same language, a fraction of the memory and time).
    // A lazy pattern brings the front it was validated with (built without compiling this).
    let mut gate = match front {
        Some(fr) => fr.gate.clone(),
        None if f.body => None,
        None => pre_src.as_deref().and_then(Gate::build).map(Arc::new),
    };
    let mut last_err = None;
    for (n, &rung) in RUNGS.iter().enumerate().skip(first_rung.saturating_sub(1)) {
        let re = fancy_regex::RegexBuilder::new(&full)
            .backtrack_limit(f.steps)
            .delegate_size_limit(rung)
            .delegate_dfa_size_limit(f.dfa_limit.unwrap_or(TIER2_DFA))
            .build();
        let re = match re {
            Ok(r) => r,
            Err(e) => {
                let m = e.to_string();
                if m.contains("size limit") {
                    last_err = Some(TOO_BIG.to_string());
                    continue;
                }
                return Err(neither(&m));
            }
        };
        let prefilter = match &pre_src {
            _ if front.is_some() => front.and_then(|fr| fr.prefilter.clone()),
            Some(_) if gate.is_some() => None,
            Some(s) => {
                match regex::RegexBuilder::new(s)
                    .size_limit(rung)
                    .dfa_size_limit(TIER2_DFA)
                    .build()
                {
                    Ok(p) => Some(p),
                    Err(e) if is_size_error(&e) => {
                        last_err = Some(TOO_BIG.to_string());
                        continue;
                    }
                    Err(_) => None,
                }
            }
            None => None,
        };
        let facts = match &pre_src {
            Some(s) if prefilter.is_some() || gate.is_some() => facts_of(s, &JsFlags::new(0)).0,
            _ => Facts::default(),
        };
        let caps = re.captures_len();
        COLLECT.with(|c| {
            if let Some(v) = c.borrow_mut().as_mut() {
                if !v.trips.iter().any(|t| Arc::ptr_eq(t, trips)) {
                    v.trips.push(trips.clone());
                }
            }
        });
        return Ok(Built {
            engine: Engine::Fancy(Fallback {
                re,
                prefilter,
                gate: gate.take(),
                #[cfg(test)]
                pre_src: front.map(|fr| fr.src.clone()).or_else(|| pre_src.clone()),
                trips: trips.clone(),
                look: bounds.ahead.saturating_add(1),
                runs: AtomicU32::new(0),
            }),
            tier: 3,
            cost: if n == 0 { 0 } else { rung },
            facts,
            caps,
            regexes: 1 + delegates,
            pre: pre_src,
        });
    }
    Err(last_err.unwrap_or_else(|| TOO_BIG.into()))
}

/// Maximum extents found in a backtracking pattern.
#[derive(Debug, Default)]
struct Bounds {
    /// A look-around body with no maximum length.
    unbounded_look: bool,
    /// A back-reference to a group with no maximum length.
    unbounded_backref: bool,
    /// The longest look-ahead body (and 1 for an end anchor), in bytes.
    ahead: usize,
}

/// Plain sub-patterns `fancy-regex` hands to the `regex` crate: each keeps a lazy-DFA cache per
/// thread that runs the pattern.
fn count_delegates(e: &Expr) -> usize {
    match e {
        Expr::Delegate { .. } => 1,
        Expr::Concat(v) | Expr::Alt(v) => v.iter().map(count_delegates).sum(),
        Expr::Group(c) | Expr::AtomicGroup(c) | Expr::LookAround(c, _) => count_delegates(c),
        Expr::Repeat { child, .. } => count_delegates(child),
        Expr::Conditional {
            condition,
            true_branch,
            false_branch,
        } => {
            count_delegates(condition)
                + count_delegates(true_branch)
                + count_delegates(false_branch)
        }
        _ => 0,
    }
}

fn bounds_of(e: &Expr) -> Bounds {
    let mut b = Bounds::default();
    let mut groups: Vec<Option<usize>> = Vec::new();
    mlen(e, &mut groups, &mut b);
    b
}

/// Longest match of `e` in bytes (`None`: unbounded), recording look-around extents.
fn mlen(e: &Expr, groups: &mut Vec<Option<usize>>, b: &mut Bounds) -> Option<usize> {
    use fancy_regex::{Assertion as A, LookAround as L};
    let sum = |a: Option<usize>, c: Option<usize>| Some(a?.saturating_add(c?));
    match e {
        Expr::Empty | Expr::KeepOut | Expr::ContinueFromPreviousMatchEnd => Some(0),
        Expr::BackrefExistsCondition(_) => Some(0),
        Expr::Any { .. } => Some(4),
        Expr::Assertion(a) => {
            if matches!(a, A::EndText | A::EndLine { .. }) {
                b.ahead = b.ahead.max(1);
            }
            Some(0)
        }
        Expr::Literal { val, .. } => Some(val.len()),
        Expr::Concat(v) => {
            // Every child is visited (look-arounds and groups are recorded on the way).
            let mut acc = Some(0usize);
            for x in v {
                let l = mlen(x, groups, b);
                acc = sum(acc, l);
            }
            acc
        }
        Expr::Alt(v) => {
            let mut m = Some(0usize);
            for x in v {
                let l = mlen(x, groups, b);
                m = match (m, l) {
                    (Some(a), Some(c)) => Some(a.max(c)),
                    _ => None,
                };
            }
            m
        }
        Expr::Group(c) => {
            let idx = groups.len();
            groups.push(None);
            let l = mlen(c, groups, b);
            groups[idx] = l;
            l
        }
        Expr::AtomicGroup(c) => mlen(c, groups, b),
        Expr::LookAround(c, kind) => {
            match mlen(c, groups, b) {
                Some(l) => {
                    if matches!(kind, L::LookAhead | L::LookAheadNeg) {
                        b.ahead = b.ahead.max(l);
                    }
                }
                None => b.unbounded_look = true,
            }
            Some(0)
        }
        Expr::Repeat { child, hi, .. } => {
            let l = mlen(child, groups, b);
            if *hi == usize::MAX {
                if l == Some(0) {
                    Some(0)
                } else {
                    None
                }
            } else {
                l.map(|l| l.saturating_mul(*hi))
            }
        }
        Expr::Delegate { inner, .. } => regex_syntax::Parser::new()
            .parse(inner)
            .ok()
            .and_then(|h| h.properties().maximum_len()),
        Expr::Backref(n) => {
            let l = groups.get(n.wrapping_sub(1)).copied().flatten();
            if l.is_none() {
                b.unbounded_backref = true;
            }
            l
        }
        Expr::Conditional {
            condition,
            true_branch,
            false_branch,
        } => {
            let _ = (
                mlen(condition, groups, b),
                mlen(true_branch, groups, b),
                mlen(false_branch, groups, b),
            );
            None
        }
    }
}

/// What the regex tells without running: minimum length, a required whole token, and whether it
/// is exactly "`n` or more of any character".
fn facts_of(src: &str, f: &JsFlags) -> (Facts, Option<usize>) {
    let Ok(hir) = regex_syntax::ParserBuilder::new()
        .case_insensitive(f.icase)
        .dot_matches_new_line(f.dotall)
        .multi_line(f.multiline)
        .build()
        .parse(src)
    else {
        return (Facts::default(), None);
    };
    let min_len = hir.properties().minimum_len().unwrap_or(0);
    let mut runs: Vec<Vec<u8>> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    collect_runs(&hir, &mut runs, &mut cur);
    if !cur.is_empty() {
        runs.push(cur);
    }
    let token = best_token(&runs);
    let mut long: Vec<Vec<u8>> = runs.into_iter().filter(|r| r.len() >= 4).collect();
    long.sort_by_key(|r| std::cmp::Reverse(r.len()));
    long.truncate(3);
    (
        Facts {
            min_len,
            token: token.map(|t| t.into_boxed_str()),
            runs: long.into_iter().map(Vec::into_boxed_slice).collect(),
        },
        any_run(&hir),
    )
}

/// Is `h` exactly `<any character>{n}` / `{n,}` / `{n,m}`? Returns the minimum count `n`.
fn any_run(h: &Hir) -> Option<usize> {
    let HirKind::Repetition(r) = h.kind() else {
        return None;
    };
    let HirKind::Class(Class::Unicode(c)) = r.sub.kind() else {
        return None;
    };
    let rs = c.ranges();
    (rs.len() == 1 && rs[0].start() == '\0' && rs[0].end() == '\u{10FFFF}')
        .then_some(r.min as usize)
}

/// Literal runs every match must contain, in order of appearance. Alternations and optional parts
/// break a run; a one-character case pair counts as that (lowercase) letter.
fn collect_runs(h: &Hir, runs: &mut Vec<Vec<u8>>, cur: &mut Vec<u8>) {
    fn flush(runs: &mut Vec<Vec<u8>>, cur: &mut Vec<u8>) {
        if !cur.is_empty() {
            runs.push(std::mem::take(cur));
        }
    }
    match h.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(l) => cur.extend(l.0.iter().map(u8::to_ascii_lowercase)),
        HirKind::Class(Class::Unicode(c)) => {
            let rs = c.ranges();
            let pair = rs.len() == 2
                && rs[0].start() == rs[0].end()
                && rs[1].start() == rs[1].end()
                && rs[0].start().is_ascii_uppercase()
                && rs[1].start() == rs[0].start().to_ascii_lowercase();
            if pair {
                cur.push(rs[1].start() as u8);
            } else {
                flush(runs, cur);
            }
        }
        HirKind::Class(_) => flush(runs, cur),
        HirKind::Capture(c) => collect_runs(&c.sub, runs, cur),
        HirKind::Concat(v) => v.iter().for_each(|x| collect_runs(x, runs, cur)),
        HirKind::Alternation(_) => flush(runs, cur),
        HirKind::Repetition(r) => {
            if r.min == 1 && r.max == Some(1) {
                collect_runs(&r.sub, runs, cur);
            } else {
                flush(runs, cur);
                if r.min >= 1 {
                    collect_runs(&r.sub, runs, cur);
                    flush(runs, cur);
                }
            }
        }
    }
}

/// Tokens too common in URLs to key a rule by.
const UBIQUITOUS: [&str; 8] = ["http", "https", "www", "com", "net", "org", "html", "php"];

/// The longest alphanumeric run (3+ bytes) inside a required literal that is bounded on both
/// sides by non-alphanumeric characters of the same literal: it must appear as a whole URL token.
fn best_token(runs: &[Vec<u8>]) -> Option<String> {
    let mut best: Option<&[u8]> = None;
    for l in runs {
        let mut i = 0;
        while i < l.len() {
            if !l[i].is_ascii_alphanumeric() {
                i += 1;
                continue;
            }
            let s = i;
            while i < l.len() && l[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let t = &l[s..i];
            if s > 0
                && i < l.len()
                && t.len() >= 3
                && !UBIQUITOUS.iter().any(|u| u.as_bytes() == t)
                && best.is_none_or(|b| t.len() > b.len())
            {
                best = Some(t);
            }
        }
    }
    best.map(|b| String::from_utf8_lossy(b).into_owned())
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

/// JavaScript's `\s`: tab, LF, VT, FF, CR, space, NBSP, U+1680, U+2000-200A, U+2028, U+2029,
/// U+202F, U+205F, U+3000, U+FEFF. (Rust's differs: it has U+0085 and lacks U+FEFF.)
const JS_SPACE: &str = "\\t\\n\\x0B\\x0C\\r \\x{A0}\\x{1680}\\x{2000}-\\x{200A}\\x{2028}\\x{2029}\\x{202F}\\x{205F}\\x{3000}\\x{FEFF}";

/// Rewrite JavaScript's meaning into the engines' syntax: `\d`, `\w`/`\W`, `\s`/`\S`, `\b`/`\B`,
/// `.`, `[^]`, `\uXXXX`, `\cX`, and a hyphen right after (or before) a class escape in a class
/// (`[\w-.]`: JS reads the hyphen as a literal). `fancy` spells `\b` with look-arounds, because
/// `fancy-regex` does not parse `(?-u:…)`.
///
/// Known differences that stay (all need the `u`-less JS model of UTF-16 code units, which the
/// engines do not have): `i` folds with Unicode simple case folding (so `ſ` and the Kelvin sign
/// match `s` and `k`; JS without `u` does not); `{N}` and `.` count code points, JS counts UTF-16
/// units, so a character outside the BMP is one here and two there. Both only show on non-ASCII
/// input, and no pattern in the owner's lists depends on them. A pattern that is exactly "any
/// character, `n` or more times" is the exception: it is counted in UTF-16 units like JS.
pub(crate) fn js_translate(src: &str, dotall: bool, fancy: bool) -> String {
    const WB: &str = "(?:(?<=[0-9A-Za-z_])(?![0-9A-Za-z_])|(?<![0-9A-Za-z_])(?=[0-9A-Za-z_]))";
    const NWB: &str = "(?:(?<=[0-9A-Za-z_])(?=[0-9A-Za-z_])|(?<![0-9A-Za-z_])(?![0-9A-Za-z_]))";
    let cs: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len() + 16);
    let (mut i, mut in_class) = (0, false);
    // The last thing written into the current class was a class escape (`\w`, ...).
    let mut after_escape = false;
    let hex4 = |s: &[char]| -> Option<u32> {
        (s.len() == 4 && s.iter().all(char::is_ascii_hexdigit))
            .then(|| u32::from_str_radix(&s.iter().collect::<String>(), 16).ok())
            .flatten()
    };
    let is_class_escape = |s: &[char]| matches!(s, ['\\', 'd' | 'D' | 'w' | 'W' | 's' | 'S', ..]);
    while i < cs.len() {
        let c = cs[i];
        i += 1;
        let was_escape = std::mem::take(&mut after_escape);
        match c {
            '\\' => {
                let Some(&d) = cs.get(i) else {
                    out.push('\\');
                    break;
                };
                i += 1;
                match d {
                    'd' if in_class => {
                        out.push_str("0-9");
                        after_escape = true;
                    }
                    'd' => out.push_str("[0-9]"),
                    'D' if in_class => {
                        out.push_str("[^0-9]");
                        after_escape = true;
                    }
                    'D' => out.push_str("[^0-9]"),
                    'w' if in_class => {
                        out.push_str("0-9A-Za-z_");
                        after_escape = true;
                    }
                    'w' => out.push_str("[0-9A-Za-z_]"),
                    'W' if in_class => {
                        out.push_str("[^0-9A-Za-z_]");
                        after_escape = true;
                    }
                    'W' => out.push_str("[^0-9A-Za-z_]"),
                    's' if in_class => {
                        out.push_str(JS_SPACE);
                        after_escape = true;
                    }
                    's' => {
                        out.push('[');
                        out.push_str(JS_SPACE);
                        out.push(']');
                    }
                    'S' if in_class => {
                        out.push_str("[^");
                        out.push_str(JS_SPACE);
                        out.push(']');
                        after_escape = true;
                    }
                    'S' => {
                        out.push_str("[^");
                        out.push_str(JS_SPACE);
                        out.push(']');
                    }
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
            // Annex B: a hyphen next to a class escape is a literal, never a range.
            '-' if in_class && (was_escape || is_class_escape(&cs[i..])) => out.push_str("\\-"),
            '.' if !in_class && !dotall => out.push_str("[^\\n\\r\\x{2028}\\x{2029}]"),
            c => out.push(c),
        }
    }
    out
}

fn tripped(t: &AtomicU32) {
    t.fetch_add(1, Ordering::Relaxed);
}

// ----- the lazily compiled cache ---------------------------------------------------------------

struct Entry {
    id: u64,
    val: Arc<dyn Any + Send + Sync>,
    bytes: usize,
    tick: u64,
}

#[derive(Default)]
struct Lru {
    entries: Vec<Entry>,
    used: usize,
    tick: u64,
}

static LRU: Mutex<Lru> = Mutex::new(Lru {
    entries: Vec::new(),
    used: 0,
    tick: 0,
});
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

impl Lru {
    fn get(&mut self, id: u64) -> Option<Arc<dyn Any + Send + Sync>> {
        self.tick += 1;
        let t = self.tick;
        self.entries.iter_mut().find(|e| e.id == id).map(|e| {
            e.tick = t;
            e.val.clone()
        })
    }
    fn insert(&mut self, id: u64, val: Arc<dyn Any + Send + Sync>, bytes: usize, cap: usize) {
        self.tick += 1;
        self.remove(id);
        // Least recently used first, until the new one fits (it always stays).
        while self.used + bytes > cap && !self.entries.is_empty() {
            let k = (0..self.entries.len())
                .min_by_key(|&k| self.entries[k].tick)
                .unwrap_or(0);
            self.used -= self.entries.remove(k).bytes;
        }
        self.used += bytes;
        self.entries.push(Entry {
            id,
            val,
            bytes,
            tick: self.tick,
        });
    }
    fn remove(&mut self, id: u64) {
        if let Some(k) = self.entries.iter().position(|e| e.id == id) {
            self.used -= self.entries.remove(k).bytes;
        }
    }
}

/// A pattern kept as source until first use.
#[derive(Debug)]
struct LazyRe<R> {
    id: u64,
    src: String,
    flags: JsFlags,
    count_ok: bool,
    /// Ladder position to start compiling at, and the bytes it is accounted for: the compiled
    /// form (`cost`) plus the lazy-DFA caches the threads running it can grow (`caches`).
    first_rung: usize,
    cost: usize,
    caches: usize,
    /// What is known of an input without compiling (see [`Front`]); also handed to the compile.
    front: Option<Front>,
    trips: Arc<AtomicU32>,
    /// Held while this pattern compiles, so two threads compile it once; the cache lock is not.
    gate: Mutex<()>,
    compiles: AtomicU32,
    _r: PhantomData<fn() -> R>,
}

impl<R> Drop for LazyRe<R> {
    fn drop(&mut self) {
        LRU.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(self.id);
    }
}

impl<R: Fast> LazyRe<R> {
    fn cached(&self) -> Option<Arc<Engine<R>>> {
        let v = LRU
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(self.id)?;
        v.downcast::<Engine<R>>().ok()
    }

    /// The compiled pattern. A request with no allowance left compiles nothing; one whose
    /// compile (or wait for another thread's) uses up the allowance still leaves the pattern
    /// cached for the next request, but gets `None`: the rule is absent for it.
    fn get(&self, budget: &mut Budget) -> Option<Arc<Engine<R>>> {
        if let Some(e) = self.cached() {
            return Some(e);
        }
        if budget.exhausted() {
            return None;
        }
        let t = Instant::now();
        let e = self.compile();
        budget.spend(t.elapsed());
        if budget.exhausted() {
            tripped(&self.trips);
            return None;
        }
        e
    }

    fn compile(&self) -> Option<Arc<Engine<R>>> {
        let _gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = self.cached() {
            return Some(e);
        }
        let built = build_engine::<R>(
            &self.src,
            &self.flags,
            &self.trips,
            self.count_ok,
            self.first_rung,
            self.front.as_ref(),
        )
        .ok()?;
        self.compiles.fetch_add(1, Ordering::Relaxed);
        let e = Arc::new(built.engine);
        LRU.lock().unwrap_or_else(PoisonError::into_inner).insert(
            self.id,
            e.clone(),
            self.cost + self.caches,
            cache_cap(),
        );
        Some(e)
    }
}

// Tests keep one more field in a resident engine (`Fallback::pre_src`).
#[cfg_attr(test, allow(clippy::large_enum_variant))]
enum Slot<R> {
    Ready(Engine<R>),
    Lazy(Arc<LazyRe<R>>),
}

impl<R> std::fmt::Debug for Slot<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Slot::Ready(_) => f.write_str("Ready"),
            Slot::Lazy(_) => f.write_str("Lazy"),
        }
    }
}

enum Got<'a, R> {
    Ready(&'a Engine<R>),
    Cached(Arc<Engine<R>>),
}

impl<R> Deref for Got<'_, R> {
    type Target = Engine<R>;
    fn deref(&self) -> &Engine<R> {
        match self {
            Got::Ready(e) => e,
            Got::Cached(a) => a,
        }
    }
}

/// A pattern that needs more than the plain engine (size retry or backtracking), compiled or
/// lazily compiled, and what is known of it.
#[derive(Debug)]
struct Re<R> {
    slot: Slot<R>,
    tier: u8,
    min_len: usize,
    facts: Facts,
    caps: usize,
    trips: Arc<AtomicU32>,
}

/// A plain pattern sits inline (no pointer to chase per match); a gated one is shared.
#[derive(Debug, Clone)]
enum Inner<R> {
    Plain(R),
    Gated(Arc<Re<R>>),
}

impl<R: Fast> Inner<R> {
    fn new(src: &str, f: JsFlags, count_ok: bool) -> Result<Self, String> {
        let trips = Arc::new(AtomicU32::new(0));
        let b = build_engine::<R>(src, &f, &trips, count_ok, 0, None)?;
        let slot = if b.cost > EAGER_BYTES {
            // Validated; the compiled form is not kept, but what can be said about an input
            // without it is (a few KB: it is what keeps a heavy pattern off the compiler).
            let front = b.pre.as_deref().and_then(|p| Front::build(p, &f));
            if b.cost > cache_cap() / 2 {
                COLLECT.with(|c| {
                    if let Some(v) = c.borrow_mut().as_mut() {
                        v.heavy.push(b.cost);
                    }
                });
            }
            Slot::Lazy(Arc::new(LazyRe {
                id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                src: src.to_string(),
                flags: f,
                count_ok,
                first_rung: RUNGS.iter().position(|&r| r == b.cost).map_or(0, |p| p + 1),
                cost: b.cost,
                caches: dfa_caches(b.regexes, f.dfa_limit.unwrap_or(TIER2_DFA)),
                front,
                trips: trips.clone(),
                gate: Mutex::new(()),
                compiles: AtomicU32::new(0),
                _r: PhantomData,
            }))
        } else {
            match b.engine {
                Engine::Fast(r) if b.tier == 1 => return Ok(Self::Plain(r)),
                e => Slot::Ready(e),
            }
        };
        Ok(Self::Gated(Arc::new(Re {
            slot,
            tier: b.tier,
            min_len: b.facts.min_len,
            facts: b.facts,
            caps: b.caps,
            trips,
        })))
    }

    fn gated(&self) -> Option<&Re<R>> {
        match self {
            Self::Gated(g) => Some(g),
            Self::Plain(_) => None,
        }
    }

    fn caps(&self) -> usize {
        match self {
            Self::Plain(r) => r.caps_len(),
            Self::Gated(g) => g.caps,
        }
    }
}

impl<R: Fast> Re<R> {
    /// The engine; a lazy pattern is compiled for it, on `budget`'s account.
    fn engine(&self, budget: &mut Budget) -> Option<Got<'_, R>> {
        match &self.slot {
            Slot::Ready(e) => Some(Got::Ready(e)),
            Slot::Lazy(l) => l.get(budget).map(Got::Cached),
        }
    }

    fn lazy(&self) -> bool {
        matches!(self.slot, Slot::Lazy(_))
    }

    /// The engine if it is resident now; a lazy pattern is not compiled for it (tests).
    #[cfg(test)]
    fn resident(&self) -> Option<Got<'_, R>> {
        match &self.slot {
            Slot::Ready(e) => Some(Got::Ready(e)),
            Slot::Lazy(l) => l.cached().map(Got::Cached),
        }
    }

    /// What a lazy pattern says of `s` without being compiled.
    fn front(&self) -> Option<&Front> {
        match &self.slot {
            Slot::Lazy(l) => l.front.as_ref(),
            Slot::Ready(_) => None,
        }
    }
}

/// Upper bound of the lazy-DFA caches the worker threads grow while running a pattern of
/// `regexes` regexes (each thread keeps one cache of up to `dfa` bytes per regex).
fn dfa_caches(regexes: usize, dfa: usize) -> usize {
    static THREADS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let t = *THREADS.get_or_init(|| {
        std::thread::available_parallelism().map_or(4, |n| n.get().min(MAX_CACHE_THREADS))
    });
    regexes.saturating_mul(dfa).saturating_mul(t)
}

/// Threads counted for the lazy-DFA caches of one cached pattern.
const MAX_CACHE_THREADS: usize = 8;

/// Does `s` contain every run (ASCII case-insensitively)? Necessary for a match.
fn has_runs(s: &str, runs: &[Box<[u8]>]) -> bool {
    let h = s.as_bytes();
    runs.iter()
        .all(|r| h.windows(r.len()).any(|w| w.eq_ignore_ascii_case(r)))
}

fn utf16_at_least(s: &str, n: usize) -> bool {
    let mut k = 0usize;
    for c in s.chars() {
        k += c.len_utf16();
        if k >= n {
            return true;
        }
    }
    n == 0
}

/// A regular expression over `&str`.
#[derive(Debug, Clone)]
pub struct JsRegex(Inner<regex::Regex>);

impl JsRegex {
    /// Build with the tiers described in the module docs. A plain syntax error is returned as
    /// the `regex` crate reports it; the other failures are plain-words sentences.
    pub fn new(src: &str, f: JsFlags) -> Result<Self, String> {
        Inner::new(src, f, true).map(Self)
    }

    /// Uses the backtracking engine?
    pub fn is_fallback(&self) -> bool {
        self.0.gated().is_some_and(|g| g.tier == 3)
    }

    /// Needs more than the plain engine (size retry or backtracking): the index keeps such a
    /// rule out of its hot buckets and tests it last.
    pub fn is_gated(&self) -> bool {
        self.0.gated().is_some()
    }

    /// Compiled on first use (and evictable) instead of resident?
    pub fn is_lazy(&self) -> bool {
        self.0.gated().is_some_and(Re::lazy)
    }

    /// Fewest bytes a match has: a shorter input cannot match.
    pub fn min_len(&self) -> usize {
        self.0.gated().map_or(0, |g| g.min_len)
    }

    /// A lowercase URL token every match contains (for bucketing), if there is a rare one.
    pub fn token(&self) -> Option<&str> {
        self.0.gated()?.facts.token.as_deref()
    }

    /// Times a match was given up (backtrack limit or budget); 0 for fast patterns.
    pub fn trips(&self) -> u32 {
        self.0
            .gated()
            .map_or(0, |g| g.trips.load(Ordering::Relaxed))
    }

    /// Bytes of the start gate's table (0: none).
    #[cfg(test)]
    pub fn gate_bytes(&self) -> usize {
        let Some(e) = self.0.gated().and_then(Re::resident) else {
            return 0;
        };
        match &*e {
            Engine::Fancy(fb) => fb.gate.as_ref().map_or(0, |g| g.dfa.memory_usage()),
            _ => 0,
        }
    }

    /// Times the backtracking engine ran (not the prefilter, not a refusal).
    #[cfg(test)]
    pub fn engine_runs(&self) -> u32 {
        let Some(e) = self.0.gated().and_then(Re::resident) else {
            return 0;
        };
        match &*e {
            Engine::Fancy(fb) => fb.runs.load(Ordering::Relaxed),
            _ => 0,
        }
    }

    /// How often the lazy form was compiled (0 when resident).
    #[cfg(test)]
    pub fn compiles(&self) -> u32 {
        match self.0.gated().map(|g| &g.slot) {
            Some(Slot::Lazy(l)) => l.compiles.load(Ordering::Relaxed),
            _ => 0,
        }
    }

    /// Cheap necessary condition: false proves there is no match. Always true for plain
    /// patterns and for backtracking ones without a gate or prefilter. A lazy pattern answers
    /// from its resident front, without compiling.
    pub fn may_match(&self, s: &str) -> bool {
        match self.0.gated() {
            Some(g) => match &g.slot {
                Slot::Ready(Engine::Fancy(fb)) => {
                    if fb.gate.is_some() || fb.prefilter.is_some() {
                        stat_rule!(g);
                    }
                    fb.may_match(s)
                }
                Slot::Lazy(l) => l.front.as_ref().is_none_or(|f| {
                    stat_rule!(g);
                    f.may_match(s)
                }),
                _ => true,
            },
            None => true,
        }
    }

    /// Does the pattern match `s`? `None`: given up (step limit or `budget`); the caller treats
    /// the rule as absent, whether or not its condition is negated.
    #[inline]
    pub fn try_match(&self, s: &str, budget: &mut Budget) -> Option<bool> {
        match &self.0 {
            Inner::Plain(r) => Some(r.is_match(s)),
            Inner::Gated(g) => Self::run(g, s, budget, true),
        }
    }

    /// [`Self::try_match`] when the caller already ran [`Self::may_match`] on `s`.
    #[inline]
    pub fn try_match_prefiltered(&self, s: &str, budget: &mut Budget) -> Option<bool> {
        match &self.0 {
            Inner::Plain(r) => Some(r.is_match(s)),
            Inner::Gated(g) => Self::run(g, s, budget, false),
        }
    }

    #[inline(never)]
    fn run(g: &Re<regex::Regex>, s: &str, budget: &mut Budget, prefilter: bool) -> Option<bool> {
        if s.len() < g.min_len {
            return Some(false);
        }
        // Not compiled yet (or evicted): what the resident front and the literals every match
        // has say must pass before it is worth compiling, and again every time after (a
        // caller that ran `may_match` made the front walk twice, on an accepted URL only).
        if g.lazy() {
            if g.front().is_some_and(|f| !f.may_match(s)) {
                return Some(false);
            }
            if !has_runs(s, &g.facts.runs) {
                return Some(false);
            }
        }
        let e = g.engine(budget)?;
        match &*e {
            Engine::Fast(r) => {
                stat!(1);
                Some(r.is_match(s))
            }
            Engine::Count(n) => Some(utf16_at_least(s, *n)),
            Engine::Fancy(fb) => {
                // The caller's `may_match` (or the front above) covered a lazy pattern that has a
                // front; one without a front is tested by its own gate or prefilter.
                let need = if g.lazy() {
                    g.front().is_none()
                } else {
                    prefilter
                };
                if need && !fb.may_match(s) {
                    return Some(false);
                }
                stat!(2);
                if g.lazy() {
                    stat!(4);
                }
                if !budget.charge() {
                    tripped(&fb.trips);
                    return None;
                }
                fb.runs.fetch_add(1, Ordering::Relaxed);
                match fb.re.is_match(s) {
                    Ok(m) => Some(m),
                    Err(_) => {
                        tripped(&fb.trips);
                        None
                    }
                }
            }
        }
    }

    /// [`Self::try_match`] with a fresh [`Budget`], a give-up read as "no match".
    #[inline]
    pub fn is_match(&self, s: &str) -> bool {
        match &self.0 {
            Inner::Plain(r) => r.is_match(s),
            Inner::Gated(g) => Self::run(g, s, &mut Budget::new(), true).unwrap_or(false),
        }
    }

    /// Text of capture group `n` of the first match; `None` for no match and for given up.
    pub fn group(&self, s: &str, n: usize) -> Option<String> {
        let g = match &self.0 {
            Inner::Plain(r) => return Some(r.captures(s)?.get(n)?.as_str().to_string()),
            Inner::Gated(g) => g,
        };
        if s.len() < g.min_len || g.front().is_some_and(|f| !f.may_match(s)) {
            return None;
        }
        let e = g.engine(&mut Budget::new())?;
        match &*e {
            Engine::Fast(r) => Some(r.captures(s)?.get(n)?.as_str().to_string()),
            Engine::Count(_) => None,
            Engine::Fancy(fb) => {
                if !fb.may_match(s) {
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
}

impl Fallback {
    /// The whole replaced text, or `None` for "no match" and for "given up". A body over
    /// [`WINDOW`] is searched one window at a time (a failed search walks to the end of what it
    /// is given), so a match longer than half a window is not found there; on smaller bodies
    /// the whole text is one window.
    fn replace_all(
        &self,
        text: &str,
        tpl: &str,
        budget: &mut Budget,
        global: bool,
    ) -> Option<String> {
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
            let whole = text.len() - start <= WINDOW;
            let end = if whole {
                text.len()
            } else {
                floor_boundary(text, start + WINDOW)
            };
            // The window ends at `end`: look-behind still sees what precedes `start`, but
            // `$` and look-ahead would see a false end of text there, so a match that gets
            // that close to it is not trusted.
            let caps = match self.re.captures_from_pos(&text[..end], start) {
                Ok(c) => c,
                Err(_) => {
                    tripped(&self.trips);
                    return None;
                }
            };
            let m = match caps.as_ref().and_then(|c| c.get(0)) {
                Some(m) if whole || m.end().saturating_add(self.look) <= end => m,
                _ if whole => break,
                _ => {
                    pos = ceil_boundary(text, start + WINDOW / 2);
                    continue;
                }
            };
            let caps = caps?;
            any = true;
            out.push_str(&text[last..m.start()]);
            caps.expand(tpl, &mut out);
            last = m.end();
            pos = m.end();
            if !global {
                break;
            }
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

fn floor_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_boundary(s: &str, mut i: usize) -> usize {
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i.min(s.len() + 1)
}

/// A regular expression over bytes (`$replace` bodies). The backtracking tier needs valid UTF-8
/// and leaves other bodies untouched.
#[derive(Debug, Clone)]
pub struct JsBytesRegex(Inner<regex::bytes::Regex>);

impl JsBytesRegex {
    pub fn new(src: &str, f: JsFlags) -> Result<Self, String> {
        Inner::new(src, f.body(), false).map(Self)
    }

    pub fn captures_len(&self) -> usize {
        self.0.caps()
    }

    #[cfg(test)]
    pub fn is_lazy(&self) -> bool {
        self.0.gated().is_some_and(Re::lazy)
    }

    /// Replace the matches of `body` with `tpl`: every match when `global`, else the first.
    /// A backtracking pattern spends `budget`; when it runs out or a match hits the step limit,
    /// `body` is returned untouched.
    pub fn replace<'a>(
        &self,
        body: &'a [u8],
        tpl: &[u8],
        budget: &mut Budget,
        global: bool,
    ) -> Cow<'a, [u8]> {
        let g = match &self.0 {
            Inner::Plain(r) if global => return r.replace_all(body, tpl),
            Inner::Plain(r) => return r.replacen(body, 1, tpl),
            Inner::Gated(g) => g,
        };
        // A lazy pattern is not compiled for a body its front rules out.
        if let (Some(f), Ok(text)) = (g.front(), std::str::from_utf8(body)) {
            if !f.may_match(text) {
                return Cow::Borrowed(body);
            }
        }
        let Some(e) = g.engine(budget) else {
            return Cow::Borrowed(body);
        };
        match &*e {
            Engine::Fast(r) if global => r.replace_all(body, tpl),
            Engine::Fast(r) => r.replacen(body, 1, tpl),
            Engine::Count(_) => Cow::Borrowed(body),
            Engine::Fancy(fb) => {
                let (Ok(text), Ok(tpl)) = (std::str::from_utf8(body), std::str::from_utf8(tpl))
                else {
                    return Cow::Borrowed(body);
                };
                match fb.replace_all(text, tpl, budget, global) {
                    Some(s) => Cow::Owned(s.into_bytes()),
                    None => Cow::Borrowed(body),
                }
            }
        }
    }
}
