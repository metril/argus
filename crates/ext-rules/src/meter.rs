//! The time and work allowance of one parsed-document filtering.
//!
//! The parsed-document filters run on a page's markup, which the page's author controls. Every
//! loop that walks the document (parsing, selector matching, the operator tasks, XPath, text and
//! markup collection) charges its steps to a [`Meter`]; when the allowance or the deadline is
//! used up the whole filtering is abandoned and the document passes through unfiltered. Nothing
//! here catches a panic (release builds abort on one): the code is written so that none can happen.

use std::time::{Duration, Instant};

/// Why a document was not filtered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// The element tree is nested deeper than [`Limits::max_depth`].
    TooDeep,
    /// The document has more nodes than [`Limits::max_nodes`].
    TooLarge,
    /// The deadline passed, or the work allowance ran out.
    TimedOut,
}

impl Skip {
    /// A short stable label (a metric key).
    pub fn label(self) -> &'static str {
        match self {
            Skip::TooDeep => "too_deep",
            Skip::TooLarge => "too_large",
            Skip::TimedOut => "timed_out",
        }
    }

    /// A sentence for the log.
    pub fn reason(self) -> String {
        match self {
            Skip::TooDeep => format!(
                "the document nests elements deeper than {} levels",
                Limits::MAX_DEPTH
            ),
            Skip::TooLarge => format!("the document has more than {} nodes", Limits::MAX_NODES),
            Skip::TimedOut => "the filters did not finish within their time allowance".into(),
        }
    }
}

/// What one filtering may spend.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Work stops (the document is skipped) when this instant passes.
    pub deadline: Instant,
    /// Deepest element nesting accepted (Blink caps its tree at 512 too).
    pub max_depth: usize,
    /// Most nodes (elements, text, comments) the parsed tree may hold.
    pub max_nodes: usize,
    /// Steps of work (about ten nanoseconds each) before the document is skipped.
    pub max_work: u64,
}

impl Limits {
    /// The element nesting the filters accept.
    pub const MAX_DEPTH: usize = 512;
    /// The node count the filters accept (a real 3 MiB page holds well under 200 thousand).
    pub const MAX_NODES: usize = 500_000;
    /// Work allowance (about two seconds of steps).
    pub const MAX_WORK: u64 = 200_000_000;

    /// The default limits with a deadline `within` from now.
    pub fn within(d: Duration) -> Self {
        Limits {
            deadline: Instant::now() + d,
            max_depth: Self::MAX_DEPTH,
            max_nodes: Self::MAX_NODES,
            max_work: Self::MAX_WORK,
        }
    }
}

/// Counts work against [`Limits`]. Once it has said stop it keeps saying stop.
#[derive(Debug)]
pub struct Meter {
    deadline: Instant,
    left: u64,
    since_clock: u64,
    stopped: Option<Skip>,
}

/// Steps between two reads of the clock.
const CLOCK_EVERY: u64 = 2048;

impl Meter {
    pub fn new(l: &Limits) -> Self {
        Meter {
            deadline: l.deadline,
            left: l.max_work,
            since_clock: 0,
            stopped: None,
        }
    }

    /// Spend `n` steps. `false`: stop now (the allowance or the deadline is gone).
    #[inline]
    pub fn charge(&mut self, n: u64) -> bool {
        if self.stopped.is_some() {
            return false;
        }
        if n > self.left {
            self.left = 0;
            self.stopped = Some(Skip::TimedOut);
            return false;
        }
        self.left -= n;
        self.since_clock += n;
        if self.since_clock >= CLOCK_EVERY {
            self.since_clock = 0;
            if Instant::now() >= self.deadline {
                self.stopped = Some(Skip::TimedOut);
                return false;
            }
        }
        true
    }

    /// Stop for `why`.
    pub fn stop(&mut self, why: Skip) {
        self.stopped.get_or_insert(why);
    }

    #[inline]
    pub fn is_stopped(&self) -> bool {
        self.stopped.is_some()
    }

    /// `Err` once stopped.
    pub fn check(&self) -> Result<(), Skip> {
        match self.stopped {
            Some(s) => Err(s),
            None => Ok(()),
        }
    }

    /// Read the clock now (for the places that did not charge enough to reach it).
    pub fn poll(&mut self) -> bool {
        self.since_clock = CLOCK_EVERY;
        self.charge(0)
    }
}
