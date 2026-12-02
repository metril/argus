//! Streaming body assembly: peek, decide, transform, re-encode.

use super::budget::{self, Charge};
use super::charset::{self, Detected};
use super::codec::{decode_chain, Coding, DynBufRead, Encoder};
use super::html::{sniff_html, sniff_prefix, RewriteStage, Sniff};
use super::{BodyTransform, HtmlPlan};
use crate::inject::{full_body, ProxyBody};
use bytes::Bytes;
use futures_util::stream::{self, BoxStream};
use futures_util::{FutureExt, Stream, StreamExt};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use parking_lot::Mutex;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::AsyncBufReadExt;
use tokio_util::io::StreamReader;

/// Decoded bytes inspected before deciding (charset prescan window).
const PEEK_LEN: usize = charset::PRESCAN_LEN;
/// Longest the first window waits for more bytes once some content has arrived.
const PEEK_WAIT: Duration = Duration::from_millis(250);
/// Yield to the scheduler after this many bytes of CPU-bound work.
const YIELD_EVERY: usize = 256 * 1024;

/// Largest decoded document buffered for body transforms / content-dependent removals: the
/// body-transform cap setting ([`ext_rules::body_cap`], 10 MiB by default).
fn max_html_buffer() -> usize {
    ext_rules::body_cap()
}

/// Bodies of at least this many bytes are transformed on the blocking pool, not on the async
/// worker that polls the connection.
const OFF_WORKER_MIN: usize = 1024 * 1024;

/// Largest decoded document the parsed-document HTML filters (`##^` with operators, `$$` with
/// ancestor context) will take. Beyond it the document is passed on without them and the skip is
/// logged and counted ([`dom_skipped_total`]). Memory per such document: the raw bytes and their
/// UTF-8 text (two copies), the parsed tree and the serialised result. The tree and the result
/// were measured at 13 times the document for a text-heavy page and 22 times for the densest
/// markup there is (a seven-byte element per seven bytes; `ext-rules` test `htmlfilter_memory`):
/// a 3 MiB document takes at most about 65 MiB, and [`DOM_SLOTS`] documents at a time bound the total at
/// about 200 MiB.
pub const MAX_DOM_DOCUMENT: usize = 3 * 1024 * 1024;
/// Parsed-document filterings running at once; the next one waits.
const DOM_SLOTS: usize = 3;
/// Documents that may wait for a slot (each holds its buffered body, at most 3 MiB). One more is
/// passed through unfiltered at once.
const DOM_WAITERS: usize = 8;
/// Longest a document waits for a slot before it is passed through unfiltered.
const DOM_ACQUIRE: Duration = Duration::from_millis(1000);
/// Time one filtering may run (parse, evaluation and serialisation; the work checks the clock
/// itself, see `ext_rules::htmlfilter::Limits`).
const DOM_JOB: Duration = Duration::from_millis(2000);
/// How long past [`DOM_JOB`] the caller waits for the job before it gives the page up (the job
/// stops itself at its deadline; this is only a backstop).
const DOM_JOIN_GRACE: Duration = Duration::from_millis(1000);

static DOM_DOCS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static DOM_SKIPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Why a document went through without its parsed-document filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipKind {
    /// Larger than [`MAX_DOM_DOCUMENT`], or more nodes than the parser accepts.
    TooLarge,
    /// Elements nested deeper than the parser accepts.
    TooDeep,
    /// The filters ran out of time (or the allowance of work), or no slot came free in time.
    TimedOut,
    /// Every slot was busy and the waiting line was full.
    Busy,
    /// Not in an encoding the filters can take, or bytes invalid in it.
    Encoding,
    /// The filter job did not finish (the runtime was shutting down).
    Failed,
}

impl SkipKind {
    pub const ALL: [SkipKind; 6] = [
        SkipKind::TooLarge,
        SkipKind::TooDeep,
        SkipKind::TimedOut,
        SkipKind::Busy,
        SkipKind::Encoding,
        SkipKind::Failed,
    ];

    /// A stable name (metric key, API field).
    pub fn label(self) -> &'static str {
        match self {
            SkipKind::TooLarge => "too_large",
            SkipKind::TooDeep => "too_deep",
            SkipKind::TimedOut => "timed_out",
            SkipKind::Busy => "busy",
            SkipKind::Encoding => "encoding",
            SkipKind::Failed => "failed",
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// A document that was not filtered, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomSkipped {
    pub kind: SkipKind,
    pub why: String,
}

static DOM_SKIPS_BY_KIND: [std::sync::atomic::AtomicU64; 6] = [
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
];

/// Count a skipped document and return its report.
fn skipped(kind: SkipKind, why: impl Into<String>) -> DomSkipped {
    DOM_SKIPPED.fetch_add(1, Ordering::Relaxed);
    DOM_SKIPS_BY_KIND[kind.index()].fetch_add(1, Ordering::Relaxed);
    DomSkipped {
        kind,
        why: why.into(),
    }
}

/// Documents that went through the parsed-document HTML filters since start.
pub fn dom_documents_total() -> u64 {
    DOM_DOCS.load(Ordering::Relaxed)
}

/// Documents whose parsed-document HTML filters were skipped (too large, too deep, too slow, no
/// free slot, or in an encoding the filters cannot take) since start.
pub fn dom_skipped_total() -> u64 {
    DOM_SKIPPED.load(Ordering::Relaxed)
}

/// [`dom_skipped_total`] by reason.
pub fn dom_skipped_by_kind() -> Vec<(SkipKind, u64)> {
    SkipKind::ALL
        .iter()
        .map(|&k| (k, DOM_SKIPS_BY_KIND[k.index()].load(Ordering::Relaxed)))
        .collect()
}

/// Tell the process-wide fault tracker that a document of `host` was skipped for `kind`: it is
/// counted in the stats API (`faults.html_filter_skips`) and the rate-limited log summary names
/// the host that had the most.
pub fn note_host_skip(host: &str, kind: SkipKind) {
    use common::faults::Fault;
    let f = match kind {
        SkipKind::TooLarge => Fault::HtmlSkipTooLarge,
        SkipKind::TooDeep => Fault::HtmlSkipTooDeep,
        SkipKind::TimedOut => Fault::HtmlSkipTimedOut,
        SkipKind::Busy => Fault::HtmlSkipBusy,
        SkipKind::Encoding => Fault::HtmlSkipEncoding,
        SkipKind::Failed => Fault::HtmlSkipFailed,
    };
    common::faults::note(f, host);
}

/// What the parsed-document HTML filters did to one response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomReport {
    /// Elements removed.
    pub removed: usize,
    /// Why the filters were not applied to a document they matched (never silent: the caller
    /// logs it).
    pub skipped: Option<DomSkipped>,
}

static PEAK_BUFFERED: AtomicUsize = AtomicUsize::new(0);
static OVER_CAP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static OVER_BUDGET: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Why a response was left as the origin sent it although a rule wanted its body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The decoded body is larger than the body cap (`len` is what was read when it was given up).
    OverCap { len: usize, cap: usize },
    /// The global rewrite memory budget could not cover another step.
    OverBudget,
}

impl std::fmt::Display for SkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SkipReason::OverCap { len, cap } => write!(
                f,
                "too large to rewrite ({:.1} MB > {:.1} MB)",
                *len as f64 / 1e6,
                *cap as f64 / 1e6
            ),
            SkipReason::OverBudget => f.write_str("rewrite memory budget exhausted"),
        }
    }
}

/// How many responses were left untouched because the global rewrite memory budget was spent.
pub fn over_budget_total() -> u64 {
    OVER_BUDGET.load(Ordering::Relaxed)
}

fn note_over_budget() {
    OVER_BUDGET.fetch_add(1, Ordering::Relaxed);
}

/// Say (log and count) that the body rules of a response from `host` did not run, when the size
/// cap or the memory budget was why. Counted in the stats API as `faults.rewrite_skips`; the
/// rate-limited log summary names the host.
pub fn note_skip(host: &str, why: Option<SkipReason>) {
    use common::faults::Fault;
    let Some(why) = why else { return };
    tracing::info!(host = %host, "Response left as the origin sent it: {why}");
    common::faults::note(
        match why {
            SkipReason::OverCap { .. } => Fault::RewriteSkipOverCap,
            SkipReason::OverBudget => Fault::RewriteSkipOverBudget,
        },
        host,
    );
}

/// A response body that keeps its memory charge until it is sent (or dropped).
struct Held {
    inner: ProxyBody,
    _charge: Charge,
}

impl hyper::body::Body for Held {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

fn hold(body: ProxyBody, charge: Charge) -> ProxyBody {
    if charge.bytes() == 0 {
        return body;
    }
    BodyExt::boxed_unsync(Held {
        inner: body,
        _charge: charge,
    })
}

/// The origin's bytes as they came, the memory charge released once the peeked part is replayed.
fn untouched(raw: SharedRaw, mut charge: Charge, why: Option<SkipReason>) -> Outcome {
    charge.shrink_to(raw.recorded_len());
    Outcome::Untouched(raw.replay_with(charge), why)
}

/// `t.apply(&body)` on the blocking pool for a large body (inline for a small one); the body comes
/// back with the result.
async fn apply_transform(t: &Arc<dyn BodyTransform>, body: Vec<u8>) -> (Vec<u8>, Option<Vec<u8>>) {
    if body.len() < OFF_WORKER_MIN {
        let r = t.apply(&body);
        return (body, r);
    }
    let t2 = t.clone();
    let kept = Arc::new(body);
    let job = kept.clone();
    let joined = tokio::task::spawn_blocking(move || t2.apply(&job)).await;
    let body = Arc::try_unwrap(kept).unwrap_or_else(|a| (*a).clone());
    (body, joined.unwrap_or(None))
}

/// How many responses were left untouched (by a body transform or content-dependent removal)
/// because their decoded body exceeded the size cap.
pub fn over_cap_total() -> u64 {
    OVER_CAP.load(Ordering::Relaxed)
}

fn note_over_cap() {
    OVER_CAP.fetch_add(1, Ordering::Relaxed);
}

/// Largest number of body bytes any rewrite stage held at once since the last
/// [`reset_peak_buffered`] (input window + output window; fixed-size codec buffers excluded).
pub fn peak_buffered_bytes() -> usize {
    PEAK_BUFFERED.load(Ordering::Relaxed)
}

/// Reset the gauge (tests).
pub fn reset_peak_buffered() {
    PEAK_BUFFERED.store(0, Ordering::Relaxed);
}

fn note_buffered(n: usize) {
    PEAK_BUFFERED.fetch_max(n, Ordering::Relaxed);
}

/// The upstream body stream, shared so that the original bytes consumed while peeking can be
/// replayed when the response turns out not to be transformable.
struct Raw {
    inner: BoxStream<'static, io::Result<Bytes>>,
    recorded: Vec<Bytes>,
    recorded_bytes: usize,
    recording: bool,
}

#[derive(Clone)]
struct SharedRaw(Arc<Mutex<Raw>>);

impl SharedRaw {
    fn new(inner: BoxStream<'static, io::Result<Bytes>>) -> Self {
        Self(Arc::new(Mutex::new(Raw {
            inner,
            recorded: Vec::new(),
            recorded_bytes: 0,
            recording: true,
        })))
    }

    fn stop_recording(&self) {
        let mut g = self.0.lock();
        g.recording = false;
        g.recorded = Vec::new();
        g.recorded_bytes = 0;
    }

    fn recorded_len(&self) -> usize {
        self.0.lock().recorded_bytes
    }

    /// Everything the origin sent: recorded chunks, then the rest of the stream.
    fn replay(self) -> ProxyBody {
        self.replay_with(budget::global().charge())
    }

    /// [`Self::replay`], releasing `charge` once the recorded chunks have been handed on.
    fn replay_with(self, charge: Charge) -> ProxyBody {
        let recorded = {
            let mut g = self.0.lock();
            g.recording = false;
            g.recorded_bytes = 0;
            std::mem::take(&mut g.recorded)
        };
        let release = stream::once(async move { drop(charge) }).filter_map(|()| async { None });
        stream_body(
            stream::iter(recorded.into_iter().map(Ok))
                .chain(release)
                .chain(self),
        )
    }
}

impl Stream for SharedRaw {
    type Item = io::Result<Bytes>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut g = self.0.lock();
        let p = g.inner.poll_next_unpin(cx);
        if let Poll::Ready(Some(Ok(b))) = &p {
            if g.recording {
                g.recorded_bytes += b.len();
                g.recorded.push(b.clone());
            }
        }
        p
    }
}

fn stream_body<S>(s: S) -> ProxyBody
where
    S: Stream<Item = io::Result<Bytes>> + Send + 'static,
{
    BodyExt::boxed_unsync(StreamBody::new(s.map(|r| r.map(Frame::data))))
}

/// Result of running a body through the pipeline.
pub enum Outcome {
    /// The body is exactly what the origin sent (headers must stay as they were). The reason is
    /// set when a rule wanted the body but the size cap or the memory budget stopped it.
    Untouched(ProxyBody, Option<SkipReason>),
    /// A rewritten HTML body.
    Html {
        body: ProxyBody,
        /// The document was transcoded to UTF-8: the `Content-Type` charset must say so.
        utf8_charset: bool,
        /// A body transform or removal changed the document's own bytes (not just injections).
        body_changed: bool,
        /// What the parsed-document HTML filters did (default when none matched).
        dom: DomReport,
        /// Set when the body rules did not run for lack of room (the document was still
        /// streamed through the HTML stages).
        skip: Option<SkipReason>,
    },
    /// A rewritten whole-body (JSON/text) response.
    Text { body: ProxyBody },
}

fn open(
    resp: crate::upstream::UpstreamResponse,
    codings: &[Coding],
) -> (
    SharedRaw,
    impl std::future::Future<Output = io::Result<DynBufRead>> + '_,
) {
    let raw = SharedRaw::new(resp.bytes_stream());
    let input: DynBufRead = Box::pin(StreamReader::new(raw.clone()));
    (raw, decode_chain(input, codings))
}

/// Read decoded bytes into `peek` until it holds `PEEK_LEN` bytes, EOF, or (once some
/// non-whitespace has arrived) the peek wait expires. Returns `(eof)`.
async fn fill_peek(reader: &mut DynBufRead, peek: &mut Vec<u8>) -> io::Result<bool> {
    let started = tokio::time::Instant::now();
    loop {
        if peek.len() >= PEEK_LEN {
            return Ok(false);
        }
        let has_content = peek.iter().any(|b| !b.is_ascii_whitespace());
        let fut = reader.fill_buf();
        let buf = if has_content {
            let left = PEEK_WAIT.saturating_sub(started.elapsed());
            match tokio::time::timeout(left, fut).await {
                Ok(r) => r?,
                Err(_) => return Ok(false),
            }
        } else {
            fut.await?
        };
        if buf.is_empty() {
            return Ok(true);
        }
        let take = buf.len().min(PEEK_LEN * 4);
        peek.extend_from_slice(&buf[..take]);
        reader.consume(take);
    }
}

/// Decode a prefix to UTF-8 for sniffing (transcode path only).
fn utf8_prefix(det: &Detected, peek: &[u8]) -> Vec<u8> {
    let mut dec = det.encoding.new_decoder_without_bom_handling();
    let src = &peek[det.bom_len.min(peek.len())..];
    let mut out = vec![
        0u8;
        dec.max_utf8_buffer_length(src.len())
            .unwrap_or(src.len() * 3 + 16)
    ];
    let (_, _, written, _) = dec.decode_to_utf8(src, &mut out, false);
    out.truncate(written);
    out
}

/// Run an HTML document through decode → charset → `plan` → re-encode.
///
/// `pre` (a `$replace`-style body transform) runs on the whole decoded document first; then the
/// HTML stages run on its result (content-dependent removals, injection, cosmetics). Both need
/// the document buffered, up to [`MAX_HTML_BUFFER`] and the transform's own cap; a larger one is
/// streamed through the HTML stages without them and counted ([`over_cap_total`]).
pub async fn transform_html(
    resp: crate::upstream::UpstreamResponse,
    codings: Vec<Coding>,
    out_coding: Option<Coding>,
    content_type: Option<String>,
    plan: HtmlPlan,
    pre: Option<Arc<dyn BodyTransform>>,
) -> Outcome {
    transform_html_in(
        budget::global(),
        resp,
        codings,
        out_coding,
        content_type,
        plan,
        pre,
    )
    .await
}

/// [`transform_html`] drawing on `budget`.
pub(crate) async fn transform_html_in(
    budget: &budget::Budget,
    resp: crate::upstream::UpstreamResponse,
    codings: Vec<Coding>,
    out_coding: Option<Coding>,
    content_type: Option<String>,
    plan: HtmlPlan,
    pre: Option<Arc<dyn BodyTransform>>,
) -> Outcome {
    let (raw, opening) = open(resp, &codings);
    let Ok(mut reader) = opening.await else {
        return Outcome::Untouched(raw.replay(), None);
    };
    let mut charge = budget.charge();
    let mut skip_reason = None;
    let mut held_buf = 0;
    let mut changed_body = false;
    let mut dom = DomReport::default();
    if pre.is_some() || !plan.element_filters.is_empty() || plan.dom_filters.is_some() {
        let mut cap = pre.as_ref().map_or(max_html_buffer(), |p| {
            p.max_body_bytes().min(max_html_buffer())
        });
        if plan.dom_filters.is_some() && pre.is_none() && plan.element_filters.is_empty() {
            cap = MAX_DOM_DOCUMENT;
        }
        let mut buf: Vec<u8> = Vec::new();
        let mut too_big = false;
        let mut over_budget = false;
        loop {
            let chunk = match reader.fill_buf().await {
                Ok(b) => b,
                Err(_) => return untouched(raw, charge, None),
            };
            if chunk.is_empty() {
                break;
            }
            let n = chunk.len();
            buf.extend_from_slice(chunk);
            reader.consume(n);
            if buf.len() > cap {
                too_big = true;
                break;
            }
            if !charge.grow_to(buf.len() + raw.recorded_len()) {
                over_budget = true;
                break;
            }
        }
        if too_big || over_budget {
            if too_big {
                note_over_cap();
                skip_reason = Some(SkipReason::OverCap {
                    len: buf.len(),
                    cap,
                });
            } else {
                note_over_budget();
                skip_reason = Some(SkipReason::OverBudget);
            }
            if plan.dom_filters.is_some() {
                dom.skipped = Some(if too_big {
                    skipped(
                        SkipKind::TooLarge,
                        format!("the document is larger than {cap} bytes, the most the HTML filters that need the parsed document take"),
                    )
                } else {
                    skipped(
                        SkipKind::Busy,
                        "the rewrite memory budget is spent, so the parsed-document filters were not run",
                    )
                });
            }
            held_buf = buf.len();
            reader = Box::pin(tokio::io::AsyncReadExt::chain(io::Cursor::new(buf), reader));
        } else {
            note_buffered(buf.len());
            let det = charset::detect(content_type.as_deref(), &buf[..buf.len().min(PEEK_LEN)]);
            let html_like =
                !charset::is_unusable(det.encoding) && sniff_html(&buf[..buf.len().min(PEEK_LEN)]);
            let mut eligible = html_like && !charset::needs_transcode(det.encoding);
            // The transforms read the document and write a result of about the same size.
            if eligible && !charge.grow_to(buf.len() * 2 + raw.recorded_len()) {
                note_over_budget();
                skip_reason = Some(SkipReason::OverBudget);
                if plan.dom_filters.is_some() {
                    dom.skipped = Some(skipped(
                        SkipKind::Busy,
                        "the rewrite memory budget is spent, so the parsed-document filters were not run",
                    ));
                }
                eligible = false;
            }
            if eligible {
                if let Some(t) = &pre {
                    let (back, out) = apply_transform(t, buf).await;
                    buf = back;
                    if let Some(new) = out {
                        buf = new;
                        changed_body = true;
                    }
                }
                if let Some(d) = &plan.dom_filters {
                    if buf.len() > MAX_DOM_DOCUMENT {
                        dom.skipped = Some(skipped(
                            SkipKind::TooLarge,
                            format!("the document is larger than {MAX_DOM_DOCUMENT} bytes, the most the HTML filters that need the parsed document take"),
                        ));
                    } else {
                        let (back, res) = run_dom(buf, det.encoding, det.bom_len, d.clone()).await;
                        buf = back;
                        match res {
                            Ok(Some((new, removed))) => {
                                buf = new;
                                changed_body = true;
                                dom.removed = removed;
                            }
                            Ok(None) => {}
                            Err(why) => dom.skipped = Some(why),
                        }
                    }
                }
                if !plan.element_filters.is_empty() {
                    if let Ok(new) = super::html::apply_element_filters(
                        &buf,
                        det.encoding,
                        &plan.element_filters,
                    ) {
                        changed_body |= new != buf;
                        buf = new;
                    }
                }
            } else if html_like && plan.dom_filters.is_some() && skip_reason.is_none() {
                dom.skipped = Some(skipped(
                    SkipKind::Encoding,
                    format!(
                        "the document is in {}, which the HTML filters that need the parsed document cannot take",
                        det.encoding.name()
                    ),
                ));
            }
            held_buf = buf.len();
            reader = Box::pin(io::Cursor::new(buf));
        }
    }
    let mut peek = Vec::with_capacity(PEEK_LEN + 512);
    let eof = match fill_peek(&mut reader, &mut peek).await {
        Ok(eof) => eof,
        Err(_) => return untouched(raw, charge, skip_reason),
    };

    let det = charset::detect(content_type.as_deref(), &peek);
    if charset::is_unusable(det.encoding) {
        return untouched(raw, charge, skip_reason);
    }
    let transcode = charset::needs_transcode(det.encoding);
    // This is a document navigation answered as `text/html`: sniffing only vetoes bodies that are
    // plainly something else (JSON, XML, text...). A start that has not fully arrived when the
    // wait expires is not a veto, so an origin cannot drip bytes to make us skip injection.
    let verdict = if transcode {
        sniff_prefix(&utf8_prefix(&det, &peek))
    } else {
        sniff_prefix(&peek)
    };
    let is_html = match verdict {
        Sniff::Html => true,
        Sniff::NotHtml => false,
        Sniff::Undecided => !eof,
    };
    if !is_html {
        return untouched(raw, charge, skip_reason);
    }
    let Ok(stage) = RewriteStage::new(&plan, det.encoding, transcode, det.bom_len) else {
        return untouched(raw, charge, skip_reason);
    };
    raw.stop_recording();
    // The peeked raw bytes are gone; the buffered document (if any) stays until it is sent.
    charge.shrink_to(held_buf);

    let rewritten = rewrite_stream(reader, peek, stage);
    let body = match out_coding {
        Some(_) => stream_body(encode_stream(rewritten, out_coding)),
        None => stream_body(rewritten),
    };
    Outcome::Html {
        body: hold(body, charge),
        utf8_charset: transcode,
        body_changed: changed_body,
        dom,
        skip: skip_reason,
    }
}

/// The slots, the waiting line and the clocks of the parsed-document filtering.
///
/// A slot (a permit) belongs to the blocking job, not to the future that started it: when the
/// client goes away and the future is dropped the job still runs to its end (it stops itself at
/// its deadline), and the slot stays taken until then. So `slots` bounds the real work.
pub(crate) struct DomPool {
    permits: Arc<tokio::sync::Semaphore>,
    waiting: AtomicUsize,
    max_waiting: usize,
    acquire: Duration,
    job: Duration,
    running: AtomicUsize,
    peak: AtomicUsize,
    /// Test only: how long a job sleeps before it starts (to hold a slot).
    #[cfg(test)]
    hold: Duration,
}

/// Decrements the waiting count when the waiter goes away, however it goes.
struct Waiting<'a>(&'a AtomicUsize);
impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Decrements the running count when the job ends.
struct Running(Arc<DomPool>);
impl Drop for Running {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::AcqRel);
    }
}

static DOM_POOL: std::sync::LazyLock<Arc<DomPool>> = std::sync::LazyLock::new(|| {
    Arc::new(DomPool::new(DOM_SLOTS, DOM_WAITERS, DOM_ACQUIRE, DOM_JOB))
});

impl DomPool {
    pub(crate) fn new(slots: usize, max_waiting: usize, acquire: Duration, job: Duration) -> Self {
        DomPool {
            permits: Arc::new(tokio::sync::Semaphore::new(slots)),
            waiting: AtomicUsize::new(0),
            max_waiting,
            acquire,
            job,
            running: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            #[cfg(test)]
            hold: Duration::ZERO,
        }
    }

    /// Test only: every job sleeps `d` first.
    #[cfg(test)]
    pub(crate) fn with_hold(mut self, d: Duration) -> Self {
        self.hold = d;
        self
    }

    /// Most jobs that ever ran at once.
    #[cfg(test)]
    pub(crate) fn peak(&self) -> usize {
        self.peak.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn running(&self) -> usize {
        self.running.load(Ordering::Acquire)
    }

    /// Parse the buffered document, run the parsed-document filters, and write it back in its own
    /// encoding. Returns the buffer (unchanged) and, when elements were removed, the new bytes and
    /// how many; or why the document was passed through unfiltered.
    pub(crate) async fn run(
        self: &Arc<Self>,
        buf: Vec<u8>,
        encoding: &'static encoding_rs::Encoding,
        bom_len: usize,
        filters: super::DomFilters,
    ) -> (Vec<u8>, Result<Option<(Vec<u8>, usize)>, DomSkipped>) {
        // The line for a slot is short: no unbounded queue of buffered bodies.
        if self.waiting.fetch_add(1, Ordering::AcqRel) >= self.max_waiting {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            return (
                buf,
                Err(skipped(
                    SkipKind::Busy,
                    "every slot for the parsed-document filters is busy and the line is full",
                )),
            );
        }
        let wait = Waiting(&self.waiting);
        let permit =
            match tokio::time::timeout(self.acquire, self.permits.clone().acquire_owned()).await {
                Ok(Ok(p)) => p,
                Ok(Err(_)) => return (buf, Ok(None)),
                Err(_) => {
                    return (
                        buf,
                        Err(skipped(
                            SkipKind::TimedOut,
                            format!(
                                "no slot for the parsed-document filters came free within {:?}",
                                self.acquire
                            ),
                        )),
                    )
                }
            };
        drop(wait);
        DOM_DOCS.fetch_add(1, Ordering::Relaxed);
        let doc = Arc::new(buf);
        let job_doc = doc.clone();
        let pool = self.clone();
        let handle = tokio::task::spawn_blocking(move || {
            // The slot is this job's until it ends, whatever became of the caller.
            let _permit = permit;
            let now = pool.running.fetch_add(1, Ordering::AcqRel) + 1;
            pool.peak.fetch_max(now, Ordering::AcqRel);
            let _running = Running(pool.clone());
            #[cfg(test)]
            if !pool.hold.is_zero() {
                std::thread::sleep(pool.hold);
            }
            dom_job(&job_doc, encoding, bom_len, &filters, pool.job)
        });
        let joined = tokio::time::timeout(self.job + DOM_JOIN_GRACE, handle).await;
        // The job is over (or abandoned): take the bytes back without a copy when we can.
        let back = move || Arc::try_unwrap(doc).unwrap_or_else(|a| (*a).clone());
        match joined {
            Ok(Ok(r)) => (back(), r),
            Ok(Err(_)) => (
                back(),
                Err(skipped(
                    SkipKind::Failed,
                    "the HTML filter task did not finish",
                )),
            ),
            Err(_) => (
                back(),
                Err(skipped(
                    SkipKind::TimedOut,
                    "the HTML filter task did not finish within its time",
                )),
            ),
        }
    }
}

/// The blocking part: decode, filter, encode. Nothing here panics or recurses on the document
/// (the build aborts on a panic): every loop is metered by `ext_rules::htmlfilter::Limits`.
fn dom_job(
    buf: &[u8],
    encoding: &'static encoding_rs::Encoding,
    bom_len: usize,
    filters: &super::DomFilters,
    timeout: Duration,
) -> Result<Option<(Vec<u8>, usize)>, DomSkipped> {
    let bom = bom_len.min(buf.len());
    let (text, had_errors) = encoding.decode_without_bom_handling(&buf[bom..]);
    if had_errors {
        return Err(skipped(
            SkipKind::Encoding,
            format!(
                "the document has bytes that are not valid {}",
                encoding.name()
            ),
        ));
    }
    let rules: Vec<&ext_rules::HtmlRemoval> = filters.rules.iter().collect();
    let limits = ext_rules::htmlfilter::Limits::within(timeout);
    let applied = {
        let mut b = filters.budget.lock().unwrap_or_else(|e| e.into_inner());
        ext_rules::htmlfilter::apply(&text, &rules, &mut b, &limits)
    };
    let applied = match applied {
        Ok(a) => a,
        Err(why) => {
            let kind = match why {
                ext_rules::htmlfilter::Skip::TooDeep => SkipKind::TooDeep,
                ext_rules::htmlfilter::Skip::TooLarge => SkipKind::TooLarge,
                ext_rules::htmlfilter::Skip::TimedOut => SkipKind::TimedOut,
            };
            return Err(skipped(kind, why.reason()));
        }
    };
    let removed: usize = applied.removed.iter().sum();
    Ok(applied.html.map(|html| {
        let (bytes, _, _) = encoding.encode(&html);
        let mut out = Vec::with_capacity(bom + bytes.len());
        out.extend_from_slice(&buf[..bom]);
        out.extend_from_slice(&bytes);
        (out, removed)
    }))
}

/// [`DomPool::run`] on the process's pool.
pub(crate) async fn run_dom(
    buf: Vec<u8>,
    encoding: &'static encoding_rs::Encoding,
    bom_len: usize,
    filters: super::DomFilters,
) -> (Vec<u8>, Result<Option<(Vec<u8>, usize)>, DomSkipped>) {
    DOM_POOL.run(buf, encoding, bom_len, filters).await
}

fn rewrite_stream(
    mut reader: DynBufRead,
    peek: Vec<u8>,
    mut stage: RewriteStage,
) -> impl Stream<Item = io::Result<Bytes>> + Send {
    async_stream::try_stream! {
        let out = stage.push(&peek)?;
        note_buffered(peek.len() + out.len());
        drop(peek);
        if !out.is_empty() {
            yield out;
        }
        let mut since_yield = 0usize;
        loop {
            let buf = reader.fill_buf().await?;
            if buf.is_empty() {
                break;
            }
            let n = buf.len();
            let out = stage.push(buf)?;
            note_buffered(n + out.len());
            reader.consume(n);
            if !out.is_empty() {
                yield out;
            }
            since_yield += n;
            if since_yield >= YIELD_EVERY {
                since_yield = 0;
                tokio::task::yield_now().await;
            }
        }
        let tail = stage.finish()?;
        if !tail.is_empty() {
            yield tail;
        }
    }
}

/// Compress `input` chunks. The encoder is flushed whenever the upstream has nothing ready, so a
/// slowly streaming page still reaches the browser promptly, and left to batch otherwise.
pub fn encode_stream<S>(
    input: S,
    coding: Option<Coding>,
) -> impl Stream<Item = io::Result<Bytes>> + Send
where
    S: Stream<Item = io::Result<Bytes>> + Send + 'static,
{
    async_stream::try_stream! {
        let mut input = Box::pin(input);
        let mut enc = Encoder::new(coding);
        let mut since_yield = 0usize;
        loop {
            let next = match input.next().now_or_never() {
                Some(n) => n,
                None => {
                    enc.flush_off().await?;
                    let out = enc.take();
                    if !out.is_empty() {
                        yield out;
                    }
                    input.next().await
                }
            };
            match next {
                None => break,
                Some(Err(e)) => Err(e)?,
                Some(Ok(chunk)) => {
                    let n = chunk.len();
                    enc.write_off(chunk).await?;
                    note_buffered(n);
                    since_yield += n;
                    let out = enc.take();
                    if !out.is_empty() {
                        yield out;
                    }
                    if since_yield >= YIELD_EVERY {
                        since_yield = 0;
                        tokio::task::yield_now().await;
                    }
                }
            }
        }
        let tail = enc.finish_off().await?;
        if !tail.is_empty() {
            yield tail;
        }
    }
}

/// Buffer a decoded non-HTML body (up to the transform's cap) and apply `transform`.
pub async fn transform_text(
    resp: crate::upstream::UpstreamResponse,
    codings: Vec<Coding>,
    out_coding: Option<Coding>,
    transform: Arc<dyn BodyTransform>,
) -> Outcome {
    transform_text_in(budget::global(), resp, codings, out_coding, transform).await
}

/// [`transform_text`] drawing on `budget`.
pub(crate) async fn transform_text_in(
    budget: &budget::Budget,
    resp: crate::upstream::UpstreamResponse,
    codings: Vec<Coding>,
    out_coding: Option<Coding>,
    transform: Arc<dyn BodyTransform>,
) -> Outcome {
    let cap = transform.max_body_bytes();
    let (raw, opening) = open(resp, &codings);
    let Ok(mut reader) = opening.await else {
        return Outcome::Untouched(raw.replay(), None);
    };
    let mut charge = budget.charge();
    let mut body: Vec<u8> = Vec::new();
    loop {
        let buf = match reader.fill_buf().await {
            Ok(b) => b,
            Err(_) => return untouched(raw, charge, None),
        };
        if buf.is_empty() {
            break;
        }
        let n = buf.len();
        body.extend_from_slice(buf);
        reader.consume(n);
        if body.len() > cap || raw.recorded_len() > cap.saturating_mul(2) {
            // Too big: send what the origin sent, unmodified.
            note_over_cap();
            let why = SkipReason::OverCap {
                len: body.len().max(raw.recorded_len() / 2),
                cap,
            };
            drop(body);
            return untouched(raw, charge, Some(why));
        }
        if !charge.grow_to(body.len() + raw.recorded_len()) {
            note_over_budget();
            drop(body);
            return untouched(raw, charge, Some(SkipReason::OverBudget));
        }
    }
    note_buffered(body.len());
    // The result is about as large as the body; the re-encoded copy of it is charged below.
    if !charge.grow_to(body.len() * 2 + raw.recorded_len()) {
        note_over_budget();
        drop(body);
        return untouched(raw, charge, Some(SkipReason::OverBudget));
    }
    let (body, applied) = apply_transform(&transform, body).await;
    drop(body);
    let Some(new) = applied else {
        return untouched(raw, charge, None);
    };
    let mut enc = Encoder::new(out_coding);
    let encoded = async {
        enc.write_off(Bytes::from(new)).await?;
        let mut v = enc.take().to_vec();
        v.extend_from_slice(&enc.finish_off().await?);
        io::Result::Ok(v)
    }
    .await;
    match encoded {
        Ok(v) => {
            charge.shrink_to(v.len());
            Outcome::Text {
                body: hold(full_body(Bytes::from(v)), charge),
            }
        }
        Err(_) => Outcome::Untouched(raw.replay(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Re-encoding is CPU-bound (a brotli encoder's first write alone takes tens of
    /// milliseconds): it must not run on the async worker, where it would stall every other
    /// connection scheduled there. The CPU time the polling thread spends inside any single
    /// poll of the stream is measured (thread CPU clock, so a loaded machine's scheduling
    /// delays do not count): a poll that encodes inline costs tens of milliseconds of it.
    fn thread_cpu_us() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: valid pointer to a timespec.
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        ts.tv_sec as u64 * 1_000_000 + ts.tv_nsec as u64 / 1000
    }

    #[tokio::test]
    async fn reencoding_does_not_stall_the_async_worker() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let chunks: Vec<Bytes> = (0..24)
            .map(|_| {
                let mut s = String::new();
                while s.len() < 32 * 1024 {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    s.push_str(&format!(
                        "<div class=\"c{}\"><a href=\"/p/{x:x}\">item {}</a></div>\n",
                        x % 23,
                        x % 5000
                    ));
                }
                Bytes::from(s)
            })
            .collect();
        for coding in [Coding::Brotli, Coding::Zstd, Coding::Gzip] {
            let input = stream::iter(chunks.clone().into_iter().map(Ok));
            let mut out = Box::pin(encode_stream(input, Some(coding)));
            let mut worst = 0u64;
            let mut timed = Box::pin(stream::poll_fn(|cx| {
                let t0 = thread_cpu_us();
                let r = out.as_mut().poll_next(cx);
                worst = worst.max(thread_cpu_us() - t0);
                r
            }));
            let mut n = 0usize;
            while let Some(c) = timed.next().await {
                n += c.unwrap().len();
            }
            drop(timed);
            assert!(n > 0);
            assert!(
                worst < 12_000,
                "{coding:?}: one poll held the async worker for {worst} us of CPU"
            );
        }
    }
}

#[cfg(test)]
mod dom_pool_tests {
    use super::*;

    fn filters() -> super::super::DomFilters {
        use ext_rules::{parse_rule, Action, ExtKind, ExtRule};
        let rule = match parse_rule(&ExtRule::new(ExtKind::Other, "x.test##^b:upward(1)"))
            .unwrap()
            .action
        {
            Action::HtmlRemove(h) => h,
            a => panic!("{a:?}"),
        };
        super::super::DomFilters {
            rules: vec![rule],
            budget: Arc::new(ext_rules::SharedBudget::default()),
        }
    }

    const DOC: &[u8] = b"<html><body><div><b>x</b></div></body></html>";

    async fn go(pool: Arc<DomPool>) -> (Vec<u8>, Result<Option<(Vec<u8>, usize)>, DomSkipped>) {
        pool.run(DOC.to_vec(), encoding_rs::UTF_8, 0, filters())
            .await
    }

    /// The slot belongs to the blocking job: clients that go away (their futures dropped) do not
    /// free slots, so the limit bounds the real work.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_permit_bounds_concurrent_jobs_when_clients_disconnect() {
        let pool = Arc::new(
            DomPool::new(2, 16, Duration::from_secs(5), Duration::from_secs(5))
                .with_hold(Duration::from_millis(300)),
        );
        let gone: Vec<_> = (0..6).map(|_| tokio::spawn(go(pool.clone()))).collect();
        tokio::time::sleep(Duration::from_millis(60)).await;
        for h in &gone {
            h.abort();
        }
        // Two jobs are still sleeping in the blocking pool; four more clients arrive.
        assert_eq!(pool.running(), 2);
        let later: Vec<_> = (0..4).map(|_| tokio::spawn(go(pool.clone()))).collect();
        for h in later {
            let (back, res) = h.await.unwrap();
            assert_eq!(back, DOC);
            assert_eq!(res.unwrap().map(|(_, n)| n), Some(1));
        }
        assert_eq!(pool.peak(), 2, "never more jobs than slots");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_line_passes_the_document_through_at_once() {
        let pool = Arc::new(
            DomPool::new(1, 2, Duration::from_secs(5), Duration::from_secs(5))
                .with_hold(Duration::from_millis(400)),
        );
        let before = dom_skipped_by_kind();
        let mut hs = Vec::new();
        for _ in 0..3 {
            hs.push(tokio::spawn(go(pool.clone())));
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        // One job runs, two wait: the fourth finds the line full.
        let t = std::time::Instant::now();
        let (back, res) = go(pool.clone()).await;
        assert!(t.elapsed() < Duration::from_millis(200));
        assert_eq!(back, DOC);
        assert_eq!(res.unwrap_err().kind, SkipKind::Busy);
        for h in hs {
            assert!(h.await.unwrap().1.is_ok());
        }
        let n = |v: &[(SkipKind, u64)]| v.iter().find(|(k, _)| *k == SkipKind::Busy).unwrap().1;
        assert!(n(&dom_skipped_by_kind()) > n(&before));
        assert_eq!(pool.peak(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_document_that_waits_too_long_for_a_slot_passes_through() {
        let pool = Arc::new(
            DomPool::new(1, 8, Duration::from_millis(100), Duration::from_secs(5))
                .with_hold(Duration::from_millis(600)),
        );
        let first = tokio::spawn(go(pool.clone()));
        tokio::time::sleep(Duration::from_millis(40)).await;
        let t = std::time::Instant::now();
        let (back, res) = go(pool.clone()).await;
        assert!(
            t.elapsed() < Duration::from_millis(400),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(back, DOC);
        let why = res.unwrap_err();
        assert_eq!(why.kind, SkipKind::TimedOut);
        assert!(why.why.contains("slot"));
        assert!(first.await.unwrap().1.is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_job_over_its_deadline_passes_the_document_through_untouched() {
        let pool = Arc::new(DomPool::new(
            1,
            8,
            Duration::from_secs(5),
            Duration::from_millis(1),
        ));
        // Small enough to finish well inside the caller's backstop (a second): the job's own
        // deadline is what stops it.
        let big = "<div><b>x</b></div>".repeat(20_000).into_bytes();
        let (back, res) = pool
            .run(big.clone(), encoding_rs::UTF_8, 0, filters())
            .await;
        assert_eq!(back, big, "the bytes come back as they went in");
        assert_eq!(res.unwrap_err().kind, SkipKind::TimedOut);
    }

    #[tokio::test]
    async fn a_hostile_nesting_is_skipped_with_its_reason() {
        let pool = Arc::new(DomPool::new(
            1,
            8,
            Duration::from_secs(5),
            Duration::from_secs(5),
        ));
        let deep = format!("<body>{}", "<div>".repeat(100_000)).into_bytes();
        let (back, res) = pool
            .run(deep.clone(), encoding_rs::UTF_8, 0, filters())
            .await;
        assert_eq!(back, deep);
        assert_eq!(res.unwrap_err().kind, SkipKind::TooDeep);
    }

    fn synthetic(chunks: Vec<Vec<u8>>) -> crate::upstream::UpstreamResponse {
        crate::upstream::UpstreamResponse::synthetic(
            stream::iter(chunks.into_iter().map(|c| Ok(Bytes::from(c)))).boxed(),
        )
    }

    async fn collect(b: ProxyBody) -> Vec<u8> {
        BodyExt::collect(b).await.unwrap().to_bytes().to_vec()
    }

    /// Replaces every `a` with `b`; remembers whether it ran on the polling thread.
    struct Swap {
        cap: usize,
        poller: std::thread::ThreadId,
        inline: std::sync::atomic::AtomicBool,
    }
    impl Swap {
        fn new(cap: usize) -> Arc<Self> {
            Arc::new(Swap {
                cap,
                poller: std::thread::current().id(),
                inline: Default::default(),
            })
        }
    }
    impl BodyTransform for Swap {
        fn max_body_bytes(&self) -> usize {
            self.cap
        }
        fn apply(&self, body: &[u8]) -> Option<Vec<u8>> {
            if std::thread::current().id() == self.poller {
                self.inline.store(true, Ordering::Relaxed);
            }
            Some(
                body.iter()
                    .map(|&c| if c == b'a' { b'b' } else { c })
                    .collect(),
            )
        }
    }

    #[tokio::test]
    async fn over_cap_passthrough_counted() {
        let before = over_cap_total();
        let budget = budget::Budget::with_bytes(64 << 20);
        let t = Swap::new(100_000);
        let body = vec![b'a'; 150_000];
        let out = transform_text_in(
            &budget,
            synthetic(vec![body[..70_000].to_vec(), body[70_000..].to_vec()]),
            vec![],
            None,
            t,
        )
        .await;
        let Outcome::Untouched(b, Some(SkipReason::OverCap { cap, .. })) = out else {
            panic!("expected an over-cap passthrough");
        };
        assert_eq!(cap, 100_000);
        assert_eq!(collect(b).await, body, "the origin's bytes, whole");
        assert!(over_cap_total() > before);
        assert_eq!(budget.available(), 64 << 20, "the charge is released");
    }

    #[tokio::test]
    async fn budget_exhausted_text_passes_untouched() {
        let before = over_budget_total();
        let budget = budget::Budget::with_bytes(budget::UNIT * 2);
        let t = Swap::new(10 << 20);
        let body = vec![b'a'; 300_000];
        let out = transform_text_in(&budget, synthetic(vec![body.clone()]), vec![], None, t).await;
        let Outcome::Untouched(b, Some(SkipReason::OverBudget)) = out else {
            panic!("expected an over-budget passthrough");
        };
        assert_eq!(collect(b).await, body);
        assert!(over_budget_total() > before);
        assert_eq!(budget.available(), budget::UNIT * 2);
    }

    #[tokio::test]
    async fn text_charge_is_held_until_sent() {
        let budget = budget::Budget::with_bytes(64 << 20);
        let t = Swap::new(10 << 20);
        let out = transform_text_in(
            &budget,
            synthetic(vec![vec![b'a'; 200_000]]),
            vec![],
            None,
            t,
        )
        .await;
        let Outcome::Text { body } = out else {
            panic!("expected a rewritten body");
        };
        assert!(budget.available() < 64 << 20, "the output is charged");
        assert_eq!(collect(body).await, vec![b'b'; 200_000]);
        assert_eq!(budget.available(), 64 << 20, "released once sent");
    }

    #[tokio::test]
    async fn html_budget_exhausted_passes_untouched() {
        let budget = budget::Budget::with_bytes(budget::UNIT * 2);
        let t = Swap::new(10 << 20);
        let mut doc = b"<html><body>".to_vec();
        doc.extend(vec![b'a'; 300_000]);
        doc.extend(b"</body></html>");
        let out = transform_html_in(
            &budget,
            synthetic(vec![doc.clone()]),
            vec![],
            None,
            Some("text/html".into()),
            HtmlPlan::default(),
            Some(t),
        )
        .await;
        let (body, reason) = match out {
            Outcome::Untouched(b, r) => (b, r),
            Outcome::Html { body, skip, .. } => (body, skip),
            Outcome::Text { .. } => panic!("unexpected"),
        };
        assert_eq!(reason, Some(SkipReason::OverBudget));
        assert_eq!(collect(body).await, doc, "not rewritten");
        assert_eq!(budget.available(), budget::UNIT * 2);
    }

    #[tokio::test]
    async fn apply_off_async_worker_above_1mib() {
        let big = Swap::new(32 << 20);
        let (_, r) = apply_transform(
            &(big.clone() as Arc<dyn BodyTransform>),
            vec![b'a'; 2 << 20],
        )
        .await;
        assert!(r.is_some());
        assert!(
            !big.inline.load(Ordering::Relaxed),
            "ran on the polling thread"
        );
        let small = Swap::new(32 << 20);
        let (_, r) =
            apply_transform(&(small.clone() as Arc<dyn BodyTransform>), vec![b'a'; 1000]).await;
        assert!(r.is_some());
        assert!(
            small.inline.load(Ordering::Relaxed),
            "small bodies run inline"
        );
    }
}
