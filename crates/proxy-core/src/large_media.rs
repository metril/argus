//! `no-large-media`: what a response of an image or media request is judged by, and the short
//! allowances the extension's click-to-load grants (uBlock Origin's "temporarily allow large media
//! elements"). Pure logic; the proxy and the extension hub wire it in.
//!
//! uBO judges the response headers' `Content-Length` (whole KiB, rounded down) against the
//! threshold. Argus differs in two places, on purpose: a partial response (`206`) is judged by the
//! whole file's size from `Content-Range` (a chunked player cannot get past the switch), and a
//! body of unknown length (chunked, or HTTP/2 without `content-length`) is cut off once the bytes
//! forwarded reach the threshold, where uBO lets it through.

use crate::inject::ProxyBody;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use hyper::header::HeaderMap;
use hyper::StatusCode;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

/// How long one click lets large media of the page through. uBO's `temporarilyAllowLargeMediaElement`
/// (src/js/messaging.js, gorhill/uBlock master) sets `pageStore.allowLargeMediaElementsUntil =
/// Date.now() + 5000`: five seconds, verified against its source.
pub const ONE_CLICK_WINDOW: Duration = Duration::from_secs(5);
/// "Load all on this page" ends when the tab leaves the site or after this long without use.
pub const ALL_IDLE_TTL: Duration = Duration::from_secs(30 * 60);
/// Media URLs remembered per page (so seeking keeps working after the window).
pub const MAX_URLS: usize = 64;
/// Pages with an allowance kept per browser session.
pub const MAX_PAGES: usize = 64;
/// Longest URL remembered.
const MAX_URL_LEN: usize = 4096;

/// What the response of a held-back-candidate request is to become.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Not large (or not judged): forward as is.
    Pass,
    /// Large: answer with the held-back response.
    Block,
    /// No length known: forward, and cut the body off once this many bytes went out.
    Watch(u64),
}

/// The size a response is judged by: `Content-Length`, or the whole file's size from
/// `Content-Range` of a `206`. `None` when no length is known (chunked, a bad or repeated
/// `Content-Length`, a `206` with neither).
pub fn size_of(status: StatusCode, headers: &HeaderMap) -> Option<u64> {
    if status == StatusCode::PARTIAL_CONTENT {
        let total = headers
            .get(hyper::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().strip_prefix("bytes"))
            .and_then(|v| v.trim().rsplit_once('/'))
            .and_then(|(_, t)| t.trim().parse::<u64>().ok());
        if total.is_some() {
            return total;
        }
    }
    let mut it = headers.get_all(hyper::header::CONTENT_LENGTH).iter();
    let first = it.next()?.to_str().ok()?.trim();
    if it.next().is_some() || first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    first.parse().ok()
}

/// Is a response of this status and method judged at all? Only a body that is really sent: `200`
/// and `206` to a request that is not a `HEAD` (a `304` transfers nothing, redirects and errors
/// are not media).
pub fn judged(status: StatusCode, head: bool) -> bool {
    !head && matches!(status, StatusCode::OK | StatusCode::PARTIAL_CONTENT)
}

/// uBO's size test: whole KiB, rounded down, at or above the threshold. A threshold of 0 holds
/// back everything, a known length or not.
pub fn is_large(size: u64, kib: u32) -> bool {
    size >> 10 >= u64::from(kib)
}

/// The verdict for a judged response (before the allowances are asked).
pub fn verdict(status: StatusCode, headers: &HeaderMap, kib: u32) -> Verdict {
    match size_of(status, headers) {
        Some(n) if is_large(n, kib) => Verdict::Block,
        Some(_) => Verdict::Pass,
        None if kib == 0 => Verdict::Block,
        None => Verdict::Watch(u64::from(kib) << 10),
    }
}

/// One page's allowance.
struct PageAllow {
    /// One click: everything of the page passes until then.
    until: Option<Instant>,
    /// "Load all": passes until revoked, or until this long without a request.
    all_until: Option<Instant>,
    /// Media URLs allowed in a window (newest last), so seeking passes later.
    urls: VecDeque<String>,
    touched: Instant,
}

/// The allowances of one browser session (a device), by page host. Bounded in pages, URLs and
/// time; a session's end drops it.
#[derive(Default)]
pub struct Allow {
    pages: HashMap<String, PageAllow>,
}

impl Allow {
    fn page(&mut self, host: &str, now: Instant) -> &mut PageAllow {
        if !self.pages.contains_key(host) {
            self.pages.retain(|_, p| p.live(now));
            if self.pages.len() >= MAX_PAGES {
                if let Some(old) = self
                    .pages
                    .iter()
                    .min_by_key(|(_, p)| p.touched)
                    .map(|(h, _)| h.clone())
                {
                    self.pages.remove(&old);
                }
            }
        }
        self.pages.entry(host.to_string()).or_insert(PageAllow {
            until: None,
            all_until: None,
            urls: VecDeque::new(),
            touched: now,
        })
    }

    /// The user clicked a held-back element (`all` false), or chose "Load all on this page".
    pub fn allow(&mut self, host: &str, all: bool, now: Instant) {
        let p = self.page(host, now);
        p.touched = now;
        if all {
            p.all_until = Some(now + ALL_IDLE_TTL);
            p.urls.clear();
        } else {
            p.until = Some(now + ONE_CLICK_WINDOW);
        }
    }

    /// The tab left the site: nothing is allowed for the page any more.
    pub fn revoke(&mut self, host: &str) {
        self.pages.remove(host);
    }

    /// Is the large image or media `url` of page `host` allowed now? A window or "Load all" lets
    /// everything through (media URLs allowed in a window are remembered); later a remembered
    /// media URL passes alone, which is how seeking works.
    pub fn allowed(&mut self, host: &str, url: &str, media: bool, now: Instant) -> bool {
        let Some(p) = self.pages.get_mut(host) else {
            return false;
        };
        if !p.live(now) {
            self.pages.remove(host);
            return false;
        }
        if p.all_until.is_some_and(|t| now < t) {
            p.all_until = Some(now + ALL_IDLE_TTL);
            p.touched = now;
            return true;
        }
        if p.until.is_some_and(|t| now < t) {
            p.touched = now;
            if media && url.len() <= MAX_URL_LEN && !p.urls.iter().any(|u| u == url) {
                if p.urls.len() >= MAX_URLS {
                    p.urls.pop_front();
                }
                p.urls.push_back(url.to_string());
            }
            return true;
        }
        media && p.urls.iter().any(|u| u == url)
    }

    #[cfg(test)]
    fn pages(&self) -> usize {
        self.pages.len()
    }
}

impl PageAllow {
    /// Still worth keeping: a window or "Load all" runs, or media URLs were allowed lately.
    fn live(&self, now: Instant) -> bool {
        self.all_until.is_some_and(|t| now < t)
            || self.until.is_some_and(|t| now < t)
            || (!self.urls.is_empty() && now.duration_since(self.touched) < ALL_IDLE_TTL)
    }
}

/// Told how a watched body ended: `true` when it was cut off at the threshold, `false` when it
/// went out whole (or the browser stopped reading it).
pub type Finished = Box<dyn FnOnce(bool) + Send>;

/// A body of unknown length that is forwarded until `limit` bytes would have gone out: the frame
/// that reaches it is not sent, and the stream fails instead (HTTP/1: the connection is closed;
/// HTTP/2: the stream is reset), so the element fires `error`.
struct CutOff {
    inner: ProxyBody,
    seen: u64,
    limit: u64,
    done: Option<Finished>,
    cut: bool,
}

impl CutOff {
    fn finish(&mut self, cut: bool) {
        if let Some(f) = self.done.take() {
            f(cut);
        }
    }
}

impl Body for CutOff {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.cut {
            return Poll::Ready(None);
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(d) = frame.data_ref() {
                    self.seen += d.len() as u64;
                    if self.seen >= self.limit {
                        self.cut = true;
                        self.finish(true);
                        return Poll::Ready(Some(Err(io::Error::other(
                            "held back by no-large-media",
                        ))));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                self.finish(false);
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(e))) => {
                self.finish(false);
                Poll::Ready(Some(Err(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for CutOff {
    fn drop(&mut self) {
        // The browser gave up before the end: nothing was held back.
        self.finish(false);
    }
}

/// `body`, cut off once `limit` bytes of it would have been forwarded; `done` is told how it ended.
pub fn cut_off(body: ProxyBody, limit: u64, done: Finished) -> ProxyBody {
    CutOff {
        inner: body,
        seen: 0,
        limit,
        done: Some(done),
        cut: false,
    }
    .boxed_unsync()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }
    const OK: StatusCode = StatusCode::OK;
    const PART: StatusCode = StatusCode::PARTIAL_CONTENT;

    fn body_of(chunks: &[&'static [u8]]) -> ProxyBody {
        use http_body_util::StreamBody;
        let v: Vec<Result<Frame<Bytes>, io::Error>> = chunks
            .iter()
            .map(|c| Ok(Frame::data(Bytes::from_static(c))))
            .collect();
        StreamBody::new(futures_util::stream::iter(v)).boxed_unsync()
    }

    async fn run(chunks: &[&'static [u8]], limit: u64) -> (Vec<usize>, bool, Option<bool>) {
        use std::sync::{Arc, Mutex};
        let told = Arc::new(Mutex::new(None));
        let t = told.clone();
        let mut b = cut_off(
            body_of(chunks),
            limit,
            Box::new(move |c| *t.lock().unwrap() = Some(c)),
        );
        let (mut got, mut failed) = (vec![], false);
        while let Some(f) = b.frame().await {
            match f {
                Ok(f) => got.push(f.into_data().map_or(0, |d| d.len())),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        drop(b);
        let r = *told.lock().unwrap();
        (got, failed, r)
    }

    #[tokio::test]
    async fn a_body_under_the_limit_goes_out_whole() {
        let (got, failed, told) = run(&[b"aaaa", b"bbb"], 8).await;
        assert_eq!(got, vec![4, 3]);
        assert!(!failed);
        assert_eq!(told, Some(false));
    }

    #[tokio::test]
    async fn the_frame_that_reaches_the_limit_is_not_sent_and_the_stream_fails() {
        let (got, failed, told) = run(&[b"aaaa", b"bbbb", b"cccc"], 8).await;
        assert_eq!(got, vec![4], "the bytes before the frame that reaches 8");
        assert!(failed);
        assert_eq!(told, Some(true));
        // exactly the limit counts as large (uBO: size >= threshold)
        let (_, failed, told) = run(&[b"aaaa", b"aaaa"], 8).await;
        assert!(failed);
        assert_eq!(told, Some(true));
    }

    #[tokio::test]
    async fn a_body_dropped_early_counts_as_not_held_back() {
        use std::sync::{Arc, Mutex};
        let told = Arc::new(Mutex::new(None));
        let t = told.clone();
        let b = cut_off(
            body_of(&[b"aaaa"]),
            100,
            Box::new(move |c| *t.lock().unwrap() = Some(c)),
        );
        drop(b);
        assert_eq!(*told.lock().unwrap(), Some(false));
    }

    #[test]
    fn the_kib_boundary_is_ubos_whole_kib_rounded_down() {
        // 50 KiB threshold: 51_199 bytes is 49 KiB, 51_200 is 50 KiB
        assert!(!is_large(51_199, 50));
        assert!(is_large(51_200, 50));
        assert!(is_large(51_201, 50));
        let h = |n: &str| hm(&[("content-length", n)]);
        assert_eq!(verdict(OK, &h("51199"), 50), Verdict::Pass);
        assert_eq!(verdict(OK, &h("51200"), 50), Verdict::Block);
        assert_eq!(verdict(OK, &h("0"), 50), Verdict::Pass);
    }

    #[test]
    fn a_zero_threshold_holds_back_everything() {
        assert_eq!(
            verdict(OK, &hm(&[("content-length", "0")]), 0),
            Verdict::Block
        );
        assert_eq!(
            verdict(OK, &hm(&[("content-length", "1")]), 0),
            Verdict::Block
        );
        // unknown length too, at the headers
        assert_eq!(verdict(OK, &HeaderMap::new(), 0), Verdict::Block);
    }

    #[test]
    fn an_unknown_or_bad_length_is_watched_at_the_threshold() {
        let w = Verdict::Watch(50 * 1024);
        assert_eq!(verdict(OK, &HeaderMap::new(), 50), w);
        assert_eq!(verdict(OK, &hm(&[("content-length", "abc")]), 50), w);
        assert_eq!(verdict(OK, &hm(&[("content-length", "-5")]), 50), w);
        assert_eq!(verdict(OK, &hm(&[("content-length", "")]), 50), w);
        assert_eq!(
            verdict(
                OK,
                &hm(&[("content-length", "10"), ("content-length", "10")]),
                50
            ),
            w,
            "a repeated Content-Length is not trusted"
        );
        assert_eq!(
            verdict(
                OK,
                &hm(&[("content-length", "99999999999999999999999")]),
                50
            ),
            w
        );
    }

    #[test]
    fn a_206_is_judged_by_the_whole_file() {
        // a 1 KiB part of a 10 MiB file
        let h = hm(&[
            ("content-length", "1024"),
            ("content-range", "bytes 0-1023/10485760"),
        ]);
        assert_eq!(size_of(PART, &h), Some(10_485_760));
        assert_eq!(verdict(PART, &h, 50), Verdict::Block);
        // a small whole file in a 206 passes
        let h = hm(&[
            ("content-length", "100"),
            ("content-range", "bytes 0-99/100"),
        ]);
        assert_eq!(verdict(PART, &h, 50), Verdict::Pass);
        // an unknown total (`*`): the part's own length
        let h = hm(&[("content-length", "100"), ("content-range", "bytes 0-99/*")]);
        assert_eq!(size_of(PART, &h), Some(100));
        assert_eq!(verdict(PART, &h, 50), Verdict::Pass);
        let h = hm(&[
            ("content-length", "60000"),
            ("content-range", "bytes 0-59999/*"),
        ]);
        assert_eq!(verdict(PART, &h, 50), Verdict::Block);
        // Content-Range is read on a 206 only
        let h = hm(&[
            ("content-length", "100"),
            ("content-range", "bytes 0-99/999999"),
        ]);
        assert_eq!(size_of(OK, &h), Some(100));
        // no usable length at all
        assert_eq!(verdict(PART, &HeaderMap::new(), 50), Verdict::Watch(51_200));
    }

    #[test]
    fn only_a_sent_200_or_206_body_is_judged() {
        assert!(judged(OK, false));
        assert!(judged(PART, false));
        assert!(!judged(OK, true), "HEAD");
        assert!(!judged(StatusCode::NOT_MODIFIED, false));
        assert!(!judged(StatusCode::NO_CONTENT, false));
        assert!(!judged(StatusCode::FOUND, false));
        assert!(!judged(StatusCode::NOT_FOUND, false));
    }

    #[test]
    fn one_click_is_a_short_window_and_media_urls_outlive_it() {
        let t0 = Instant::now();
        let mut a = Allow::default();
        assert!(!a.allowed("a.test", "https://a.test/v.mp4", true, t0));
        a.allow("a.test", false, t0);
        // everything of the page passes in the window
        assert!(a.allowed(
            "a.test",
            "https://a.test/v.mp4",
            true,
            t0 + Duration::from_secs(1)
        ));
        assert!(a.allowed(
            "a.test",
            "https://a.test/i.png",
            false,
            t0 + Duration::from_secs(1)
        ));
        // after it: the media URL alone (seeking), not the image, not another media URL
        let late = t0 + ONE_CLICK_WINDOW + Duration::from_secs(1);
        assert!(a.allowed("a.test", "https://a.test/v.mp4", true, late));
        assert!(!a.allowed("a.test", "https://a.test/i.png", false, late));
        assert!(!a.allowed("a.test", "https://a.test/w.mp4", true, late));
        // another page host is unaffected
        assert!(!a.allowed("b.test", "https://a.test/v.mp4", true, t0));
    }

    #[test]
    fn the_window_ends_exactly_at_five_seconds() {
        let t0 = Instant::now();
        let mut a = Allow::default();
        a.allow("a.test", false, t0);
        assert!(a.allowed(
            "a.test",
            "u",
            false,
            t0 + ONE_CLICK_WINDOW - Duration::from_millis(1)
        ));
        assert!(!a.allowed("a.test", "u", false, t0 + ONE_CLICK_WINDOW));
    }

    #[test]
    fn load_all_lasts_until_revoked_and_expires_when_idle() {
        let t0 = Instant::now();
        let mut a = Allow::default();
        a.allow("a.test", true, t0);
        let mid = t0 + Duration::from_secs(20 * 60);
        assert!(a.allowed("a.test", "https://a.test/i.png", false, mid));
        // each use pushes the idle deadline
        assert!(a.allowed(
            "a.test",
            "https://a.test/i.png",
            false,
            mid + Duration::from_secs(25 * 60)
        ));
        // revoke ends it at once
        a.revoke("a.test");
        assert!(!a.allowed(
            "a.test",
            "https://a.test/i.png",
            false,
            mid + Duration::from_secs(26 * 60)
        ));
        // and it dies when idle for the TTL
        a.allow("a.test", true, t0);
        assert!(!a.allowed("a.test", "https://a.test/i.png", false, t0 + ALL_IDLE_TTL));
        assert_eq!(a.pages(), 0, "an expired page is dropped");
    }

    #[test]
    fn the_url_list_and_the_pages_are_bounded() {
        let t0 = Instant::now();
        let mut a = Allow::default();
        a.allow("a.test", false, t0);
        for i in 0..(MAX_URLS + 10) {
            assert!(a.allowed("a.test", &format!("https://a.test/{i}.mp4"), true, t0));
        }
        let late = t0 + ONE_CLICK_WINDOW + Duration::from_secs(1);
        assert!(
            !a.allowed("a.test", "https://a.test/0.mp4", true, late),
            "the oldest was dropped"
        );
        assert!(a.allowed(
            "a.test",
            &format!("https://a.test/{}.mp4", MAX_URLS + 9),
            true,
            late
        ));
        for i in 0..(MAX_PAGES + 20) {
            a.allow(&format!("h{i}.test"), false, t0);
        }
        assert!(a.pages() <= MAX_PAGES);
    }
}
