// Modified by Argus: export `ConnectGate` (connect gate); `pub mod dpi`, the DPI split (inline here so the reviewed diff carries it).
#![deny(unused)]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(test, deny(warnings))]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! # wreq
//!
//! An ergonomic and modular Rust HTTP Client for high-fidelity protocol matching, featuring
//! customizable TLS, JA3/JA4, and HTTP/2 signature capabilities.
//!
//! - Plain bodies, [JSON](#json), [urlencoded](#forms), [multipart]
//! - HTTP Trailer
//! - Cookie Store
//! - [Redirect Policy](#redirect-policies)
//! - Original Header
//! - Rotating [Proxies](#proxies)
//! - [Tower](https://docs.rs/tower/latest/tower) Middleware
//! - [WebSocket](#websocket) Upgrade
//! - HTTPS via [BoringSSL](#tls)
//! - HTTP/2 over TLS Parity
//! - [Certificate Store (CAs & mTLS)](#certificate-store)
//!
//! Additional learning resources include:
//!
//! - [The Rust Cookbook](https://doc.rust-lang.org/stable/book/ch00-00-introduction.html)
//! - [Repository Examples](https://github.com/0x676e67/wreq/tree/main/examples)
//!
//! ## Making a GET request
//!
//! Making a GET request is simple.
//!
//! ```rust
//! # async fn run() -> wreq::Result<()> {
//! let body = wreq::get("https://www.rust-lang.org")
//!     .send()
//!     .await?
//!     .text()
//!     .await?;
//!
//! println!("body = {:?}", body);
//! # Ok(())
//! # }
//! ```
//!
//! **NOTE**: If you plan to perform multiple requests, it is best to create a
//! [`Client`][client] and reuse it, taking advantage of keep-alive connection
//! pooling.
//!
//! ## Making POST requests (or setting request bodies)
//!
//! There are several ways you can set the body of a request. The basic one is
//! by using the `body()` method of a [`RequestBuilder`][builder]. This lets you set the
//! exact raw bytes of what the body should be. It accepts various types,
//! including `String` and `Vec<u8>`. If you wish to pass a custom
//! type, you can use the `wreq::Body` constructors.
//!
//! ```rust
//! # use wreq::Error;
//! #
//! # async fn run() -> Result<(), Error> {
//! let client = wreq::Client::new();
//! let res = client
//!     .post("http://httpbin.org/post")
//!     .body("the exact body that is sent")
//!     .send()
//!     .await?;
//! # Ok(())
//! # }
//! ```
//!
//! ### Forms
//!
//! It's very common to want to send form data in a request body. This can be
//! done with any type that can be serialized into form data.
//!
//! This can be an array of tuples, or a `HashMap`, or a custom type that
//! implements [`Serialize`][serde].
//!
//! The feature `form` is required.
//!
//! ```rust
//! # use wreq::Error;
//! # #[cfg(feature = "form")]
//! # async fn run() -> Result<(), Error> {
//! // This will POST a body of `foo=bar&baz=quux`
//! let params = [("foo", "bar"), ("baz", "quux")];
//! let client = wreq::Client::new();
//! let res = client
//!     .post("http://httpbin.org/post")
//!     .form(&params)
//!     .send()
//!     .await?;
//! # Ok(())
//! # }
//! ```
//!
//! ### JSON
//!
//! There is also a `json` method helper on the [`RequestBuilder`][builder] that works in
//! a similar fashion the `form` method. It can take any value that can be
//! serialized into JSON. The feature `json` is required.
//!
//! ```rust
//! # use wreq::Error;
//! # use std::collections::HashMap;
//! #
//! # #[cfg(feature = "json")]
//! # async fn run() -> Result<(), Error> {
//! // This will POST a body of `{"lang":"rust","body":"json"}`
//! let mut map = HashMap::new();
//! map.insert("lang", "rust");
//! map.insert("body", "json");
//!
//! let client = wreq::Client::new();
//! let res = client
//!     .post("http://httpbin.org/post")
//!     .json(&map)
//!     .send()
//!     .await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Websocket
//!
//! The `websocket` module provides a way to upgrade a connection to a websocket.
//!
//! ```rust,no_run
//! use futures_util::{SinkExt, StreamExt, TryStreamExt};
//! use wreq::{header, ws::message::Message};
//!
//! #[tokio::main]
//! async fn main() -> wreq::Result<()> {
//!     // Use the API you're already familiar with
//!     let websocket = wreq::websocket("wss://echo.websocket.org")
//!         .header(header::USER_AGENT, env!("CARGO_PKG_NAME"))
//!         .send()
//!         .await?;
//!
//!     assert_eq!(websocket.version(), http::Version::HTTP_11);
//!
//!     let (mut tx, mut rx) = websocket.into_websocket().await?.split();
//!
//!     tokio::spawn(async move {
//!         for i in 1..11 {
//!             if let Err(err) = tx.send(Message::text(format!("Hello, World! {i}"))).await {
//!                 eprintln!("failed to send message: {err}");
//!             }
//!         }
//!     });
//!
//!     while let Some(message) = rx.try_next().await? {
//!         if let Message::Text(text) = message {
//!             println!("received: {text}");
//!         }
//!     }
//!
//!     Ok(())
//! }
//! ```
//!
//! ## Redirect Policies
//!
//! By default, the client does not handle HTTP redirects.
//! To customize this behavior, you can use [`redirect::Policy`][redirect] with ClientBuilder.
//!
//! ## Cookies
//!
//! The automatic storing and sending of session cookies can be enabled with
//! the [`cookie_store`][ClientBuilder::cookie_store] method on `ClientBuilder`.
//!
//! ## Proxies
//!
//! **NOTE**: System proxies are enabled by default.
//!
//! System proxies look in environment variables to set HTTP or HTTPS proxies.
//!
//! `HTTP_PROXY` or `http_proxy` provide HTTP proxies for HTTP connections while
//! `HTTPS_PROXY` or `https_proxy` provide HTTPS proxies for HTTPS connections.
//! `ALL_PROXY` or `all_proxy` provide proxies for both HTTP and HTTPS connections.
//! If both the all proxy and HTTP or HTTPS proxy variables are set the more specific
//! HTTP or HTTPS proxies take precedence.
//!
//! These can be overwritten by adding a [`Proxy`] to `ClientBuilder`
//! i.e. `let proxy = wreq::Proxy::http("https://secure.example")?;`
//! or disabled by calling `ClientBuilder::no_proxy()`.
//!
//! `socks` feature is required if you have configured socks proxy like this:
//!
//! ```bash
//! export https_proxy=socks5://127.0.0.1:1086
//! ```
//!
//! * `http://` is the scheme for http proxy
//! * `https://` is the scheme for https proxy
//! * `socks4://` is the scheme for socks4 proxy
//! * `socks4a://` is the scheme for socks4a proxy
//! * `socks5://` is the scheme for socks5 proxy
//! * `socks5h://` is the scheme for socks5h proxy
//!  
//! ## TLS
//!
//! By default, clients will utilize BoringSSL transport layer security to connect to HTTPS targets.
//!
//! - Various parts of TLS can also be configured or even disabled on the `ClientBuilder`.
//!
//! ## Certificate Store
//!
//! By default, wreq uses Mozilla's root certificates through the webpki-roots crate.
//! This static root certificate bundle is not automatically updated and ignores any root
//! certificates installed on the host. You can disable default-features to use the system's default
//! certificate path. Additionally, wreq provides a certificate store for users to customize and
//! update certificates.
//!
//! Custom Certificate Store verification supports Root CA certificates, peer certificates, and
//! self-signed certificate SSL pinning.
//!
//! ## Optional Features
//!
//! The following are a list of [Cargo features][cargo-features] that can be
//! enabled or disabled:
//!
//! - **cookies**: Provides cookie session support.
//! - **gzip**: Provides response body gzip decompression.
//! - **brotli**: Provides response body brotli decompression.
//! - **zstd**: Provides response body zstd decompression.
//! - **deflate**: Provides response body deflate decompression.
//! - **query**: Provides query parameter serialization.
//! - **form**: Provides form data serialization.
//! - **json**: Provides serialization and deserialization for JSON bodies.
//! - **multipart**: Provides functionality for multipart forms.
//! - **charset**: Improved support for decoding text.
//! - **stream**: Adds support for `futures::Stream`.
//! - **socks**: Provides SOCKS5 and SOCKS4 proxy support.
//! - **ws**: Provides websocket support.
//! - **hickory-dns**: Enables a hickory-dns async resolver instead of default threadpool using
//!   `getaddrinfo`.
//! - **webpki-roots** *(enabled by default)*: Use the webpki-roots crate for root certificates.
//! - **system-proxy**: Enable system proxy support.
//! - **tracing**: Enable tracing logging support.
//! - **prefix-symbols**: Prefix BoringSSL symbols to avoid OpenSSL conflicts.
//!
//! [client]: ./struct.Client.html
//! [response]: ./struct.Response.html
//! [get]: ./fn.get.html
//! [builder]: ./struct.RequestBuilder.html
//! [serde]: http://serde.rs
//! [redirect]: crate::redirect
//! [Proxy]: ./struct.Proxy.html
//! [cargo-features]: https://doc.rust-lang.org/stable/cargo/reference/manifest.html#the-features-section

macro_rules! if_tokio_rt {
    (block: { $($tt:tt)* }) => {
        #[cfg(all(feature = "tokio-rt", not(feature = "compio-rt")))]
        $($tt)*
    };
    ($($item:item)*) => {$(
        #[cfg(all(feature = "tokio-rt", not(feature = "compio-rt")))]
        $item
    )*};
}

macro_rules! if_compio_rt {
    (block: { $($tt:tt)* }) => {
        #[cfg(all(feature = "compio-rt", not(feature = "tokio-rt")))]
        $($tt)*
    };
    ($($item:item)*) => {$(
        #[cfg(all(feature = "compio-rt", not(feature = "tokio-rt")))]
        $item
    )*};
}

macro_rules! if_all_rt {
    (block: { $($tt:tt)* }) => {
        #[cfg(all(feature = "tokio-rt", feature = "compio-rt"))]
        $($tt)*
    };
    ($($item:item)*) => {$(
        #[cfg(all(feature = "tokio-rt", feature = "compio-rt"))]
        $item
    )*};
}

macro_rules! if_any_rt {
    ($($item:item)*) => {$(
        #[cfg(any(feature = "tokio-rt", feature = "compio-rt"))]
        $item
    )*};
}

macro_rules! if_no_rt {
    (block: { $($tt:tt)* }) => {
        #[cfg(not(any(feature = "tokio-rt", feature = "compio-rt")))]
        $($tt)*
    };
}

#[macro_use]
mod trace;
#[macro_use]
mod ext;
#[macro_use]
mod config;
mod client;
mod conn;
mod error;
mod group;
mod into_uri;
mod proxy;
mod rt;
mod sync;
mod util;

#[cfg(feature = "cookies")]
pub mod cookie;
pub mod dpi {
//! Splitting the first bytes of a connection in two TCP segments, cut inside the host name, so a
//! middlebox that looks for the name in the first packet does not see all of it.
//!
//! [`SplitFirstWrite`] wraps a stream. Its first write (the TLS ClientHello, or the head of a plain
//! HTTP request) is cut at [`split_point`]: the first `poll_write` takes the part before the cut
//! only, the next one the rest, and every later write passes through. With `TCP_NODELAY` on the
//! socket the two writes leave as two segments.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

static SPLITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many first writes have been cut in two since the process started.
pub fn splits_total() -> u64 {
    SPLITS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Where to cut the first write `first` (a prefix of the connection's first bytes), or `None` to
/// leave it whole.
///
/// * A TLS ClientHello: in the middle of the `server_name` host name (at least one byte of the
///   name before the cut); when the record has no readable name, after its second byte.
/// * A plain HTTP/1 request head: in the middle of the `Host:` value.
/// * Anything else: no cut.
///
/// The cut is always after at least one byte and before the last one.
pub fn split_point(first: &[u8]) -> Option<usize> {
    if first.len() < 2 {
        return None;
    }
    let cut = if first[0] == 0x16 {
        sni_range(first)
            .map(|(at, len)| at + (len / 2).max(1))
            .unwrap_or(2)
    } else {
        host_value_range(first).map(|(at, len)| at + (len / 2).max(1))?
    };
    (cut >= 1 && cut < first.len()).then_some(cut)
}

/// Offset and length of the host name in the `server_name` extension of a ClientHello record.
fn sni_range(b: &[u8]) -> Option<(usize, usize)> {
    // Record header (5), handshake header (4: type, length), version (2), random (32).
    if b.len() < 5 + 4 + 2 + 32 + 1 || b[5] != 1 {
        return None;
    }
    let mut i = 5 + 4 + 2 + 32;
    let u8_at = |i: usize| b.get(i).map(|&v| v as usize);
    let u16_at = |i: usize| Some(((*b.get(i)? as usize) << 8) | *b.get(i + 1)? as usize);
    i += 1 + u8_at(i)?; // session id
    i += 2 + u16_at(i)?; // cipher suites
    i += 1 + u8_at(i)?; // compression methods
    let ext_end = (i + 2 + u16_at(i)?).min(b.len());
    i += 2;
    while i + 4 <= ext_end {
        let (ty, len) = (u16_at(i)?, u16_at(i + 2)?);
        let body = i + 4;
        if ty == 0 {
            // server_name_list: list length (2), then name type (1), name length (2), name.
            if u8_at(body + 2)? != 0 {
                return None;
            }
            let n = u16_at(body + 3)?;
            let at = body + 5;
            return (n > 0 && at + n <= b.len()).then_some((at, n));
        }
        i = body + len;
    }
    None
}

/// Offset and length of the `Host:` value of an HTTP/1 request head.
fn host_value_range(b: &[u8]) -> Option<(usize, usize)> {
    const METHODS: [&[u8]; 9] = [
        b"GET ", b"HEAD ", b"POST ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ",
        b"TRACE ",
    ];
    if !METHODS.iter().any(|m| b.starts_with(m)) {
        return None;
    }
    let mut line = 0;
    while line < b.len() {
        let end = b[line..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map_or(b.len(), |p| line + p);
        let l = &b[line..end];
        if l.len() > 5 && l[..5].eq_ignore_ascii_case(b"host:") {
            let skip = l[5..].iter().take_while(|c| **c == b' ' || **c == b'\t').count();
            let start = line + 5 + skip;
            return (end > start).then_some((start, end - start));
        }
        if end == line {
            return None; // end of the head
        }
        line = end + 2;
    }
    None
}

/// A stream whose first write is cut in two (see the [module](self)). Reads, flushes and every
/// later write pass through.
pub struct SplitFirstWrite<T> {
    inner: T,
    armed: bool,
    /// The first write was cut: the next one is the rest of it.
    rest_pending: bool,
    /// Run once the two writes are done (see [`Self::after_split`]).
    after: Option<Box<dyn FnOnce(&T) + Send + Sync>>,
}

impl<T: std::fmt::Debug> std::fmt::Debug for SplitFirstWrite<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SplitFirstWrite")
            .field("inner", &self.inner)
            .field("armed", &self.armed)
            .finish()
    }
}

impl<T> SplitFirstWrite<T> {
    /// Wrap `inner`. With `enabled` false the wrapper is transparent.
    pub fn new(inner: T, enabled: bool) -> Self {
        SplitFirstWrite {
            inner,
            armed: enabled,
            rest_pending: false,
            after: None,
        }
    }

    /// Run `f` on the wrapped stream once the first write is through, both halves of it when it
    /// is cut (a socket option that must hold while they go out, `TCP_NODELAY`, can be restored
    /// then). Runs at once on a transparent wrapper.
    pub fn after_split(&mut self, f: impl FnOnce(&T) + Send + Sync + 'static) {
        if self.armed || self.rest_pending {
            self.after = Some(Box::new(f));
        } else {
            f(&self.inner);
        }
    }

    fn split_done(&mut self) {
        if let Some(f) = self.after.take() {
            f(&self.inner);
        }
    }

    /// The wrapped stream.
    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    /// The wrapped stream, mutably.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// Unwrap.
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for SplitFirstWrite<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for SplitFirstWrite<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.armed {
            let r = Pin::new(&mut this.inner).poll_write(cx, buf);
            // The rest of the cut write is through (or the stream failed): done.
            if this.rest_pending && r.is_ready() {
                this.rest_pending = false;
                this.split_done();
            }
            return r;
        }
        let cut = split_point(buf);
        let part = cut.map_or(buf, |c| &buf[..c]);
        let r = Pin::new(&mut this.inner).poll_write(cx, part);
        if r.is_ready() {
            this.armed = false;
            if cut.is_some() && matches!(r, Poll::Ready(Ok(_))) {
                SPLITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                this.rest_pending = true;
            } else {
                this.split_done();
            }
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.armed || self.rest_pending {
            let first = bufs.iter().find(|b| !b.is_empty()).map_or(&[][..], |b| &**b);
            return self.poll_write(cx, first);
        }
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        !self.armed && !self.rest_pending && self.inner.is_write_vectored()
    }
}

impl<T: crate::conn::Connection> crate::conn::Connection for SplitFirstWrite<T> {
    fn connected(&self) -> crate::conn::Connected {
        self.inner.connected()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::AsyncWriteExt;

    use super::*;

    /// A minimal TLS 1.3 ClientHello record for `host` (extensions: supported_versions first, so
    /// the name is not the first extension, then server_name).
    pub(crate) fn client_hello(host: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend([0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]); // supported_versions
        let name = host.as_bytes();
        let list = 3 + name.len();
        ext.extend([0x00, 0x00]);
        ext.extend(((list + 2) as u16).to_be_bytes());
        ext.extend((list as u16).to_be_bytes());
        ext.push(0);
        ext.extend((name.len() as u16).to_be_bytes());
        ext.extend(name);
        let mut body = vec![0x03, 0x03];
        body.extend([7u8; 32]);
        body.push(0); // session id
        body.extend([0x00, 0x02, 0x13, 0x01]); // one cipher suite
        body.extend([0x01, 0x00]); // compression
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut hs = vec![0x01, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend(body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    /// Records every `poll_write` call separately.
    #[derive(Default, Clone)]
    struct Segments(Arc<Mutex<Vec<Vec<u8>>>>);

    impl AsyncWrite for Segments {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().unwrap().push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn split_point_inside_sni() {
        let host = "www.example.com";
        let hello = client_hello(host);
        let cut = split_point(&hello).unwrap();
        let at = hello
            .windows(host.len())
            .position(|w| w == host.as_bytes())
            .unwrap();
        assert!(cut > at && cut < at + host.len(), "cut {cut}, name at {at}");
        // A one-letter name at the very end of the record cannot be cut; never a bad cut.
        let tiny = client_hello("a");
        assert!(split_point(&tiny).is_none_or(|c| c >= 1 && c < tiny.len()));
        // No readable name: byte 2 of the record.
        let mut broken = hello.clone();
        broken[5] = 2; // not a ClientHello
        assert_eq!(split_point(&broken), Some(2));
        assert_eq!(split_point(&hello[..3]), Some(2));
        assert_eq!(split_point(&[0x16]), None);
        // A truncated hello that does not reach the name.
        assert_eq!(split_point(&hello[..60]), Some(2));
    }

    #[test]
    fn http1_host_split() {
        let head = b"GET /x HTTP/1.1\r\nAccept: */*\r\nhOsT: example.org:8080\r\n\r\n";
        let cut = split_point(head).unwrap();
        let at = head.windows(11).position(|w| w == b"example.org").unwrap();
        assert!(cut > at && cut < at + "example.org:8080".len());
        assert_eq!(split_point(b"GET / HTTP/1.1\r\nAccept: x\r\n\r\n"), None, "no Host");
        assert_eq!(split_point(b"\x00\x01\x02 not a protocol"), None);
        assert_eq!(split_point(b"GET / HTTP/1.1\r\n\r\nHost: late\r\n"), None, "after the head");
    }

    #[tokio::test]
    async fn the_after_hook_runs_once_both_halves_are_written() {
        let head = b"GET /x HTTP/1.1\r\nHost: example.org\r\n\r\n";
        let seg = Segments::default();
        let mut s = SplitFirstWrite::new(seg.clone(), true);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let at = seen.clone();
        s.after_split(move |inner: &Segments| {
            at.lock().unwrap().push(inner.0.lock().unwrap().len());
        });
        // The first poll_write takes only the part before the cut: the hook has not run.
        let n = std::future::poll_fn(|cx| Pin::new(&mut s).poll_write(cx, head))
            .await
            .unwrap();
        assert!(n < head.len());
        assert!(seen.lock().unwrap().is_empty(), "the rest is still to go");
        s.write_all(&head[n..]).await.unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![2], "ran after the second write, once");
        s.write_all(b"more").await.unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn clienthello_split_two_segments() {
        let host = "split.example.net";
        let hello = client_hello(host);
        let seg = Segments::default();
        let mut s = SplitFirstWrite::new(seg.clone(), true);
        s.write_all(&hello).await.unwrap();
        s.write_all(b"later").await.unwrap();
        s.flush().await.unwrap();
        let w = seg.0.lock().unwrap().clone();
        assert_eq!(w.len(), 3, "the hello in two writes, then the next one whole");
        assert_eq!(w[0].len() + w[1].len(), hello.len());
        assert_eq!([w[0].clone(), w[1].clone()].concat(), hello);
        let name_at = hello
            .windows(host.len())
            .position(|x| x == host.as_bytes())
            .unwrap();
        assert!(w[0].len() > name_at && w[0].len() < name_at + host.len());
        assert_eq!(w[2], b"later");
        // Off: one write.
        let seg = Segments::default();
        let mut s = SplitFirstWrite::new(seg.clone(), false);
        s.write_all(&hello).await.unwrap();
        assert_eq!(seg.0.lock().unwrap().len(), 1);
    }
}
}
pub mod dns;
pub mod header;
pub mod redirect;
pub mod retry;
pub mod tls;

#[cfg(feature = "multipart")]
pub use self::client::multipart;
#[cfg(feature = "ws")]
pub use self::client::ws;
pub use self::{
    client::{
        Client, ClientBuilder,
        body::Body,
        emulate::{Emulation, EmulationBuilder, IntoEmulation},
        request::{Request, RequestBuilder},
        response::Response,
        upgrade::Upgraded,
    },
    error::{Error, Result},
    ext::{ConnectGate, ResponseBuilderExt, ResponseExt},
    group::Group,
    into_uri::IntoUri,
    proxy::{NoProxy, Proxy},
};

pub mod http1 {
    //! HTTP/1 protocol implementation and utilities.

    pub use wreq_proto::http1::{Http1Options, Http1OptionsBuilder};
}

pub mod http2 {
    //! HTTP/2 protocol implementation and utilities.

    pub use http2::frame::{
        Priorities, PrioritiesBuilder, Priority, PseudoId, PseudoOrder, Setting, SettingId,
        SettingsOrder, SettingsOrderBuilder, StreamDependency, StreamId,
    };
    pub use wreq_proto::http2::{Http2Options, Http2OptionsBuilder};
}

pub use http::{Method, StatusCode, Uri, Version};
#[cfg(unix)]
use libc as _;

fn _assert_impls() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    fn assert_clone<T: Clone>() {}

    assert_send::<Client>();
    assert_sync::<Client>();
    assert_clone::<Client>();

    assert_send::<Request>();
    assert_send::<RequestBuilder>();
    #[cfg(feature = "ws")]
    assert_send::<ws::WebSocketRequestBuilder>();

    assert_send::<Response>();
    #[cfg(feature = "ws")]
    assert_send::<ws::WebSocketResponse>();
    #[cfg(feature = "ws")]
    assert_send::<ws::WebSocket>();

    assert_send::<Error>();
    assert_sync::<Error>();
}

/// Shortcut method to quickly make a `GET` request.
///
/// See also the methods on the [`wreq::RequestBuilder`](./struct.RequestBuilder.html)
/// type.
///
/// **NOTE**: This function creates a new internal `Client` on each call,
/// and so should not be used if making many requests. Create a
/// [`Client`](./struct.Client.html) instead.
///
/// # Examples
///
/// ```rust
/// # async fn run() -> wreq::Result<()> {
/// let body = wreq::get("https://www.rust-lang.org")
///     .send()
///     .await?
///     .text()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[inline]
pub fn get<T: IntoUri>(uri: T) -> RequestBuilder {
    Client::new().get(uri)
}

/// Shortcut method to quickly make a `POST` request.
///
/// See also the methods on the [`wreq::RequestBuilder`](./struct.RequestBuilder.html)
/// type.
///
/// **NOTE**: This function creates a new internal `Client` on each call,
/// and so should not be used if making many requests. Create a
/// [`Client`](./struct.Client.html) instead.
///
/// # Examples
///
/// ```rust
/// # async fn run() -> wreq::Result<()> {
/// let res = wreq::post("https://httpbin.org/post")
///     .body("example body")
///     .send()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[inline]
pub fn post<T: IntoUri>(uri: T) -> RequestBuilder {
    Client::new().post(uri)
}

/// Shortcut method to quickly make a `PUT` request.
///
/// See also the methods on the [`wreq::RequestBuilder`](./struct.RequestBuilder.html)
/// type.
///
/// **NOTE**: This function creates a new internal `Client` on each call,
/// and so should not be used if making many requests. Create a
/// [`Client`](./struct.Client.html) instead.
///
/// # Examples
///
/// ```rust
/// # async fn run() -> wreq::Result<()> {
/// let res = wreq::put("https://httpbin.org/put")
///     .body("update content")
///     .send()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[inline]
pub fn put<T: IntoUri>(uri: T) -> RequestBuilder {
    Client::new().put(uri)
}

/// Shortcut method to quickly make a `DELETE` request.
///
/// See also the methods on the [`wreq::RequestBuilder`](./struct.RequestBuilder.html)
/// type.
///
/// **NOTE**: This function creates a new internal `Client` on each call,
/// and so should not be used if making many requests. Create a
/// [`Client`](./struct.Client.html) instead.
///
/// # Examples
///
/// ```rust
/// # async fn run() -> wreq::Result<()> {
/// let res = wreq::delete("https://httpbin.org/delete")
///     .send()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[inline]
pub fn delete<T: IntoUri>(uri: T) -> RequestBuilder {
    Client::new().delete(uri)
}

/// Shortcut method to quickly make a `HEAD` request.
///
/// See also the methods on the [`wreq::RequestBuilder`](./struct.RequestBuilder.html)
/// type.
///
/// **NOTE**: This function creates a new internal `Client` on each call,
/// and so should not be used if making many requests. Create a
/// [`Client`](./struct.Client.html) instead.
///
/// # Examples
///
/// ```rust
/// # async fn run() -> wreq::Result<()> {
/// let res = wreq::head("https://httpbin.org/get")
///     .send()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[inline]
pub fn head<T: IntoUri>(uri: T) -> RequestBuilder {
    Client::new().head(uri)
}

/// Shortcut method to quickly make a `PATCH` request.
///
/// See also the methods on the [`wreq::RequestBuilder`](./struct.RequestBuilder.html)
/// type.
///
/// **NOTE**: This function creates a new internal `Client` on each call,
/// and so should not be used if making many requests. Create a
/// [`Client`](./struct.Client.html) instead.
///
/// # Examples
///
/// ```rust
/// # async fn run() -> wreq::Result<()> {
/// let res = wreq::patch("https://httpbin.org/patch")
///     .body("patch content")
///     .send()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[inline]
pub fn patch<T: IntoUri>(uri: T) -> RequestBuilder {
    Client::new().patch(uri)
}

/// Shortcut method to quickly make an `OPTIONS` request.
///
/// See also the methods on the [`wreq::RequestBuilder`](./struct.RequestBuilder.html)
/// type.
///
/// **NOTE**: This function creates a new internal `Client` on each call,
/// and so should not be used if making many requests. Create a
/// [`Client`](./struct.Client.html) instead.
///
/// # Examples
///
/// ```rust
/// # async fn run() -> wreq::Result<()> {
/// let res = wreq::options("https://httpbin.org/get")
///     .send()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[inline]
pub fn options<T: IntoUri>(uri: T) -> RequestBuilder {
    Client::new().options(uri)
}

/// Shortcut method to quickly make a request with a custom HTTP method.
///
/// See also the methods on the [`wreq::RequestBuilder`](./struct.RequestBuilder.html)
/// type.
///
/// **NOTE**: This function creates a new internal `Client` on each call,
/// and so should not be used if making many requests. Create a
/// [`Client`](./struct.Client.html) instead.
///
/// # Examples
///
/// ```rust
/// # async fn run() -> wreq::Result<()> {
/// use http::Method;
/// let res = wreq::request(Method::TRACE, "https://httpbin.org/trace")
///     .send()
///     .await?;
/// # Ok(())
/// # }
/// ```
#[inline]
pub fn request<T: IntoUri>(method: Method, uri: T) -> RequestBuilder {
    Client::new().request(method, uri)
}

/// Shortcut method to quickly make a WebSocket request.
///
/// See also the methods on the
/// [`wreq::ws::WebSocketRequestBuilder`](./ws/struct.WebSocketRequestBuilder.html) type.
///
/// **NOTE**: This function creates a new internal `Client` on each call,
/// and so should not be used if making many requests. Create a
/// [`Client`](./struct.Client.html) instead.
///
/// # Examples
///
/// ```rust
/// # async fn run() -> wreq::Result<()> {
/// use futures_util::{SinkExt, StreamExt, TryStreamExt};
/// use wreq::{header, ws::message::Message};
///
/// let resp = wreq::websocket("wss://echo.websocket.org")
///     .header(header::USER_AGENT, env!("CARGO_PKG_NAME"))
///     .read_buffer_size(1024 * 1024)
///     .send()
///     .await?;
///
/// assert_eq!(resp.version(), http::Version::HTTP_11);
///
/// let websocket = resp.into_websocket().await?;
/// if let Some(protocol) = websocket.protocol() {
///     println!("WebSocket subprotocol: {:?}", protocol);
/// }
///
/// let (mut tx, mut rx) = websocket.split();
///
/// tokio::spawn(async move {
///     for i in 1..11 {
///         if let Err(err) = tx.send(Message::text(format!("Hello, World! {i}"))).await {
///             eprintln!("failed to send message: {err}");
///         }
///     }
/// });
///
/// while let Some(message) = rx.try_next().await? {
///     if let Message::Text(text) = message {
///         println!("received: {text}");
///     }
/// }
/// # Ok(())
/// # }
/// ```
#[inline]
#[cfg(feature = "ws")]
#[cfg_attr(docsrs, doc(cfg(feature = "ws")))]
pub fn websocket<T: IntoUri>(uri: T) -> ws::WebSocketRequestBuilder {
    Client::new().websocket(uri)
}
