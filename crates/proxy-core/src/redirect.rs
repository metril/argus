//! Synthetic responses the proxy answers itself: block responses shaped to the request type,
//! `$redirect` resource bodies, and `$removeparam` navigation redirects.
//!
//! Every response carries `x-adblock`: `blocked`, `redirected` or `rewritten`.

use crate::inject::{full_body, ProxyBody};
use crate::request_type::RequestType;
use bytes::Bytes;
use common::config::BlockResponse;
use filter_engine::{MatchResult, RedirectResource};
use hyper::{Response, StatusCode};

/// 1x1 transparent GIF.
const GIF_1X1: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x01, 0x44, 0x00, 0x3b,
];

fn base(status: StatusCode, tag: &'static str) -> hyper::http::response::Builder {
    Response::builder()
        .status(status)
        .header("x-adblock", tag)
        .header("cache-control", "no-store")
        // Let blocked/redirected cross-origin subresources and fetches be consumed quietly.
        .header("cross-origin-resource-policy", "cross-origin")
        .header("access-control-allow-origin", "*")
}

fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

fn block_page(url: &str, rule: &str) -> String {
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Blocked</title>\
         <style>body{{font:16px system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#222}}\
         code{{background:#eee;padding:.1em .3em;word-break:break-all}}</style></head><body>\
         <h1>Request blocked</h1><p>This page was blocked by the ad blocker.</p>\
         <p>URL: <code>{}</code></p><p>Rule: <code>{}</code></p></body></html>",
        html_escape(url),
        html_escape(rule)
    )
}

fn reason_text(r: Option<common::certstore::FailReason>) -> &'static str {
    use common::certstore::FailReason as R;
    match r {
        Some(R::Expired) => "The certificate has expired.",
        Some(R::NotYetValid) => "The certificate is not valid yet.",
        Some(R::NameMismatch) => "The certificate is not valid for this host name.",
        Some(R::UnknownIssuer) => {
            "The certificate was issued by an unknown or untrusted authority."
        }
        Some(R::Distrusted) => {
            "The authority that issued the certificate is no longer trusted for certificates like this one."
        }
        _ => "The server's certificate or TLS handshake could not be verified.",
    }
}

fn cert_error_page(host: &str, info: Option<&common::certstore::CertInfo>) -> String {
    let details = info.map_or_else(String::new, |i| {
        format!(
            "<p>Issuer: <code>{}</code></p><p>Subject: <code>{}</code></p>\
             <p>Valid: <code>{}</code> to <code>{}</code></p>\
             <p>Fingerprint (SHA-256): <code>{}</code></p>",
            html_escape(&i.issuer),
            html_escape(&i.subject),
            html_escape(&i.not_before),
            html_escape(&i.not_after),
            html_escape(&i.fp)
        )
    });
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Insecure connection blocked</title>\
         <style>body{{font:16px system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#222}}\
         code{{background:#eee;padding:.1em .3em;word-break:break-all}}</style></head><body>\
         <h1>Connection blocked</h1>\
         <p>Argus did not connect to <code>{}</code> because the server's certificate is not trustworthy.</p>\
         <p>{}</p>{}\
         <p>The request was not forwarded. Inspect the certificate in the Argus web UI request log.</p>\
         </body></html>",
        html_escape(host),
        reason_text(info.and_then(|i| i.reason)),
        details
    )
}

/// Page served when the upstream server's TLS certificate failed verification: names the host,
/// the reason and the issuer. The request stays blocked (`502`, `x-adblock: cert-error`).
pub fn cert_error_response(
    host: &str,
    info: Option<&common::certstore::CertInfo>,
) -> Response<ProxyBody> {
    base(StatusCode::BAD_GATEWAY, "cert-error")
        .header("content-type", "text/html; charset=utf-8")
        .body(full_body(Bytes::from(cert_error_page(host, info))))
        .expect("static cert error response")
}

/// Response for a blocked request, shaped to what the requester expects.
pub fn block_response(ty: RequestType, verdict: &MatchResult, url: &str) -> Response<ProxyBody> {
    let (status, ctype, body): (StatusCode, Option<&str>, Bytes) = match ty {
        RequestType::Document => (
            StatusCode::FORBIDDEN,
            Some("text/html; charset=utf-8"),
            Bytes::from(block_page(
                url,
                verdict.matched_rule.as_deref().unwrap_or("unknown"),
            )),
        ),
        // A blank frame, not a nested error page.
        RequestType::Subdocument => (
            StatusCode::OK,
            Some("text/html; charset=utf-8"),
            Bytes::from_static(b"<!DOCTYPE html><html><head></head><body></body></html>"),
        ),
        RequestType::Image => (
            StatusCode::OK,
            Some("image/gif"),
            Bytes::from_static(GIF_1X1),
        ),
        RequestType::Script => (StatusCode::OK, Some("application/javascript"), Bytes::new()),
        RequestType::Stylesheet => (StatusCode::OK, Some("text/css"), Bytes::new()),
        // XHR/fetch, media, fonts, pings, objects, other: nothing to say.
        _ => (StatusCode::NO_CONTENT, None, Bytes::new()),
    };
    let mut b = base(status, "blocked");
    if let Some(c) = ctype {
        b = b.header("content-type", c);
    }
    b.body(full_body(body)).expect("static block response")
}

/// The answer to an image or media request `no-large-media` holds back: bodiless and never
/// stored, so the element fires `error` (and the extension can offer to load it). `x-adblock:
/// large-media` tells the extension which responses these are.
pub fn large_media_response() -> Response<ProxyBody> {
    base(StatusCode::FORBIDDEN, "large-media")
        .body(full_body(Bytes::new()))
        .expect("static large media response")
}

/// Response for a request the script policy refused: the shape of [`block_response`], tagged
/// `x-adblock: policy`.
pub fn policy_block_response(ty: RequestType, url: &str) -> Response<ProxyBody> {
    let mut r = block_response(ty, &MatchResult::blocked("script-policy"), url);
    r.headers_mut().insert(
        "x-adblock",
        hyper::header::HeaderValue::from_static("policy"),
    );
    r
}

/// How a block is carried out: answered with a response, or aborted (the request fails like a
/// network error).
pub enum BlockOutcome {
    Respond(Response<ProxyBody>),
    Abort,
}

impl BlockOutcome {
    /// The response, or the abort as an error for the service to return (HTTP/2: that stream is
    /// reset with CANCEL; HTTP/1: the connection is closed).
    pub fn into_result(self) -> crate::Result<Response<ProxyBody>> {
        match self {
            Self::Respond(r) => Ok(r),
            Self::Abort => Err(crate::Error::blocked()),
        }
    }
}

/// Whether a block of `ty` is aborted under `mode`. The single decision point: documents keep
/// their block page, subdocuments a blank page and images a GIF (so no error pages or broken
/// icons show up in ad slots); everything else fails like a network error under `fail`.
pub fn aborts(mode: BlockResponse, ty: RequestType) -> bool {
    mode == BlockResponse::Fail
        && !matches!(
            ty,
            RequestType::Document | RequestType::Subdocument | RequestType::Image
        )
}

/// Whether an upstream failure (no DNS answer, refused, reset, TLS failure, timeout) for a
/// request of `ty` is surfaced as a network error, as a direct connection would give. Documents
/// keep their error page, and so do clients that are not browsers (no `Sec-Fetch-Mode`: curl,
/// apt, ...), which read the status. `block_response = synthetic` restores the synthesized
/// 502/504 for every type (debugging).
pub fn aborts_upstream_failure(
    mode: BlockResponse,
    ty: RequestType,
    headers: &hyper::HeaderMap,
) -> bool {
    mode == BlockResponse::Fail
        && ty != RequestType::Document
        && headers.contains_key("sec-fetch-mode")
}

/// Whether a `$redirect` match is aborted instead of served: under `fail`, a `no-cors`
/// fetch/XHR/beacon (`Sec-Fetch-Mode: no-cors`, `Sec-Fetch-Dest: empty`). Its response is opaque,
/// so the page cannot read the stub, and uBO on Firefox ends up failing it (Firefox rejects the
/// redirect to an extension resource). Cors-mode fetches and element loads keep the stub.
pub fn aborts_redirect(mode: BlockResponse, headers: &hyper::HeaderMap) -> bool {
    let is = |n: &str, v: &str| headers.get(n).is_some_and(|h| h.as_bytes() == v.as_bytes());
    mode == BlockResponse::Fail && is("sec-fetch-mode", "no-cors") && is("sec-fetch-dest", "empty")
}

/// The outcome recorded in the request log for a block of `ty` under `mode`.
pub fn log_outcome(mode: BlockResponse, ty: RequestType) -> filter_engine::EventOutcome {
    if aborts(mode, ty) {
        filter_engine::EventOutcome::Aborted
    } else {
        filter_engine::EventOutcome::Synthetic
    }
}

/// Carry out a block of `ty` under `mode`.
pub fn block_outcome(
    mode: BlockResponse,
    ty: RequestType,
    verdict: &MatchResult,
    url: &str,
) -> BlockOutcome {
    if aborts(mode, ty) {
        BlockOutcome::Abort
    } else {
        BlockOutcome::Respond(block_response(ty, verdict, url))
    }
}

/// [`block_outcome`] for a request the script policy refused (`x-adblock: policy`).
pub fn policy_block_outcome(mode: BlockResponse, ty: RequestType, url: &str) -> BlockOutcome {
    if aborts(mode, ty) {
        BlockOutcome::Abort
    } else {
        BlockOutcome::Respond(policy_block_response(ty, url))
    }
}

/// Serve a `$redirect` resource in place of the original response.
///
/// Status 200 with the resource's MIME type. `origin` is the request's `Origin` header: a
/// credentialed cross-origin `fetch`/XHR (which a wildcard `access-control-allow-origin` would
/// fail) gets that origin echoed back, so the page cannot tell the answer from a real one.
pub fn redirect_response(res: RedirectResource, origin: Option<&str>) -> Response<ProxyBody> {
    let mut r = base(StatusCode::OK, "redirected")
        .header("content-type", res.mime)
        .body(full_body(Bytes::from(res.body)))
        .expect("redirect response");
    if let Some(o) = origin.filter(|o| *o != "null") {
        if let Ok(v) = hyper::header::HeaderValue::from_str(o) {
            let h = r.headers_mut();
            h.insert("access-control-allow-origin", v);
            h.insert(
                "access-control-allow-credentials",
                hyper::header::HeaderValue::from_static("true"),
            );
            h.insert("vary", hyper::header::HeaderValue::from_static("origin"));
        }
    }
    r
}

/// 307 to the `$removeparam`-cleaned URL (document navigations). Default ports are normalized
/// away so the client sees a natural URL.
pub fn rewrite_redirect(new_url: &str) -> Response<ProxyBody> {
    // Only the scheme's default port is dropped; every other byte of the cleaned URL stays
    // exactly as the rule engine produced it (`url::Url` would re-encode some of them).
    let plain = crate::ext::rule_url(new_url);
    let location = if plain.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        plain.into_owned()
    } else {
        url::Url::parse(new_url)
            .map(String::from)
            .unwrap_or_else(|_| new_url.to_string())
    };
    base(StatusCode::TEMPORARY_REDIRECT, "rewritten")
        .header("location", location)
        .body(full_body(Bytes::new()))
        .expect("rewrite redirect")
}

/// 307 to the destination a `$urlskip` rule extracted from a navigation (`x-adblock: skipped`).
pub fn skip_redirect(target: &str) -> Response<ProxyBody> {
    let mut r = rewrite_redirect(target);
    r.headers_mut().insert(
        "x-adblock",
        hyper::header::HeaderValue::from_static("skipped"),
    );
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    async fn body_of(r: Response<ProxyBody>) -> Bytes {
        r.into_body().collect().await.unwrap().to_bytes()
    }

    #[tokio::test]
    async fn block_response_shapes() {
        let v = MatchResult::blocked("||a.test^<x>");
        let doc = block_response(RequestType::Document, &v, "https://a.test/?q=\"1\"");
        assert_eq!(doc.status(), 403);
        assert_eq!(doc.headers()["x-adblock"], "blocked");
        let html = String::from_utf8(body_of(doc).await.to_vec()).unwrap();
        assert!(html.contains("||a.test^&lt;x&gt;"), "{html}");
        assert!(html.contains("q=&quot;1&quot;"), "{html}");

        let img = block_response(RequestType::Image, &v, "u");
        assert_eq!(img.headers()["content-type"], "image/gif");
        assert_eq!(body_of(img).await.as_ref(), GIF_1X1);

        for (ty, ct) in [
            (RequestType::Script, "application/javascript"),
            (RequestType::Stylesheet, "text/css"),
        ] {
            let r = block_response(ty, &v, "u");
            assert_eq!(r.status(), 200);
            assert_eq!(r.headers()["content-type"], ct);
            assert!(body_of(r).await.is_empty());
        }
        for ty in [
            RequestType::Xhr,
            RequestType::Ping,
            RequestType::Media,
            RequestType::Other,
        ] {
            let r = block_response(ty, &v, "u");
            assert_eq!(r.status(), 204);
            assert_eq!(r.headers()["x-adblock"], "blocked");
        }
        let sub = block_response(RequestType::Subdocument, &v, "u");
        assert_eq!(sub.status(), 200);
    }

    #[test]
    fn rewrite_redirect_keeps_the_cleaned_url_bytes() {
        // `url::Url` would turn `|` into `%7C` and re-case nothing else; keep it as given.
        let r = rewrite_redirect("https://a.test:443/p?x=%2f%7e&y=a|b&z=%E2%82%AC");
        assert_eq!(
            r.headers()["location"],
            "https://a.test/p?x=%2f%7e&y=a|b&z=%E2%82%AC"
        );
    }

    #[test]
    fn every_synthetic_response_is_tagged_and_uncacheable() {
        use RequestType::*;
        let v = MatchResult::blocked("||a.test^");
        for ty in [
            Document,
            Subdocument,
            Image,
            Script,
            Stylesheet,
            Xhr,
            Ping,
            Media,
            Other,
        ] {
            let r = block_response(ty, &v, "u");
            assert_eq!(r.headers()["x-adblock"], "blocked", "{ty:?}");
            assert_eq!(r.headers()["cache-control"], "no-store", "{ty:?}");
        }
        let r = redirect_response(
            RedirectResource {
                mime: "text/javascript".into(),
                body: vec![],
            },
            None,
        );
        assert_eq!(r.headers()["cache-control"], "no-store");
        assert_eq!(
            rewrite_redirect("https://a.test/").headers()["cache-control"],
            "no-store"
        );
    }

    #[test]
    fn redirect_echoes_the_request_origin_for_credentialed_cors() {
        let res = || RedirectResource {
            mime: "application/javascript".into(),
            body: vec![],
        };
        let r = redirect_response(res(), Some("https://site.test"));
        let h = r.headers();
        assert_eq!(h["access-control-allow-origin"], "https://site.test");
        assert_eq!(h["access-control-allow-credentials"], "true");
        assert_eq!(h["content-type"], "application/javascript");
        assert_eq!(r.status(), 200);
        // No `nosniff`: a text/plain stub for a `$script` / `$stylesheet` redirect must still run.
        assert!(h.get("x-content-type-options").is_none());
        assert_eq!(h["cross-origin-resource-policy"], "cross-origin");
        let r = redirect_response(res(), Some("null"));
        assert_eq!(r.headers()["access-control-allow-origin"], "*");
    }

    #[tokio::test]
    async fn redirect_and_rewrite_responses() {
        let r = redirect_response(
            RedirectResource {
                mime: "image/gif".into(),
                body: vec![1, 2, 3],
            },
            None,
        );
        assert_eq!(r.headers()["content-type"], "image/gif");
        assert_eq!(r.headers()["x-adblock"], "redirected");
        assert_eq!(body_of(r).await.as_ref(), &[1, 2, 3]);

        let r = rewrite_redirect("https://a.test:443/p?x=1");
        assert_eq!(r.status(), 307);
        assert_eq!(r.headers()["location"], "https://a.test/p?x=1");
    }
}

#[cfg(test)]
mod outcome_tests {
    use super::*;
    use RequestType::*;

    #[test]
    fn only_documents_frames_and_images_are_answered_under_fail() {
        for ty in [Document, Subdocument, Image] {
            assert!(!aborts(BlockResponse::Fail, ty), "{ty:?}");
        }
        for ty in [
            Script, Stylesheet, Font, Media, Xhr, Websocket, Ping, Object, Other,
        ] {
            assert!(aborts(BlockResponse::Fail, ty), "{ty:?}");
            assert!(!aborts(BlockResponse::Synthetic, ty), "{ty:?}");
        }
        let v = MatchResult::blocked("||a^");
        assert!(matches!(
            block_outcome(BlockResponse::Fail, Script, &v, "u"),
            BlockOutcome::Abort
        ));
        assert!(matches!(
            block_outcome(BlockResponse::Fail, Image, &v, "u"),
            BlockOutcome::Respond(_)
        ));
        assert!(matches!(
            policy_block_outcome(BlockResponse::Synthetic, Script, "u"),
            BlockOutcome::Respond(_)
        ));
        assert!(matches!(
            policy_block_outcome(BlockResponse::Fail, Xhr, "u"),
            BlockOutcome::Abort
        ));
    }

    #[test]
    fn abort_is_an_h2_cancel_error() {
        let e = BlockOutcome::Abort.into_result().unwrap_err();
        assert!(e.is_blocked());
        // hyper reads the reset reason from the `h2::Error` in the source chain.
        let src = std::error::Error::source(&e).and_then(|s| s.downcast_ref::<h2::Error>());
        assert_eq!(src.and_then(|h| h.reason()), Some(h2::Reason::CANCEL));
        assert!(crate::Error::chain_is_blocked(&e));
    }
}
