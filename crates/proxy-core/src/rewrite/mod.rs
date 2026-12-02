//! The response-rewriting pipeline.
//!
//! ```text
//! upstream bytes ─ decode (gzip/deflate/br/zstd, stacked, in order)
//!                ─ peek (sniff + charset)  ── not HTML / not decodable ─▶ original bytes, untouched
//!                ─ charset handling ─ lol_html transforms ─ re-encode ─▶ client
//! ```
//!
//! Every stage is a pull-driven stream over fixed-size windows, so backpressure reaches the
//! upstream socket and dropping the client body drops the upstream read.
//!
//! # Plug point
//!
//! A [`TransformSource`] (installed with `ProxyContext::set_transform_source`) is asked once per
//! response for a [`ResponseTransforms`]; the pipeline applies whatever is present. The built-in
//! cosmetic injection is independent of it.

pub mod budget;
pub mod charset;
pub mod codec;
pub mod html;
pub mod pipeline;

#[cfg(test)]
mod stage_tests;

use crate::request_type::RequestType;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::StatusCode;
use std::sync::Arc;

/// Where an [`Injection`] goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectPos {
    /// Immediately after `<head>` opens (before the built-in injection).
    HeadStart,
    /// Before `</head>` (only when the document has that end tag).
    HeadEnd,
    /// Immediately after `<body>` opens.
    BodyStart,
    /// Before `</body>` (only when the document has that end tag).
    BodyEnd,
}

/// Extra markup to insert into an HTML document.
#[derive(Debug, Clone)]
pub struct Injection {
    pub pos: InjectPos,
    /// HTML. Must be ASCII for non-UTF-8 documents to stay byte-exact (non-ASCII is encoded by
    /// the rewriter but may not be representable in the document's charset).
    pub html: String,
}

/// A text-node replacement for HTML documents (`$replace` against markup text).
#[derive(Debug, Clone)]
pub struct TextReplacement {
    /// Only text inside elements matching this CSS selector; `None` for every text node outside
    /// `<script>`/`<style>`.
    pub selector: Option<String>,
    pub find: regex::Regex,
    pub replace: String,
}

/// An edit to the response headers (applied whether or not the body is touched).
#[derive(Debug, Clone)]
pub enum HeaderEdit {
    Set(HeaderName, HeaderValue),
    Append(HeaderName, HeaderValue),
    Remove(HeaderName),
}

/// Whole-body transform for non-HTML responses (JSON, JavaScript, text). The body is buffered
/// up to [`BodyTransform::max_body_bytes`]; larger bodies are passed through untouched.
pub trait BodyTransform: Send + Sync {
    /// Largest decoded body to buffer.
    fn max_body_bytes(&self) -> usize {
        ext_rules::body_cap()
    }
    /// Whether to look at a body with this (lowercased, parameter-free) media type.
    fn applies_to(&self, media_type: &str) -> bool {
        media_type == "application/json"
            || media_type.ends_with("+json")
            || media_type == "application/javascript"
            || media_type == "text/javascript"
            || media_type == "text/plain"
    }
    /// `Some(new_body)` to replace the body, `None` to leave it as it was. The input is UTF-8 or
    /// whatever bytes the origin sent; honour the response's charset yourself if it matters.
    fn apply(&self, body: &[u8]) -> Option<Vec<u8>>;
}

/// Removes elements whose content has to be looked at (`:has-text`, `tag-content`,
/// `max-length`): the matching element is dropped when `accept` approves its content and its
/// length is within bounds. Content is buffered per element, never more than `max_len` + 1
/// bytes; the document itself is buffered (bounded) so the decision can precede the output.
#[derive(Clone)]
pub struct ElementFilter {
    pub selector: String,
    pub accept: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    pub min_len: usize,
    pub max_len: usize,
}

impl std::fmt::Debug for ElementFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElementFilter")
            .field("selector", &self.selector)
            .field("min_len", &self.min_len)
            .field("max_len", &self.max_len)
            .finish()
    }
}

/// HTML filters (`##^` with operators, AdGuard `$$` with ancestor context) that need the parsed
/// document: it is buffered (at most [`pipeline::MAX_DOM_DOCUMENT`] decoded bytes), parsed into a
/// tree, filtered, and written back. Only a document that some such rule matched takes this path;
/// every other HTML document is rewritten as a stream.
#[derive(Clone)]
pub struct DomFilters {
    pub rules: Vec<ext_rules::HtmlRemoval>,
    /// The response's allowance of regex work, shared with its other rules.
    pub budget: Arc<ext_rules::SharedBudget>,
}

impl std::fmt::Debug for DomFilters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomFilters")
            .field("rules", &self.rules.len())
            .finish()
    }
}

/// Everything to do to one response, computed once from the request URL, type and headers.
#[derive(Default, Clone)]
pub struct ResponseTransforms {
    /// Userscripts the page's `$extension` exceptions switch off.
    pub userscripts_off: ext_rules::UserscriptOff,
    /// Removals that need the parsed document.
    pub dom_filters: Option<DomFilters>,
    /// `ext_rules::target` bits that URL-scoped exceptions (`$elemhide`, `$jsinject`, ...) switch
    /// off for this page; applied to the cosmetic engine's output too.
    pub disabled: u32,
    /// The part of `disabled` the profile's own rules' exceptions gave: all that reaches the own
    /// engine's cosmetics (a list's exception never cancels an own rule).
    pub disabled_own: u32,
    /// Replace the response with the block response (a `$header` rule matched).
    pub block: Option<String>,
    /// The `$header` rule behind `block` is one of the profile's own: a list's page-level
    /// exception does not lift it.
    pub block_own: bool,
    /// JavaScript from trusted rules (`#%#`, scriptlets, snippets), run before page scripts.
    pub scripts: Vec<String>,
    /// Scriptlet calls (name, arguments) to resolve against the resource library: uBO code when
    /// it has the scriptlet, else the page runtime's own implementation.
    pub scriptlets: Vec<(String, Vec<String>, bool)>,
    /// Procedural CSS for the in-page evaluator: selector, optional style declarations and the
    /// optional media query the style is limited to.
    pub procedural: Vec<(String, Option<String>, Option<String>)>,
    /// The entries of `procedural` that a rule with a host or location of its own gave (the rest
    /// are generic).
    pub procedural_site: Vec<(String, Option<String>, Option<String>)>,
    /// How many of the last entries of `scripts`, `scriptlets` and `procedural` the profile's own
    /// rules gave (the lists' come first).
    pub scripts_own: usize,
    pub scriptlets_own: usize,
    pub procedural_own: usize,
    /// Content-dependent element removals.
    pub element_filters: Vec<ElementFilter>,
    /// Elements to delete from HTML documents (HTML filters, `##^`).
    pub remove_selectors: Vec<String>,
    /// Text replacements in HTML text nodes.
    pub text_replacements: Vec<TextReplacement>,
    /// Header edits.
    pub header_edits: Vec<HeaderEdit>,
    /// `$csp` / `$inline-*` policies to add as `Content-Security-Policy` headers (a document or
    /// frame response). Not header edits: the caller adapts them to the nonce of its own tags.
    pub csp: Vec<String>,
    /// `$referrerpolicy`: also written into the document's `<meta name="referrer">`.
    pub referrer_policy: Option<String>,
    /// The rule behind `referrer_policy` is untrusted: it may only tighten (the `<meta>` keeps the
    /// stricter of its own content and the rule's value).
    pub referrer_tighten: bool,
    /// How many of the last entries of `csp` come from the profile's own rules, and whether
    /// `referrer_policy` does: an engine-held `@@$document` of the lists cancels the others only.
    pub csp_own: usize,
    pub referrer_own: bool,
    /// The `Referrer-Policy` header value the rule sets, replacing the site's lines. Kept apart
    /// from `header_edits` so that cancelling the rule leaves unrelated edits alone.
    pub referrer_header: Option<HeaderValue>,
    /// Extra injections into HTML documents.
    pub injections: Vec<Injection>,
    /// Transform for non-HTML bodies.
    pub body: Option<Arc<dyn BodyTransform>>,
    /// `Set-Cookie` lines `$cookie` rules removed or changed (for cookie provenance).
    pub cookie_touches: Vec<CookieTouch>,
}

/// A `Set-Cookie` line a `$cookie` rule touched, with the rule's text and list.
#[derive(Debug, Clone)]
pub struct CookieTouch {
    /// Position among the response's visible-ASCII `Set-Cookie` lines.
    pub index: usize,
    pub stripped: bool,
    /// The rule that removed the line; for a changed line, that of its first changed attribute.
    pub rule: String,
    pub list_id: Option<String>,
    /// What a rule set and the rule whose value won, per attribute.
    pub max_age: Option<(u64, CookieSource)>,
    pub same_site: Option<(ext_rules::SameSite, CookieSource)>,
}

/// A rule and its list.
#[derive(Debug, Clone)]
pub struct CookieSource {
    pub rule: String,
    pub list_id: Option<String>,
}

impl ResponseTransforms {
    /// Does this plan rewrite something a page-level exception could switch off (headers, cookies,
    /// bodies, HTML)? Without it nothing needs the page looked up.
    pub fn has_rewrites(&self) -> bool {
        !self.header_edits.is_empty()
            || self.body.is_some()
            || !self.cookie_touches.is_empty()
            || self.dom_filters.is_some()
            || !self.element_filters.is_empty()
            || !self.remove_selectors.is_empty()
            || !self.text_replacements.is_empty()
    }

    /// A cheap fingerprint of what [`Self::has_rewrites`] looks at, to tell whether judging the
    /// response again changed it.
    pub fn rewrite_key(&self) -> [usize; 7] {
        [
            self.header_edits.len(),
            usize::from(self.body.is_some()),
            self.cookie_touches.len(),
            usize::from(self.dom_filters.is_some()),
            self.element_filters.len(),
            self.remove_selectors.len(),
            self.text_replacements.len(),
        ]
    }

    pub fn is_empty(&self) -> bool {
        self.block.is_none()
            && self.dom_filters.is_none()
            && self.scripts.is_empty()
            && self.scriptlets.is_empty()
            && self.procedural.is_empty()
            && self.element_filters.is_empty()
            && self.remove_selectors.is_empty()
            && self.text_replacements.is_empty()
            && self.header_edits.is_empty()
            && self.referrer_header.is_none()
            && self.injections.is_empty()
            && self.body.is_none()
    }

    /// Whether any HTML-body work is requested.
    pub fn touches_html(&self) -> bool {
        !self.scripts.is_empty()
            || !self.scriptlets.is_empty()
            || !self.procedural.is_empty()
            || !self.element_filters.is_empty()
            || self.dom_filters.is_some()
            || !self.remove_selectors.is_empty()
            || !self.text_replacements.is_empty()
            || !self.injections.is_empty()
    }
}

/// What a [`TransformSource`] sees of the exchange.
pub struct ResponseInfo<'a> {
    /// The extended-rule builds the request was decided against (the lists' and the profile's
    /// own), so the response is judged by the same builds as the request.
    pub gens: Option<&'a crate::ext::ExtGens>,
    pub method: &'a str,
    /// Page the request came from (`""` when unknown).
    pub source_url: &'a str,
    /// The tab's top pages the response may belong to (several for a frame shared by tabs the
    /// proxy cannot tell apart; empty when unknown or when no rule needs them), for `top=` rules.
    pub top_urls: &'a [&'a str],
    pub url: &'a str,
    pub request_type: RequestType,
    pub status: StatusCode,
    pub request_headers: &'a HeaderMap,
    pub response_headers: &'a HeaderMap,
    /// What the page-level exceptions of the page that made the request switch off for a rule of
    /// each layer ([`ext_rules::target`] bits; 0: nothing). The rules they reach do not apply.
    pub page_mask: [u32; 2],
}

/// Supplies [`ResponseTransforms`] per response (implemented by the extended-rules crate).
pub trait TransformSource: Send + Sync {
    /// Called once per response, before any body byte is read. `None` means nothing to do.
    fn transforms_for(&self, info: &ResponseInfo<'_>) -> Option<ResponseTransforms>;
}

/// Adapts the `content` of a meta CSP; `None` means unchanged.
pub type MetaCsp = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Script-policy rewriting for one document: the instructions plus what is needed to judge URLs.
pub struct PolicyHtml {
    pub compiled: Arc<script_policy::CompiledPolicy>,
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub actions: script_policy::HtmlActions,
}

/// The HTML-body work for one response, resolved by the caller.
#[derive(Clone, Default)]
pub struct HtmlPlan {
    /// Our own markup, inserted right after `<head>` (or before the first element).
    pub head_html: String,
    pub injections: Vec<Injection>,
    pub remove_selectors: Vec<String>,
    pub replacements: Vec<TextReplacement>,
    /// Content-dependent removals (need the buffered document, see [`ElementFilter`]).
    pub element_filters: Vec<ElementFilter>,
    /// Removals that need the parsed document (see [`DomFilters`]).
    pub dom_filters: Option<DomFilters>,
    /// Adapts `<meta http-equiv="content-security-policy">` content; `None` return = unchanged.
    pub meta_csp: Option<MetaCsp>,
    /// `$referrerpolicy`: the `content` of `<meta name="referrer">` becomes this.
    pub meta_referrer: Option<String>,
    /// `meta_referrer` comes from an untrusted rule: keep the meta's own policy if it is stricter.
    pub meta_referrer_tighten: bool,
    /// Script-policy element rules (`<noscript>` unwrapping, strip mode, `ping`, meta refresh).
    pub policy: Option<Arc<PolicyHtml>>,
    /// Unwrap every `<noscript>` so its content shows (the per-site `no-scripting` switch: the
    /// page runs no script, so the browser must not hide what a no-script visitor is meant to
    /// see). Independent of the script policy.
    pub unwrap_noscript: bool,
}

impl HtmlPlan {
    pub fn is_empty(&self) -> bool {
        self.head_html.is_empty()
            && self.injections.is_empty()
            && self.remove_selectors.is_empty()
            && self.replacements.is_empty()
            && self.element_filters.is_empty()
            && self.dom_filters.is_none()
            && self.meta_referrer.is_none()
            && !self.unwrap_noscript
            && self.policy.is_none()
    }
}

/// Classification of a response body for rewriting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    Html,
    Other,
    None,
}

/// Decide from the request type, status, method and headers whether the body may be rewritten as
/// an HTML document; `Other` (any rewritable non-HTML type) is left to the text slot.
pub fn classify_body(
    is_head: bool,
    status: StatusCode,
    request_type: RequestType,
    response_headers: &HeaderMap,
) -> BodyKind {
    let code = status.as_u16();
    // Never touch 1xx/204/205/206/304 or redirects; error pages (4xx/5xx) may be HTML documents.
    if is_head || code < 200 || (300..400).contains(&code) || matches!(code, 204..=206) {
        return BodyKind::None;
    }
    if response_headers
        .get(hyper::header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.trim_start()
                .to_ascii_lowercase()
                .starts_with("attachment")
        })
    {
        return BodyKind::None;
    }
    // Content-Range on a non-206 would be odd; be conservative.
    if response_headers.contains_key(hyper::header::CONTENT_RANGE) {
        return BodyKind::None;
    }
    let Some(media) = media_type(response_headers) else {
        return BodyKind::None;
    };
    if media == "text/html" {
        // Only documents: navigations and frames. XHR/fetch/script/etc. responses are left alone.
        if request_type.is_frame() {
            BodyKind::Html
        } else {
            BodyKind::Other
        }
    } else {
        BodyKind::Other
    }
}

/// Lowercased media type of the response, without parameters.
pub fn media_type(headers: &HeaderMap) -> Option<String> {
    headers
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|m| m.trim().to_ascii_lowercase())
        .filter(|m| !m.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    #[test]
    fn classification_table() {
        use BodyKind::*;
        let html = [("content-type", "text/html; charset=utf-8")];
        #[allow(clippy::type_complexity)]
        let cases: &[(bool, u16, RequestType, &[(&str, &str)], BodyKind)] = &[
            (false, 200, RequestType::Document, &html, Html),
            (false, 200, RequestType::Subdocument, &html, Html),
            (false, 404, RequestType::Document, &html, Html),
            (false, 200, RequestType::Xhr, &html, Other),
            (false, 200, RequestType::Script, &html, Other),
            (true, 200, RequestType::Document, &html, None),
            (false, 204, RequestType::Document, &html, None),
            (false, 206, RequestType::Document, &html, None),
            (false, 304, RequestType::Document, &html, None),
            (false, 301, RequestType::Document, &html, None),
            (
                false,
                200,
                RequestType::Document,
                &[
                    ("content-type", "text/html"),
                    ("content-disposition", "attachment; filename=a.html"),
                ],
                None,
            ),
            (
                false,
                200,
                RequestType::Document,
                &[("content-type", "application/json")],
                Other,
            ),
            (false, 200, RequestType::Document, &[], None),
        ];
        for (head, status, ty, hdrs, want) in cases {
            assert_eq!(
                classify_body(
                    *head,
                    StatusCode::from_u16(*status).unwrap(),
                    *ty,
                    &hm(hdrs)
                ),
                *want,
                "{head} {status} {ty:?} {hdrs:?}"
            );
        }
    }
}
