//! What we put into a page, and the shared body types.
//!
//! The per-page delta is small: an inline `<style>` (so hiding applies before first paint), a
//! non-executing JSON config block, and one or two same-origin external scripts under
//! `/__adblock__/`: the content-hashed, immutable `boot.js` and (only when the page has
//! scriptlets) a hash-addressed scriptlet bundle. The config is inline JSON because a
//! `<script type="application/json">` is not governed by `script-src`, and it saves a round
//! trip; scriptlets are code, so they must be an external script (or an inline script that a
//! strict CSP would block, or `eval`, which CSP forbids), and being hash-addressed they are
//! cached across pages that share them. Everything emitted here is pure ASCII so it is valid in
//! any ASCII-compatible document encoding.

use crate::internal::{boot_path, Internal};
use bytes::Bytes;
use filter_engine::Cosmetics;
use futures_util::StreamExt;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use std::fmt::Write as _;
use std::io;

/// Unified streaming response body used throughout the proxy.
///
/// `Unsync` because stream stages hold `Send`-only state; hyper only requires `Send`.
pub type ProxyBody = UnsyncBoxBody<Bytes, io::Error>;

/// A fresh 128-bit nonce, base64-encoded. Drawn from the thread-local CSPRNG (ChaCha12, seeded
/// from the OS and reseeded periodically), so no syscall per nonce.
pub fn new_nonce() -> String {
    use base64::Engine as _;
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// A fresh name for the page runtime's `window` property (letter, then ten letters or digits):
/// drawn per response like the nonce, so nothing a page can read from it repeats in another
/// document or on another site.
pub fn new_runtime_name() -> String {
    use rand::Rng;
    const A: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const AN: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut r = rand::thread_rng();
    let mut s = String::with_capacity(11);
    s.push(A[r.gen_range(0..A.len())] as char);
    for _ in 0..10 {
        s.push(AN[r.gen_range(0..AN.len())] as char);
    }
    s
}

/// Wrap a `Full` of bytes as a [`ProxyBody`].
pub fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes).map_err(|e| match e {}).boxed_unsync()
}

/// Stream an upstream response body straight through (no buffering, original encoding preserved).
pub fn passthrough_body(resp: crate::upstream::UpstreamResponse) -> ProxyBody {
    let stream = resp.bytes_stream().map(|res| res.map(Frame::data));
    BodyExt::boxed_unsync(StreamBody::new(stream))
}

/// Procedural pseudo-classes that aren't valid CSS and must be evaluated in JS. Note `:has()` and
/// `:not()` are deliberately excluded: a plain one stays in the stylesheet (browsers support it
/// natively), and one that nests a procedural operator contains that operator's marker anyway.
const PROC_MARKERS: &[&str] = &[
    ":has-text(",
    ":matches-css(",
    ":matches-css-before(",
    ":matches-css-after(",
    ":matches-attr(",
    ":matches-path(",
    ":min-text-length(",
    ":upward(",
    ":xpath(",
    ":-abp-contains(",
    ":contains(",
    ":-abp-has(",
    ":-abp-properties(",
    ":properties(",
    ":matches-prop(",
    ":matches-property(",
    ":matches-media(",
    ":nth-ancestor(",
    ":if(",
    ":if-not(",
    ":shadow(",
    ":spath(",
    ":others(",
    ":watch-attr(",
    ":remove(",
    ":style(",
    ":remove-attr(",
    ":remove-class(",
    ":empty-trimmed",
];

/// Whether a selector contains a procedural pseudo-class (needs JS, not CSS).
fn is_procedural(sel: &str) -> bool {
    PROC_MARKERS.iter().any(|m| sel.contains(m))
}

/// Cheap sanity check of a plain selector before it is emitted as a CSS rule: brackets and
/// parentheses balanced (quotes and escapes honoured) and no `{`, `}` or `;` outside a string, so it
/// cannot end its own rule early. A selector the browser still rejects voids only its own rule.
fn selector_shape_ok(sel: &str) -> bool {
    let (mut paren, mut bracket) = (0i32, 0i32);
    let mut quote: Option<char> = None;
    let mut chars = sel.chars();
    if sel.trim().is_empty() || sel.contains("/*") || sel.contains("*/") {
        return false;
    }
    while let Some(c) = chars.next() {
        if c == '\\' {
            if chars.next().is_none() {
                return false; // a trailing escape would eat the rule's `{`
            }
            continue;
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '(' => paren += 1,
            ')' => paren -= 1,
            '[' => bracket += 1,
            ']' => bracket -= 1,
            '{' | '}' | ';' => return false,
            _ => {}
        }
        if paren < 0 || bracket < 0 {
            return false;
        }
    }
    quote.is_none() && paren == 0 && bracket == 0
}

/// Every `:style(...)` argument embedded in selector text passes the style safety policy.
fn embedded_styles_safe(sel: &str) -> bool {
    let mut rest = sel;
    while let Some(i) = rest.find(":style(") {
        let body = &rest[i + ":style(".len()..];
        let mut depth = 1;
        let mut end = body.len();
        let mut esc = false;
        for (k, c) in body.char_indices() {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
                if depth == 0 {
                    end = k;
                    break;
                }
            }
        }
        if !ext_rules::is_safe_style(&body[..end]) {
            return false;
        }
        rest = &body[end..];
    }
    true
}

/// CSS text restricted to ASCII: anything else becomes a CSS escape (`\XX `), `<` included so the
/// text can never close the `<style>` element.
fn css_ascii(s: &str, out: &mut String) {
    for c in s.chars() {
        if c.is_ascii() && c != '<' && !c.is_ascii_control() {
            out.push(c);
        } else {
            let _ = write!(out, "\\{:x} ", c as u32);
        }
    }
}

/// JSON text restricted to ASCII with `<`, `>` and `&` escaped (safe inside `<script>`).
fn json_ascii(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        match c {
            '<' | '>' | '&' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{u:04x}");
                }
            }
        }
    }
    out
}

static UNSAFE_STYLES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn note_unsafe_style() {
    UNSAFE_STYLES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Style declarations dropped at delivery because they could load resources (engine
/// `:style()` results; ext-rule rejects are counted in the ext stats at build time).
pub fn unsafe_styles_dropped() -> u64 {
    UNSAFE_STYLES.load(std::sync::atomic::Ordering::Relaxed)
}

/// Inputs for [`build_head`].
pub struct PageSpec<'a> {
    /// Unregister the page's service workers at document start (see [`crate::gm`]).
    pub unregister_sw: bool,
    /// The service-worker guard applies to this document: the boot script carries `sw` even
    /// when nothing else needs it.
    pub sw_guard: bool,
    pub cosmetics: &'a Cosmetics,
    /// The hide selectors and procedural actions every host gets from the engines (the ones with
    /// no site of their own). They apply to the page, never inside shadow roots, and do not by
    /// themselves make the page need the `attachShadow` hook.
    pub generic: &'a [std::sync::Arc<std::collections::HashSet<String>>],
    /// What host-scoped rules give this page among the texts of `generic` (a selector that a site's
    /// own rule and a generic rule both have): it is the site's, whatever else names it, so it
    /// goes into shadow roots and turns the hook on. Classified by the rule's origin, not by text.
    pub specific: &'a std::collections::HashSet<String>,
    pub internal: &'a Internal,
    /// Host name the beacon token is bound to.
    pub host: &'a str,
    /// Per-response nonce put on our script tags. Cleared from them once they have run.
    pub nonce: &'a str,
    /// A second per-response nonce for our `<style>` tags (and the styles the boot script and the
    /// userscript runtime add later). The `<style>` stays in the page, so page script can read its
    /// nonce: it must be one that admits only styles (see [`crate::csp::Nonces`]).
    pub style_nonce: &'a str,
    /// Scripts may be injected (no `sandbox` without `allow-scripts`).
    pub script_ok: bool,
    /// The class/id observer may call back (same-origin document, not generic-hide excepted).
    pub observer_ok: bool,
    /// Scripts from trusted extended rules (`#%#`, scriptlets, snippets): one hash-addressed
    /// bundle loaded after the boot script, which provides their runtime hook.
    pub ext_script: &'a str,
    /// Per-document userscript bundle URLs (see [`crate::gm`]), one classic synchronous
    /// `<script src>` each, after the blocker's own scripts so the page sees them first.
    pub userscripts: &'a [String],
    /// The in-page panel's hotkey (`[alt, ctrl, shift, meta, code]`), when the panel is on: the
    /// boot script then registers a key listener that loads the panel on first use.
    pub panel: Option<&'a serde_json::Value>,
    /// On-demand menu button for userscript menu commands: `"on_demand"` or `"always"`. Passed to
    /// the runtime script as `data-m`; only meaningful together with `userscripts`.
    pub menu: Option<&'a str>,
    /// The document is bound to a live browser-extension session: the runtime does not mount
    /// the in-page button and syncs its menu commands instead (`data-m="ext:<mode>"`).
    pub ext: bool,
}

impl PageSpec<'_> {
    fn is_generic(&self, s: &str) -> bool {
        self.generic.iter().any(|g| g.contains(s)) && !self.specific.contains(s)
    }
}

/// The markup for one page, plus what it needs from the page's CSP.
#[derive(Debug, Clone, Default)]
pub struct PageHead {
    pub html: String,
    pub has_style: bool,
    pub has_script: bool,
    pub observer: bool,
    /// The CSP source that admits the inline script friendly frames run (see [`frame_script`]);
    /// set when the boot script hooks frames. Only the page's policy needs it.
    pub frame_hash: Option<String>,
}

/// Build the head injection for a page; empty (`html == ""`) when there is nothing to do.
pub fn build_head(spec: &PageSpec<'_>) -> PageHead {
    let cos = spec.cosmetics;
    let mut head = PageHead::default();
    let nonce = spec.nonce;
    let style_nonce = spec.style_nonce;

    // Plain CSS hides; procedural selectors need JS (mixed into CSS they would invalidate the
    // whole rule).
    let plain: Vec<&str> = cos
        .hide_selectors
        .iter()
        .map(String::as_str)
        .filter(|s| !is_procedural(s))
        .collect();
    // Site-specific hides go in `__adblock_cosmetic`, the generic ones in a tag of their own: the
    // boot script puts only the first kind into shadow roots.
    let (generic_plain, site_plain): (Vec<&str>, Vec<&str>) =
        plain.iter().copied().partition(|s| spec.is_generic(s));
    let mut site_css_len = 0;
    for (id, list) in [
        ("__adblock_cosmetic", &site_plain),
        ("__adblock_generic", &generic_plain),
    ] {
        if list.is_empty() {
            continue;
        }
        head.has_style = true;
        let _ = write!(head.html, "<style id=\"{id}\" nonce=\"{style_nonce}\">");
        let mut css = String::new();
        // One rule per selector: the browser drops a whole rule when any selector in its list
        // fails to parse. (Measured in Chrome: no slower than batches up to 10k selectors.)
        for sel in list.iter().copied().filter(|s| selector_shape_ok(s)) {
            css_ascii(sel, &mut css);
            css.push_str("{display:none!important}");
        }
        if id == "__adblock_cosmetic" {
            site_css_len = css.len();
        }
        head.html.push_str(&css);
        head.html.push_str("</style>");
    }

    if spec.script_ok {
        let mut proc_items: Vec<serde_json::Value> = Vec::new();
        for sel in cos
            .hide_selectors
            .iter()
            .filter(|s| is_procedural(s) && embedded_styles_safe(s))
        {
            let mut item = serde_json::json!({ "s": sel, "a": "hide" });
            if spec.is_generic(sel) {
                item["gen"] = serde_json::Value::from(1);
            }
            proc_items.push(item);
        }
        for raw in &cos.procedural_actions {
            let is_generic = spec.is_generic(raw);
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
                // The whole operator array goes to the in-page engine, which applies the
                // operators in order, with the action last.
                let ops: Vec<serde_json::Value> = v["selector"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter(|o| o["type"].is_string())
                            .map(|o| {
                                serde_json::json!({
                                    "type": o["type"],
                                    "arg": o.get("arg").cloned().unwrap_or_default(),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if ops.is_empty()
                    || ops
                        .iter()
                        .any(|o| o["arg"].as_str().is_some_and(|a| !embedded_styles_safe(a)))
                {
                    if !ops.is_empty() {
                        note_unsafe_style();
                    }
                    continue;
                }
                let act = v["action"]["type"].as_str().unwrap_or("hide");
                let arg = v["action"]["arg"].as_str().unwrap_or("");
                // Whatever list or engine produced it, a style block is judged here, last.
                if act == "style" && !ext_rules::is_safe_style(arg) {
                    note_unsafe_style();
                    continue;
                }
                let mut item = serde_json::json!({ "o": ops, "a": act, "g": arg });
                if is_generic {
                    item["gen"] = serde_json::Value::from(1);
                }
                if let Some(m) = v["media"].as_str() {
                    // The query goes into an at-rule: only a plain one is accepted.
                    if act != "style" || !ext_rules::is_safe_media_query(m) {
                        note_unsafe_style();
                        continue;
                    }
                    item["m"] = serde_json::Value::String(m.trim().to_string());
                }
                proc_items.push(item);
            }
        }
        let observer = spec.observer_ok && !cos.generichide;
        let scriptlet = (!cos.injected_script.is_empty()).then(|| {
            spec.internal
                .put_scriptlet(&wrap_scriptlets(&cos.injected_script))
        });

        // The runtime's name, random per document: in the config (the boot script makes the
        // property) and in the `data-r` attribute of each static bundle's own tag (the bundle reads
        // it and removes the tag), so none of the bundles' text, hashes or paths depend on it.
        let rname = new_runtime_name();
        // The boot script also carries the page's work into about:blank / srcdoc / blob: frames
        // (never fetched through the proxy), so anything it could carry needs it.
        let frames = scriptlet.is_some() || !plain.is_empty() || !spec.ext_script.is_empty();
        if observer
            || frames
            || !proc_items.is_empty()
            || !spec.ext_script.is_empty()
            || spec.panel.is_some()
            || spec.sw_guard
        {
            let mut cfg = serde_json::json!({
                "p": proc_items,
                "o": observer,
                "t": spec.internal.token_for(spec.host),
                "r": rname,
            });
            if frames || !proc_items.is_empty() || observer {
                cfg["f"] = serde_json::Value::from(1);
                head.frame_hash = Some(frame_hash(
                    (!cos.injected_script.is_empty()).then_some(cos.injected_script.as_str()),
                    (!spec.ext_script.is_empty()).then_some(spec.ext_script),
                ));
            }
            // Site-specific cosmetics to apply inside shadow roots: the only reason to hook
            // `attachShadow` (generic rules never go into roots).
            if site_css_len > 0 || proc_items.iter().any(|i| i.get("gen").is_none()) {
                cfg["h"] = serde_json::Value::from(1);
            }
            if spec.unregister_sw {
                cfg["sw"] = serde_json::Value::from(1);
            }
            if let Some(k) = spec.panel {
                cfg["k"] = k.clone();
                cfg["pn"] = serde_json::Value::String(crate::internal::panel_path().to_string());
            }
            cfg["sn"] = serde_json::Value::String(style_nonce.to_string());
            let json = json_ascii(&cfg.to_string());
            let _ = write!(
                head.html,
                "<script type=\"application/json\" id=\"__ab_cfg\">{json}</script>\
                 <script src=\"{}\" nonce=\"{nonce}\"></script>",
                boot_path()
            );
            head.has_script = true;
            head.observer = observer;
            // After the boot script (which makes the runtime) and still before any page script.
            let ext_path = (!spec.ext_script.is_empty()).then(|| {
                spec.internal
                    .put_scriptlet(&wrap_ext_script(spec.ext_script))
            });
            for path in scriptlet.iter().chain(ext_path.iter()) {
                let _ = write!(
                    head.html,
                    "<script src=\"{path}\" nonce=\"{nonce}\" data-r=\"{rname}\"></script>"
                );
            }
        }
        if !spec.userscripts.is_empty() {
            // The runtime once, before any bundle (bundles carry no runtime of their own).
            let m = match (spec.ext, spec.menu) {
                (true, Some("always")) => " data-m=\"ext:always\"",
                (true, Some(_)) => " data-m=\"ext:on_demand\"",
                (true, None) => " data-m=\"ext:off\"",
                (false, Some("always")) => " data-m=\"always\"",
                (false, Some(_)) => " data-m=\"on_demand\"",
                (false, None) => "",
            };
            let _ = write!(
                head.html,
                "<script src=\"{}\" nonce=\"{nonce}\" data-sn=\"{style_nonce}\"{m}></script>",
                crate::internal::gm_runtime_path()
            );
            head.has_script = true;
        }
        for src in spec.userscripts {
            let _ = write!(
                head.html,
                "<script src=\"{src}\" nonce=\"{nonce}\" data-sn=\"{style_nonce}\"></script>"
            );
            head.has_script = true;
        }
    }
    head
}

/// Run the engine's scriptlet bundle in a private function scope that provides uBO's
/// `scriptletGlobals` (state shared by the page's scriptlets; `safeSelf` and others read it and
/// throw without it). The scope also keeps the helper functions (`safeSelf`, `setConstant`, ...)
/// off the page's global object.
///
/// The text is the same for every document: the runtime's name (random per document) is read
/// from the `data-r` attribute of the bundle's own `<script>` tag, which is removed afterwards.
/// The bundle is a function the boot script can hand to friendly frames (about:blank, srcdoc,
/// blob:): it is exposed as the runtime's `sl` before it runs, and finds its frame's name in the
/// frame script's own name, which boot hands to `sl` as its argument (`argusGuardId`). AdGuard's once-per-window guard keys
/// (`argusGuardId + name + args` on `Window.prototype.toString`) use that name as the id: random
/// per document, one value for all runs in a window, never one that repeats across pages.
pub(crate) fn wrap_scriptlets(js: &str) -> String {
    format!(
        "(function(){{\nvar s=Object.getOwnPropertyDescriptor(Document.prototype,'currentScript').get.call(document),n=(s&&s.getAttribute('data-r'))||'';\n\
var sl={};\n\
try{{self[n].sl=sl;}}catch(e){{}}\n\
try{{sl(n);}}finally{{try{{s.nonce='';s.removeAttribute('nonce');s.remove();}}catch(e){{}}}}\n}})();",
        scriptlet_fn(js)
    )
}

/// The scriptlet bundle's function, as `Function.prototype.toString` gives it: friendly frames
/// run exactly this text.
fn scriptlet_fn(js: &str) -> String {
    format!("function(argusGuardId){{\nconst scriptletGlobals = {{}};\n{js}\n}}")
}

/// The inline script a friendly frame (about:blank, srcdoc, blob:) runs, byte for byte what
/// `friendly()` in `boot.js` builds (a test keeps the glue in step): the boot function with the
/// frame's arguments, which the page's boot put on the frame's window as an own data property (named
/// from the script's `data-r`; without it the boot does nothing), then the scriptlet bundle and the
/// extended-rule script when the page has them. The text is the same for every frame of a
/// document, so the page's policy admits it by its hash and no frame script carries a nonce.
pub fn frame_script(scriptlets: Option<&str>, ext: Option<&str>) -> String {
    let mut c = format!(
        "{FRAME_BOOT_HEAD}{}{FRAME_BOOT_TAIL}",
        crate::internal::boot_function()
    );
    if let Some(js) = scriptlets {
        c.push_str(FRAME_SL_HEAD);
        c.push_str(&scriptlet_fn(js));
        c.push_str(FRAME_SL_TAIL);
    }
    if let Some(js) = ext {
        c.push_str(js);
        c.push('\n');
    }
    c
}

const FRAME_BOOT_HEAD: &str = "(function(a){if(a)(";
const FRAME_BOOT_TAIL: &str = ")(...a);})((function(n){var d=Object.getOwnPropertyDescriptor(self,n);if(d&&'value' in d&&Array.isArray(d.value)&&d.value.length===4){delete self[n];return d.value;}})('ab-'+Object.getOwnPropertyDescriptor(Document.prototype,'currentScript').get.call(document).getAttribute('data-r')));\n";
const FRAME_SL_HEAD: &str = "(function(){var f=(";
const FRAME_SL_TAIL: &str = ");f(Object.getOwnPropertyDescriptor(Document.prototype,'currentScript').get.call(document).getAttribute('data-r'));})();\n";

/// The CSP source (`'sha256-...'`) that admits [`frame_script`].
pub fn frame_hash(scriptlets: Option<&str>, ext: Option<&str>) -> String {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    format!(
        "'sha256-{}'",
        base64::engine::general_purpose::STANDARD
            .encode(Sha256::digest(frame_script(scriptlets, ext).as_bytes()))
    )
}

/// The extended-rule script, run as is (global scope, as AdGuard's `#%#` rules expect), with
/// its text exposed as the runtime's `xs` so friendly frames can run it too. Like the scriptlet
/// bundle it is static text: the runtime's name comes from its own tag's `data-r` (the tag is
/// removed once the script has run; the `run` calls of scriptlet and snippet rules read the same
/// attribute while it executes).
fn wrap_ext_script(js: &str) -> String {
    let text = json_ascii(&serde_json::Value::from(js).to_string());
    format!(
        "(function(){{var s=Object.getOwnPropertyDescriptor(Document.prototype,'currentScript').get.call(document),n=(s&&s.getAttribute('data-r'))||'';\
try{{self[n].xs={text};}}catch(e){{}}\
try{{s.nonce='';s.removeAttribute('nonce');}}catch(e){{}}\
try{{queueMicrotask(function(){{try{{s.remove();}}catch(e){{}}}});}}catch(e){{}}}})();\n{js}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_mode_rides_on_the_runtime_tag() {
        let (cos, internal) = (Cosmetics::default(), Internal::default());
        let srcs = vec!["/__adblock__/gm/u1.js".to_string()];
        let mut s = spec(&cos, &internal);
        s.userscripts = &srcs;
        assert!(!build_head(&s).html.contains("data-m"));
        s.menu = Some("always");
        let h = build_head(&s).html;
        assert!(
            h.contains("nonce=\"NONCE\" data-sn=\"SNONCE\" data-m=\"always\""),
            "{h}"
        );
        assert!(!h.contains("menu."), "no separate menu script");
        s.userscripts = &[];
        assert!(
            !build_head(&s).html.contains("data-m"),
            "never without userscripts"
        );
    }

    #[test]
    fn a_document_bound_to_an_extension_session_is_marked_ext() {
        let (cos, internal) = (Cosmetics::default(), Internal::default());
        let srcs = vec!["/__adblock__/gm/u1.js".to_string()];
        let mut s = spec(&cos, &internal);
        s.userscripts = &srcs;
        s.ext = true;
        s.menu = Some("on_demand");
        let h = build_head(&s).html;
        assert!(
            h.contains("nonce=\"NONCE\" data-sn=\"SNONCE\" data-m=\"ext:on_demand\""),
            "{h}"
        );
        s.menu = Some("always");
        assert!(build_head(&s).html.contains("data-m=\"ext:always\""));
        s.menu = None;
        assert!(build_head(&s).html.contains("data-m=\"ext:off\""));
        // the same document without a bound session has none of it
        s.ext = false;
        assert!(!build_head(&s).html.contains("ext:"));
        s.userscripts = &[];
        s.ext = true;
        assert!(
            !build_head(&s).html.contains("data-m"),
            "never without userscripts"
        );
    }

    #[test]
    fn scriptlets_get_a_private_scope_with_scriptlet_globals() {
        let w = wrap_scriptlets("a();");
        assert!(w.starts_with("(function(){"));
        assert!(w.contains("const scriptletGlobals = {};"));
        assert!(w.trim_end().ends_with("})();"));
    }

    fn no_specific() -> &'static std::collections::HashSet<String> {
        static E: std::sync::LazyLock<std::collections::HashSet<String>> =
            std::sync::LazyLock::new(Default::default);
        &E
    }

    fn spec<'a>(cos: &'a Cosmetics, internal: &'a Internal) -> PageSpec<'a> {
        PageSpec {
            unregister_sw: false,
            sw_guard: false,
            cosmetics: cos,
            generic: &[],
            specific: no_specific(),
            internal,
            host: "example.test",
            nonce: "NONCE",
            style_nonce: "SNONCE",
            script_ok: true,
            observer_ok: true,
            ext_script: "",
            userscripts: &[],
            panel: None,
            menu: None,
            ext: false,
        }
    }

    fn cfg_of(h: &PageHead) -> serde_json::Value {
        let cfg = h
            .html
            .split("id=\"__ab_cfg\">")
            .nth(1)
            .and_then(|r| r.split("</script>").next())
            .expect("cfg block");
        serde_json::from_str(cfg).unwrap()
    }

    /// The page needs the shadow-root work only when it has rules of its own: generic hides go to
    /// their own style tag and never count.
    #[test]
    fn shadow_hook_only_for_site_rules() {
        let i = Internal::new();
        let generic: Vec<std::sync::Arc<std::collections::HashSet<String>>> =
            vec![std::sync::Arc::new(
                [".g1", ".g2:has-text(x)"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
            )];
        let build = |cos: &Cosmetics| {
            let mut sp = spec(cos, &i);
            sp.generic = &generic;
            build_head(&sp)
        };
        // Generic only: two tags would be wrong, one generic tag and no hook.
        let h = build(&Cosmetics {
            hide_selectors: vec![".g1".into()],
            ..Default::default()
        });
        assert!(h
            .html
            .contains("<style id=\"__adblock_generic\" nonce=\"SNONCE\">.g1{"));
        assert!(!h.html.contains("__adblock_cosmetic"));
        assert!(cfg_of(&h).get("h").is_none(), "{}", h.html);
        // A site-specific hide: its own tag, the hook is on.
        let h = build(&Cosmetics {
            hide_selectors: vec![".g1".into(), ".site".into()],
            ..Default::default()
        });
        assert!(h
            .html
            .contains("<style id=\"__adblock_cosmetic\" nonce=\"SNONCE\">.site{"));
        assert!(h
            .html
            .contains("<style id=\"__adblock_generic\" nonce=\"SNONCE\">.g1{"));
        assert_eq!(cfg_of(&h)["h"], 1);
        // Procedural: a generic one is marked and does not turn the hook on, a site one does.
        let generic_action = r#"{"selector":[{"type":"css-selector","arg":".g2"},{"type":"has-text","arg":"x"}],"action":{"type":"hide"}}"#;
        let generic: Vec<std::sync::Arc<std::collections::HashSet<String>>> =
            vec![std::sync::Arc::new(
                [generic_action.to_string()].into_iter().collect(),
            )];
        let site_action = r#"{"selector":[{"type":"css-selector","arg":".s"},{"type":"has-text","arg":"y"}],"action":{"type":"hide"}}"#;
        let build = |actions: Vec<String>| {
            let cos = Cosmetics {
                procedural_actions: actions,
                ..Default::default()
            };
            let mut sp = spec(&cos, &i);
            sp.generic = &generic;
            cfg_of(&build_head(&sp))
        };
        let c = build(vec![generic_action.to_string()]);
        assert!(c.get("h").is_none());
        assert_eq!(c["p"][0]["gen"], 1);
        let c = build(vec![generic_action.to_string(), site_action.to_string()]);
        assert_eq!(c["h"], 1);
        assert!(c["p"][1].get("gen").is_none());
        // Nothing: no hook.
        assert!(build(Vec::new()).get("h").is_none());
    }

    /// `$elemhide` (and `$specifichide`, the site switch) leave nothing of the page's own to apply
    /// inside shadow roots, so the page gets no hook.
    #[test]
    fn no_hook_when_cosmetics_are_switched_off() {
        let i = Internal::new();
        let site = r#"{"selector":[{"type":"css-selector","arg":".s"},{"type":"has-text","arg":"y"}],"action":{"type":"hide"}}"#;
        for (bits, generic) in [
            (ext_rules::target::PCSS, Vec::new()),
            (ext_rules::target::SPECIFICHIDE, vec![".g1".to_string()]),
        ] {
            let mut cos = Cosmetics {
                hide_selectors: vec![".site".into(), ".g1".into()],
                procedural_actions: vec![site.to_string()],
                ..Default::default()
            };
            crate::filtering::mask_cosmetics(&mut cos, bits, || generic.clone());
            let g = vec![std::sync::Arc::new(
                generic
                    .iter()
                    .cloned()
                    .collect::<std::collections::HashSet<String>>(),
            )];
            let mut sp = spec(&cos, &i);
            sp.generic = &g;
            let h = build_head(&sp);
            // either no boot script at all, or one without the hook
            assert!(
                !h.html.contains("__ab_cfg") || cfg_of(&h).get("h").is_none(),
                "{bits}: {}",
                h.html
            );
        }
    }

    #[test]
    fn head_has_style_config_and_boot() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec![".ad".into(), "#banner".into()],
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i));
        assert!(h
            .html
            .contains(".ad{display:none!important}#banner{display:none!important}"));
        assert!(h
            .html
            .contains("<style id=\"__adblock_cosmetic\" nonce=\"SNONCE\">"));
        assert!(h.html.contains("id=\"__ab_cfg\""));
        assert!(h
            .html
            .contains(&format!("src=\"{}\" nonce=\"NONCE\"", boot_path())));
        assert!(h.has_style && h.has_script && h.observer);
        assert!(h.html.is_ascii());
    }

    #[test]
    fn anything_a_frame_could_need_loads_the_boot_with_the_frames_flag() {
        let i = Internal::new();
        // Plain hides alone (no observer, no procedural items): the boot still loads, to carry
        // them into about:blank / srcdoc / blob: frames.
        let cos = Cosmetics {
            hide_selectors: vec![".ad".into()],
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert!(h.contains(&format!("src=\"{}\"", boot_path())), "{h}");
        assert!(h.contains("\"f\":1"), "{h}");
        // Scriptlets too, and the extended-rule script.
        let cos = Cosmetics {
            injected_script: "a();".into(),
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert!(h.contains(&format!("src=\"{}\"", boot_path())) && h.contains("\"f\":1"));
        let cos = Cosmetics::default();
        let mut s = spec(&cos, &i);
        s.ext_script = "b();";
        let h = build_head(&s).html;
        assert!(h.contains("\"f\":1"));
        // Nothing to carry: nothing loads.
        let cos = Cosmetics {
            generichide: true,
            ..Default::default()
        };
        assert!(build_head(&spec(&cos, &i)).html.is_empty());
    }

    #[test]
    fn bundles_expose_their_text_for_friendly_frames() {
        let w = wrap_scriptlets("a();");
        assert!(
            w.contains("var sl=function(argusGuardId){")
                && w.contains("[n].sl=sl;")
                && w.contains("sl(n);")
        );
        // Exposed before it runs, so a throwing scriptlet still reaches frames.
        assert!(w.find("[n].sl=sl;") < w.find("try{sl(n);}"));
        // The id of AdGuard's once-per-window guard and the runtime's name come from the tag.
        assert!(w.contains("getAttribute('data-r')") && !w.contains("=document.currentScript"));
        assert!(!wrap_ext_script("x").contains("=document.currentScript"));
        let x = wrap_ext_script("window.q = \"</script>\";");
        assert!(
            x.ends_with("window.q = \"</script>\";"),
            "runs as is, in global scope"
        );
        assert!(
            x.contains(".xs=\"window.q = \\\"\\u003c/script\\u003e\\\";\";"),
            "{x}"
        );
    }

    #[test]
    fn frame_script_matches_what_boot_js_builds_and_is_hashed() {
        // `friendly()` in boot.js builds this text from the same glue: a drift would make the
        // policy's hash not match, so every frame would be refused.
        let js = include_str!("../assets/boot.js");
        let lit = |g: &str| format!("\"{}\"", g.replace('\n', "\\n"));
        assert!(js.contains(&format!(
            "{}+RAF(FTS,argusBoot,[])+{}",
            lit(FRAME_BOOT_HEAD),
            lit(FRAME_BOOT_TAIL)
        )));
        assert!(js.contains(&format!(
            "{}+slSrc+{}",
            lit(FRAME_SL_HEAD),
            lit(FRAME_SL_TAIL)
        )));
        assert!(js.contains("c+=xsSrc+\"\\n\""));
        let t = frame_script(Some("a();"), Some("b();"));
        assert!(
            t.starts_with("(function(a){if(a)(function argusBoot(cfg0,nonce0,base0,css0){"),
            "{}",
            &t[..80]
        );
        assert!(t.ends_with("(function(){var f=(function(argusGuardId){\nconst scriptletGlobals = {};\na();\n});f(Object.getOwnPropertyDescriptor(Document.prototype,'currentScript').get.call(document).getAttribute('data-r'));})();\nb();\n"));
        assert_eq!(frame_script(None, None), frame_script(None, None));
        let h = frame_hash(Some("a();"), None);
        assert!(h.starts_with("'sha256-") && h.ends_with("='"), "{h}");
        assert_ne!(h, frame_hash(None, None));
    }

    #[test]
    fn head_carries_the_frame_hash_when_frames_are_hooked() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec![".ad".into()],
            injected_script: "a();".into(),
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i));
        assert_eq!(h.frame_hash, Some(frame_hash(Some("a();"), None)));
    }

    #[test]
    fn head_empty_when_nothing_to_do() {
        let i = Internal::new();
        let cos = Cosmetics {
            generichide: true,
            ..Default::default()
        };
        assert!(build_head(&spec(&cos, &i)).html.is_empty());
    }

    #[test]
    fn script_not_emitted_when_not_allowed() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec![".ad".into(), ".b:has-text(x)".into()],
            injected_script: "alert(1)".into(),
            ..Default::default()
        };
        let mut s = spec(&cos, &i);
        s.script_ok = false;
        let h = build_head(&s);
        assert!(h.html.contains("<style"));
        assert!(!h.html.contains("<script"));
        assert!(!h.has_script);
    }

    #[test]
    fn procedural_selector_kept_out_of_stylesheet() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec![".real-ad".into(), ".box:has-text(Sponsored)".into()],
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert!(h.contains(".real-ad{display:none!important}"));
        assert!(!h.contains("<style id=\"__adblock_cosmetic\" nonce=\"SNONCE\">.box:has-text"));
        assert!(h.contains(r#""s":".box:has-text(Sponsored)""#));
        assert!(h.contains(r#""a":"hide""#));
    }

    /// `:is()` carrying an extended operator goes to the in-page engine, not the stylesheet.
    #[test]
    fn is_with_has_text() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec![
                "div:is(.a:has-text(x), .b)".into(),
                "div:is(.plain, .native)".into(),
            ],
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert!(h.contains(r#""s":"div:is(.a:has-text(x), .b)""#), "{h}");
        assert!(!h.contains("<style id=\"__adblock_cosmetic\" nonce=\"SNONCE\">div:is(.a"));
        // The all-CSS one stays a stylesheet rule.
        assert!(h.contains("div:is(.plain, .native){display:none!important}"));
    }

    /// `:empty-trimmed` is not CSS: it must reach the in-page engine, with its text untouched.
    #[test]
    fn empty_trimmed_nbsp() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec![
                "p.x:empty-trimmed".into(),
                "div:not(.k:empty-trimmed)".into(),
            ],
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert!(h.contains(r#""s":"p.x:empty-trimmed""#), "{h}");
        assert!(h.contains(r#""s":"div:not(.k:empty-trimmed)""#), "{h}");
        assert!(!h.contains("{display:none!important}</style>") || !h.contains("empty-trimmed{"));
    }

    #[test]
    fn action_filters_parsed() {
        let i = Internal::new();
        let cos = Cosmetics {
            procedural_actions: vec![
                r#"{"selector":[{"type":"css-selector","arg":".ad:has-text(Ad)"}],"action":{"type":"remove"}}"#.to_string(),
            ],
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert!(
            h.contains(r#""o":[{"arg":".ad:has-text(Ad)","type":"css-selector"}]"#),
            "{h}"
        );
        assert!(h.contains(r#""a":"remove""#));
    }

    #[test]
    fn every_operator_reaches_the_engine_and_the_base_css_is_not_hidden() {
        let i = Internal::new();
        let act = |ty: &str, arg: &str| {
            serde_json::json!({"selector":[
                {"type":"css-selector","arg":".ad"},
                {"type":"has-text","arg":"Sponsored"},
                {"type":"upward","arg":"2"}],
                "action":{"type":ty,"arg":arg}})
            .to_string()
        };
        for (ty, arg) in [("remove", ""), ("style", "color: red")] {
            let cos = Cosmetics {
                procedural_actions: vec![act(ty, arg)],
                generichide: true,
                ..Default::default()
            };
            let h = build_head(&spec(&cos, &i)).html;
            // All three operators and the action are in the config, in order...
            let cfg = h
                .split("id=\"__ab_cfg\">")
                .nth(1)
                .and_then(|r| r.split("</script>").next())
                .expect("cfg block");
            let v: serde_json::Value = serde_json::from_str(cfg).unwrap();
            let it = &v["p"][0];
            let types: Vec<&str> = it["o"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| o["type"].as_str().unwrap())
                .collect();
            assert_eq!(types, ["css-selector", "has-text", "upward"], "{h}");
            assert_eq!(it["a"], ty);
            // ...and the base selector is never emitted as a stylesheet hide.
            assert!(
                !h.contains("<style"),
                "base CSS must not hide every .ad: {h}"
            );
            assert!(!h.contains("display:none"), "{h}");
        }
    }

    #[test]
    fn nested_and_extended_operators_are_routed_to_the_engine_not_to_css() {
        let i = Internal::new();
        let sels = [
            "div:has(> a:has-text(X))",
            ".a:not(:has-text(Y))",
            ".b:matches-prop(x=1)",
            ".c:others()",
            ".d:watch-attr(class)",
            ".e:matches-media(print)",
            ".f:nth-ancestor(2)",
            ".g:remove()",
            ".h:style(color: red)",
            ".k:remove-attr(x)",
            ".l:shadow(.x)",
            ".m:spath(> b)",
            ".n:-abp-has(.z)",
        ];
        let cos = Cosmetics {
            hide_selectors: sels
                .iter()
                .map(|s| s.to_string())
                .chain([".plain".to_string(), "a:has(.ok)".to_string()])
                .collect(),
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        let style = h.split("</style>").next().unwrap();
        assert_eq!(
            style.matches("{display:none!important}").count(),
            2,
            "only the two plain selectors are CSS: {style}"
        );
        assert!(style.contains(".plain{") && style.contains("a:has(.ok){"));
        assert_eq!(h.matches("\"a\":\"hide\"").count(), sels.len(), "{h}");
    }

    #[test]
    fn one_bad_selector_voids_only_its_own_rule() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec![
                ".a".into(),
                "div[unclosed".into(),
                ".b{color:red}".into(),
                ".c(".into(),
                "".into(),
                "[title=\"a]b\"]".into(),
                ".d".into(),
            ],
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        // one rule per selector, so a selector the browser rejects cannot take the others down
        assert!(h.contains(".a{display:none!important}"), "{h}");
        assert!(h.contains(".d{display:none!important}"), "{h}");
        assert!(h.contains("[title=\"a]b\"]{display:none!important}"), "{h}");
        assert!(
            !h.contains("unclosed") && !h.contains("color:red") && !h.contains(".c("),
            "{h}"
        );
        assert!(!h.contains(".a,"), "selectors must not share a rule: {h}");
    }

    #[test]
    fn hostile_selector_shapes_are_dropped() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec![
                ".ok".into(),
                ".a/*".into(),
                "*/.b".into(),
                ".c\\".into(),
                ".d".into(),
            ],
            generichide: true,
            ..Default::default()
        };
        // the style tag only: the boot script's path carries a hash
        let h = build_head(&spec(&cos, &i)).html;
        let h = h.split("</style>").next().unwrap().to_string();
        assert!(h.contains(".ok{") && h.contains(".d{"), "{h}");
        // only the stylesheet: the rest of the head carries a random token that may contain ".c"
        let css = h.split("</style>").next().unwrap_or_default();
        assert!(
            !css.contains("/*") && !css.contains("*/") && !css.contains(".c"),
            "{h}"
        );
    }

    #[test]
    fn embedded_unsafe_styles_never_reach_the_page() {
        let i = Internal::new();
        let act = |sel: &str| {
            serde_json::json!({"selector":[{"type":"css-selector","arg":sel}],"action":{"type":"hide"}})
                .to_string()
        };
        let cos = Cosmetics {
            hide_selectors: vec![
                "a:style(background: url(http://evil.test/1))".into(),
                "b:style(color: red; /*)".into(),
                "u:style(color: red)".into(),
            ],
            procedural_actions: vec![
                act("i:style(background:image-set('http://evil.test/2' 1x))"),
                act("s:has-text(x):style(@import 'z')"),
                act("q:style(margin: 0)"),
            ],
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert!(
            !h.contains("evil.test") && !h.contains("/*") && !h.contains("@import"),
            "{h}"
        );
        assert!(
            h.contains("u:style(color: red)") && h.contains("q:style(margin: 0)"),
            "{h}"
        );
    }

    #[test]
    fn one_rule_per_selector_stays_bounded_at_50k_selectors() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: (0..50_000)
                .map(|n| format!(".ad-c{n}-x .item_{}>a[href*=\"t{n}\"]", n % 97))
                .collect(),
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert_eq!(h.matches("{display:none!important}").count(), 50_000);
        assert!(h.len() < 4 << 20, "{}", h.len());
    }

    #[test]
    fn engine_and_config_run_synchronously_with_the_nonce_before_page_scripts() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec![".x:has-text(Ad)".into()],
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        // a classic, non-async, nonce-carrying external script: it runs when parsed, before any
        // later page script, and a strict `script-src 'nonce-..'` admits it
        let tag = h.split("<script src=").nth(1).expect("boot tag");
        assert!(tag.contains("nonce=\"NONCE\""), "{h}");
        assert!(
            !tag.contains("async") && !tag.contains("defer") && !tag.contains("type=\"module\"")
        );
        assert!(h.find("__ab_cfg").unwrap() < h.find("<script src=").unwrap());
        assert!(crate::internal::boot_script().contains("function argusProceduralEngine"));
    }

    #[test]
    fn scriptlet_is_external_and_after_the_boot() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec![".ad".into()],
            injected_script: "window.x=1;</script><b>".into(),
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert!(
            !h.contains("window.x"),
            "scriptlet code must not be inlined"
        );
        let s = h.find("/__adblock__/s/").expect("scriptlet tag");
        let b = h.find("/__adblock__/boot.").expect("boot tag");
        // The boot script makes the runtime the bundle finds by name; both run before page scripts.
        assert!(b < s);
    }

    /// The bundles are static text: only the `data-r` of their tags and the `r` of the config carry
    /// the runtime's name, and it is new for every document.
    #[test]
    fn bundles_are_static_and_the_name_is_per_document() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec![".ad".into()],
            injected_script: "window.x=1;".into(),
            ..Default::default()
        };
        let build = || {
            let mut sp = spec(&cos, &i);
            sp.ext_script = "window.y=2;";
            build_head(&sp)
        };
        let (a, b) = (build(), build());
        let paths = |h: &PageHead| -> Vec<String> {
            h.html
                .split("src=\"")
                .skip(1)
                .map(|r| r.split('"').next().unwrap().to_string())
                .collect()
        };
        assert_eq!(
            paths(&a),
            paths(&b),
            "same hashes and paths for the same rules"
        );
        assert_eq!(paths(&a).len(), 3, "boot, scriptlets, extended-rule script");
        let tag_name = |h: &PageHead| -> Vec<String> {
            h.html
                .split("data-r=\"")
                .skip(1)
                .map(|r| r.split('"').next().unwrap().to_string())
                .collect()
        };
        let (na, nb) = (tag_name(&a), tag_name(&b));
        assert_eq!(na.len(), 2, "scriptlet and extended-rule tags");
        assert_eq!(na[0], na[1], "one name in a document");
        assert_ne!(na[0], nb[0], "a new one for the next");
        assert_eq!(
            cfg_of(&a)["r"],
            na[0].as_str(),
            "the config carries the same"
        );
        assert!(na[0].len() == 11 && na[0].starts_with(|c: char| c.is_ascii_lowercase()));
        // Neither the name nor anything per document is in a bundle's text.
        for t in [
            wrap_scriptlets("window.x=1;"),
            wrap_ext_script("window.y=2;"),
            crate::internal::boot_script().to_string(),
        ] {
            assert!(!t.contains(&na[0]) && !t.contains(&nb[0]));
        }
        assert_eq!(wrap_scriptlets("a();"), wrap_scriptlets("a();"));
    }

    /// A selector a generic rule and a site's own rule both have is the site's: its tag, the hook.
    #[test]
    fn a_selector_a_site_shares_with_a_generic_rule_is_the_sites() {
        let i = Internal::new();
        let generic: Vec<std::sync::Arc<std::collections::HashSet<String>>> =
            vec![std::sync::Arc::new(
                [".ad-x".to_string()].into_iter().collect(),
            )];
        let cos = Cosmetics {
            hide_selectors: vec![".ad-x".into()],
            ..Default::default()
        };
        let mut sp = spec(&cos, &i);
        sp.generic = &generic;
        let h = build_head(&sp);
        assert!(h.html.contains("id=\"__adblock_generic\""), "{}", h.html);
        assert!(!h.html.contains("__adblock_cosmetic"), "{}", h.html);
        let specific: std::collections::HashSet<String> = [".ad-x".to_string()].into();
        sp.specific = &specific;
        let h = build_head(&sp);
        assert!(h.html.contains("id=\"__adblock_cosmetic\""), "{}", h.html);
        assert_eq!(cfg_of(&h)["h"], 1);
        // Procedural, the same.
        let act = r#"{"selector":[{"type":"css-selector","arg":".g"},{"type":"has-text","arg":"x"}],"action":{"type":"hide"}}"#;
        let generic: Vec<std::sync::Arc<std::collections::HashSet<String>>> =
            vec![std::sync::Arc::new([act.to_string()].into_iter().collect())];
        let cos = Cosmetics {
            procedural_actions: vec![act.to_string()],
            ..Default::default()
        };
        let mut sp = spec(&cos, &i);
        sp.generic = &generic;
        let c = cfg_of(&build_head(&sp));
        assert_eq!(c["p"][0]["gen"], 1);
        assert!(c.get("h").is_none());
        let specific: std::collections::HashSet<String> = [act.to_string()].into();
        sp.specific = &specific;
        let c = cfg_of(&build_head(&sp));
        assert!(c["p"][0].get("gen").is_none());
        assert_eq!(c["h"], 1);
    }

    #[test]
    fn hostile_selectors_cannot_break_out() {
        let i = Internal::new();
        let cos = Cosmetics {
            hide_selectors: vec!["a</style><script>x()</script>".into(), "[title=\"\u{5e7f}\"]".into()],
            procedural_actions: vec![
                r#"{"selector":[{"type":"css-selector","arg":"</script><b>:has-text(é)"}],"action":{"type":"hide"}}"#.to_string(),
            ],
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert!(h.is_ascii(), "{h}");
        assert_eq!(h.matches("</style>").count(), 1);
        assert_eq!(h.matches("</script>").count(), 2, "only our own tags: {h}");
        assert!(!h.contains("x()</script>"));
    }

    #[test]
    fn unsafe_style_actions_never_reach_the_page() {
        let i = Internal::new();
        let act = |css: &str| {
            serde_json::json!({"selector":[{"type":"css-selector","arg":"body"}],
                "action":{"type":"style","arg":css}})
            .to_string()
        };
        let cos = Cosmetics {
            procedural_actions: vec![
                act("background: url(http://evil.test/x)"),
                act("background:image-set('http://evil.test/y' 1x)"),
                act("color: red; @import 'z'"),
                act("display: none !important"),
            ],
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert!(!h.contains("evil.test") && !h.contains("@import"), "{h}");
        assert!(h.contains("display: none !important"), "{h}");
    }

    #[test]
    fn media_query_reaches_the_page_only_when_plain() {
        let i = Internal::new();
        let act = |media: &str| {
            serde_json::json!({"selector":[{"type":"css-selector","arg":".a"}],
                "action":{"type":"style","arg":"top: 0 !important"}, "media": media})
            .to_string()
        };
        let cos = Cosmetics {
            procedural_actions: vec![
                act("(min-width: 100px)"),
                act("(a){} @import x; .b"),
                act("url(http://evil.test/x)"),
            ],
            generichide: true,
            ..Default::default()
        };
        let h = build_head(&spec(&cos, &i)).html;
        assert!(h.contains(r#""m":"(min-width: 100px)""#), "{h}");
        assert!(!h.contains("evil.test") && !h.contains("@import"), "{h}");
        assert_eq!(h.matches("top: 0 !important").count(), 1, "{h}");
    }
}
