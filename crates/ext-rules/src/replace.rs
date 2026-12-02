//! `$replace=/regex/replacement/flags` and the shared `/re/repl/flags` value syntax
//! (`$urltransform` uses it too).
//!
//! Regexes run on the `regex` crate (linear in the input; compile size is capped). A pattern with
//! look-around or back-references runs on a backtracking engine instead (see [`crate::re`]); it
//! shares one [`Budget`] per response and leaves the body untouched when the budget runs out.
//!
//! Semantics: the rule matches the request and the response body (text content types only,
//! bounded size) has the matches of the regex substituted; flags `i`, `s`, `m` are honoured.
//! The two filter dialects differ on `g`, and each is followed for its own lists:
//! uBlock Origin (`parseReplaceByRegexValue` builds `new RegExp(pattern, flags)` and traffic.js
//! calls `String.replace(re, replacement)`) uses the flags as written, so without `g` only the
//! first match is replaced; AdGuard (tsurlfilter `parseRegexSubstitution`: "The `g` (global) flag
//! is added automatically when not present") always replaces every match. An `ExtRule` from an
//! AdGuard-origin list gets the second reading ([`ReplaceSpec::set_adguard`]). `$1`, `$&`
//! references work as in JavaScript. An empty `$replace` in an exception (`@@...$replace`) disables all replace
//! rules for the request; with a value it disables the rule with the identical value.

use std::borrow::Cow;

use crate::re::{Budget, JsBytesRegex, JsFlags};

/// A parsed `/regex/replacement/flags` value.
#[derive(Debug, Clone)]
pub struct ReplaceSpec {
    /// The option value as written (used to pair exceptions with rules).
    pub value: String,
    re: JsBytesRegex,
    replacement: Vec<u8>,
    /// Replace every match (flag `g`, or AdGuard's implied one) rather than the first.
    global: bool,
}

/// Split `/re/repl/flags` (escapes: `\/` is a slash, handled here; `\,` was handled earlier).
pub(crate) fn split_slash_value(v: &str) -> Result<(String, String, String), String> {
    let rest = v.strip_prefix('/').ok_or("value must start with `/`")?;
    let mut parts: Vec<String> = vec![String::new()];
    let mut it = rest.chars();
    while let Some(c) = it.next() {
        match c {
            '\\' => match it.next() {
                Some('/') => parts.last_mut().unwrap().push('/'),
                Some(n) => {
                    let p = parts.last_mut().unwrap();
                    p.push('\\');
                    p.push(n);
                }
                None => return Err("dangling escape".into()),
            },
            '/' if parts.len() < 3 => parts.push(String::new()),
            _ => parts.last_mut().unwrap().push(c),
        }
    }
    match parts.len() {
        // `/re/`: regex only, empty replacement
        2 if parts[1].is_empty() => Ok((parts.remove(0), String::new(), String::new())),
        3 => Ok((parts.remove(0), parts.remove(0), parts.remove(0))),
        _ => Err("expected /regex/replacement/flags".into()),
    }
}

/// Convert a JS-style replacement (`$1`, `$<name>`, `$&`, `$$`) into the `regex` crate's syntax.
/// `\$` is the rule-syntax escape for `$` (AdGuard: the `$` of a `$replace` value is written
/// `\$`), so it is unescaped first, as tsurlfilter does (`replace(/\\\$/g, '$')`), and only then
/// read as JS: `\$1` is group 1 and `\$\$1` is the text `$1`.
fn convert_replacement(r: &str, groups: usize) -> String {
    let r = r.replace("\\$", "$");
    let b: Vec<char> = r.chars().collect();
    let mut out = String::with_capacity(r.len() + 4);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            '\\' if i + 1 < b.len() => {
                out.push(b[i + 1]);
                i += 2;
            }
            '$' if i + 1 < b.len() => {
                let n = b[i + 1];
                if n == '$' {
                    out.push_str("$$");
                    i += 2;
                } else if n == '&' {
                    out.push_str("${0}");
                    i += 2;
                } else if let Some(end) = (n == '<')
                    .then(|| b[i + 2..].iter().position(|&c| c == '>'))
                    .flatten()
                    .filter(|&e| {
                        e > 0
                            && b[i + 2..i + 2 + e]
                                .iter()
                                .all(|c| c.is_alphanumeric() || *c == '_')
                    })
                {
                    let name: String = b[i + 2..i + 2 + end].iter().collect();
                    out.push_str(&format!("${{{name}}}"));
                    i += end + 3;
                } else if n.is_ascii_digit() {
                    let mut j = i + 1;
                    while j < b.len() && b[j].is_ascii_digit() && j < i + 3 {
                        j += 1;
                    }
                    let mut num: String = b[i + 1..j].iter().collect();
                    if num.len() == 2 && num.parse::<usize>().unwrap_or(99) >= groups {
                        num.pop();
                        j -= 1;
                    }
                    out.push_str(&format!("${{{num}}}"));
                    i = j;
                } else {
                    out.push_str("$$");
                    i += 1;
                }
            }
            '$' => {
                out.push_str("$$");
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

impl ReplaceSpec {
    /// Parse in uBlock Origin's reading: `g` is honoured as written.
    pub fn parse(value: &str) -> Result<Self, String> {
        let (re_src, repl, flags) = split_slash_value(value)?;
        if re_src.is_empty() {
            return Err("empty regular expression".into());
        }
        let mut fl = JsFlags::new(1 << 20).dfa(4 << 20).body();
        let mut global = false;
        for f in flags.chars() {
            match f {
                'i' => fl = fl.icase(true),
                's' => fl = fl.dotall(true),
                'm' => fl = fl.multiline(true),
                'g' => global = true,
                'u' => {}
                other => return Err(format!("unknown regex flag `{other}`")),
            }
        }
        let re = JsBytesRegex::new(&re_src, fl).map_err(|e| format!("unsupported regex: {e}"))?;
        let replacement = convert_replacement(&repl, re.captures_len()).into_bytes();
        Ok(Self {
            value: value.to_string(),
            re,
            replacement,
            global,
        })
    }

    /// AdGuard's reading of the value: every match is replaced whatever the flags say.
    pub fn set_adguard(&mut self) {
        self.global = true;
    }

    /// Does it replace every match (rather than the first)?
    pub fn is_global(&self) -> bool {
        self.global
    }

    /// Compiled on first use rather than resident?
    #[cfg(test)]
    pub(crate) fn is_lazy(&self) -> bool {
        self.re.is_lazy()
    }

    pub(crate) fn apply_str<'a>(&self, s: &'a str) -> Cow<'a, str> {
        match self.re.replace(
            s.as_bytes(),
            self.replacement.as_slice(),
            &mut Budget::new(),
            self.global,
        ) {
            Cow::Borrowed(_) => Cow::Borrowed(s),
            Cow::Owned(v) => String::from_utf8(v)
                .map(Cow::Owned)
                .unwrap_or(Cow::Borrowed(s)),
        }
    }
}

/// Apply `spec` to a response body. Bodies over the body cap are returned untouched.
pub fn apply_replace<'a>(body: &'a [u8], spec: &ReplaceSpec) -> Cow<'a, [u8]> {
    apply_replace_with(body, spec, &mut Budget::new())
}

/// [`apply_replace`] spending the response's shared backtracking [`Budget`].
pub fn apply_replace_with<'a>(
    body: &'a [u8],
    spec: &ReplaceSpec,
    budget: &mut Budget,
) -> Cow<'a, [u8]> {
    if body.len() > crate::limits::body_cap() {
        return Cow::Borrowed(body);
    }
    budget.allow_bytes(body.len());
    spec.re
        .replace(body, spec.replacement.as_slice(), budget, spec.global)
}

/// Whether `$replace` may touch a response with this `Content-Type` (AdGuard KB: text content
/// only; binary bodies are never rewritten).
pub fn is_textual_content_type(ct: &str) -> bool {
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("text/")
        || mime.ends_with("+json")
        || mime.ends_with("+xml")
        || matches!(
            mime.as_str(),
            "application/javascript"
                | "application/x-javascript"
                | "application/ecmascript"
                | "application/json"
                | "application/xml"
                | "application/xhtml+xml"
                | "application/x-mpegurl"
                | "application/vnd.apple.mpegurl"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(v: &str, body: &str) -> String {
        String::from_utf8(apply_replace(body.as_bytes(), &ReplaceSpec::parse(v).unwrap()).into())
            .unwrap()
    }

    #[test]
    fn substitutes() {
        assert_eq!(run("/ad(s?)/X$1/g", "ad ads"), "X Xs");
        assert_eq!(run("/foo/BAR/ig", "Foo foo"), "BAR BAR");
        assert_eq!(run(r"/a\/b/c\/d/", "a/b"), "c/d");
        // AdGuard KB: the `$` of a `$replace` value is written `\$`, so `\$1` is group 1.
        assert_eq!(run(r"/(x)/\$1y/", "x"), "xy");
        assert_eq!(
            run(
                "/(<VAST[\\s\\S]*?>)[\\s\\S]*<\\/VAST>/$1<\\/VAST>/i",
                "<VAST a>junk</VAST>"
            ),
            "<VAST a></VAST>"
        );
        assert_eq!(run("/zzz/", "azzzb"), "ab");
        assert_eq!(run("/b/[$&]/", "abc"), "a[b]c");
    }

    #[test]
    fn g_flag_follows_the_dialect() {
        // uBO (parseReplaceByRegexValue: `new RegExp(pattern, flags)`; traffic.js:
        // `String.replace(re, replacement)`): flags as written, so no `g` = the first match.
        assert_eq!(run("/a/X/", "aaa"), "Xaa");
        assert_eq!(run("/a/X/g", "aaa"), "XXX");
        assert_eq!(run("/a/X/i", "aAa"), "XAa");
        // AdGuard (tsurlfilter parseRegexSubstitution: "The `g` flag is added automatically
        // when not present"): every match.
        let mut s = ReplaceSpec::parse("/a/X/").unwrap();
        assert!(!s.is_global());
        s.set_adguard();
        assert!(s.is_global());
        assert_eq!(apply_replace(b"aaa", &s).as_ref(), b"XXX");
        // The same on the backtracking engine, and with an empty-match pattern.
        assert_eq!(run("/a(?=a)/X/", "aaa"), "Xaa");
        assert_eq!(run("/a(?=a)/X/g", "aaa"), "XXa");
        assert_eq!(run("/(?=b)/-/", "abb"), "a-bb");
    }

    #[test]
    fn escaped_dollars_are_unescaped_before_reading_the_template() {
        // tsurlfilter: `replacement.replace(/\\\$/g, '$')`, then JS `String.replace`.
        assert_eq!(run(r"/x/\$\$1/", "x"), "$1");
        assert_eq!(run(r"/(x)/\$\$\$1/", "x"), "$x");
        assert_eq!(run(r"/(x)/\$1\$1/", "x"), "xx");
        assert_eq!(run(r"/x/\$$/", "x"), "$");
    }

    #[test]
    fn escaped_dollar_is_group() {
        // AdGuard KB: "In the $replace value, two characters must be escaped: comma , and
        // dollar sign $. Use backslash \ for it." Its example `\$1</VAST>` keeps group 1.
        // soundcloud and yjsnpi write it that way.
        assert_eq!(run(r"/(a)(b)/\$2\$1/", "ab"), "ba");
        assert_eq!(
            run(
                r"/\{[a-z]\(\d+\)\.shouldBlockScrubbing\(\)\?([a-z])\(window\.document\)/{false?\$1(window.document)/",
                "{a(12).shouldBlockScrubbing()?q(window.document)"
            ),
            "{false?q(window.document)"
        );
        assert_eq!(run(r"/(x)/\$1\$1/", "x"), "xx");
        // A literal dollar is written the JS way.
        assert_eq!(run("/x/$$1/", "x"), "$1");
    }

    #[test]
    fn named_group_template() {
        assert_eq!(run("/(?P<w>[a-z]+)@/$<w>!/", "ab@"), "ab!");
        assert_eq!(run("/(?<w>[a-z]+)@(?<z>c)/$<z>$<w>/", "ab@c"), "cab");
        // Unclosed names are literal dollars, never a panic.
        assert_eq!(run("/a/$<x/", "a"), "$<x");
    }

    #[test]
    fn rejects() {
        // An unbounded look-behind has no bounded cost on a body: refused, with the reason.
        assert!(ReplaceSpec::parse("/(?<=a+)b/x/")
            .unwrap_err()
            .contains("unbounded"));
        assert!(ReplaceSpec::parse("/(?=a+)b/x/")
            .unwrap_err()
            .contains("unbounded"));
        assert!(ReplaceSpec::parse(r"/(a+)\1/x/")
            .unwrap_err()
            .contains("unbounded"));
        // Bounded ones are fine.
        assert!(ReplaceSpec::parse(r"/(?=a{1,9})b/x/").is_ok());
        assert!(ReplaceSpec::parse(r"/(a{1,9})\1/x/").is_ok());
        assert!(ReplaceSpec::parse("/a/b/q").is_err());
        assert!(ReplaceSpec::parse("nope").is_err());
        assert!(ReplaceSpec::parse("//x/").is_err());
    }

    #[test]
    fn caps_and_binary() {
        let big = vec![b'a'; crate::limits::body_cap() + 1];
        let s = ReplaceSpec::parse("/a/b/").unwrap();
        assert!(matches!(apply_replace(&big, &s), Cow::Borrowed(_)));
        let bin = [0xff, b'a', 0xfe];
        assert_eq!(&*apply_replace(&bin, &s), &[0xff, b'b', 0xfe]);
        assert!(is_textual_content_type("text/html; charset=utf-8"));
        assert!(!is_textual_content_type("image/png"));
    }

    #[test]
    fn replace_applies_at_9_mib() {
        let mut body = vec![b'a'; 9 << 20];
        body[(9 << 20) - 1] = b'x';
        let s = ReplaceSpec::parse("/x/y/").unwrap();
        let out = apply_replace(&body, &s);
        assert!(matches!(out, Cow::Owned(_)));
        assert_eq!(out[(9 << 20) - 1], b'y');
    }
}
