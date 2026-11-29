//! `$replace=/regex/replacement/flags` and the shared `/re/repl/flags` value syntax
//! (`$urltransform` uses it too).
//!
//! Regexes run on the `regex` crate (linear in the input; compile size is capped). A pattern with
//! look-around or back-references runs on a backtracking engine instead (see [`crate::re`]); it
//! shares one [`Budget`] per response and leaves the body untouched when the budget runs out.
//!
//! Semantics (AdGuard KB "$replace", uBO wiki "Static filter syntax: replace="): the rule matches
//! the request, the response body (text content types only, bounded size) has *every* match of the
//! regex substituted; flags `i`, `s`, `m` are honoured, `g` is implied. `$1`, `$&` references work
//! as in JavaScript. An empty `$replace` in an exception (`@@...$replace`) disables all replace
//! rules for the request; with a value it disables the rule with the identical value.

use std::borrow::Cow;

use crate::re::{Budget, JsBytesRegex, JsFlags};

/// AdGuard documents a 3 MB limit for `$replace`; the same cap bounds every regex body rewrite.
pub const MAX_REPLACE_BYTES: usize = 3 * 1024 * 1024;

/// A parsed `/regex/replacement/flags` value.
#[derive(Debug, Clone)]
pub struct ReplaceSpec {
    /// The option value as written (used to pair exceptions with rules).
    pub value: String,
    re: JsBytesRegex,
    replacement: Vec<u8>,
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
/// `\$`), so `\$1` is group 1.
fn convert_replacement(r: &str, groups: usize) -> String {
    let b: Vec<char> = r.chars().collect();
    let mut out = String::with_capacity(r.len() + 4);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            '\\' if i + 1 < b.len() => {
                if b[i + 1] == '$' {
                    i += 1;
                } else {
                    out.push(b[i + 1]);
                    i += 2;
                }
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
    pub fn parse(value: &str) -> Result<Self, String> {
        let (re_src, repl, flags) = split_slash_value(value)?;
        if re_src.is_empty() {
            return Err("empty regular expression".into());
        }
        let mut fl = JsFlags::new(1 << 20).dfa(4 << 20);
        for f in flags.chars() {
            match f {
                'i' => fl = fl.icase(true),
                's' => fl = fl.dotall(true),
                'm' => fl = fl.multiline(true),
                'g' | 'u' => {}
                other => return Err(format!("unknown regex flag `{other}`")),
            }
        }
        let re = JsBytesRegex::new(&re_src, fl).map_err(|e| format!("unsupported regex: {e}"))?;
        let replacement = convert_replacement(&repl, re.captures_len()).into_bytes();
        Ok(Self {
            value: value.to_string(),
            re,
            replacement,
        })
    }

    pub(crate) fn apply_str<'a>(&self, s: &'a str) -> Cow<'a, str> {
        match self.re.replace_all(
            s.as_bytes(),
            self.replacement.as_slice(),
            &mut Budget::new(),
        ) {
            Cow::Borrowed(_) => Cow::Borrowed(s),
            Cow::Owned(v) => String::from_utf8(v)
                .map(Cow::Owned)
                .unwrap_or(Cow::Borrowed(s)),
        }
    }
}

/// Apply `spec` to a response body. Bodies over [`MAX_REPLACE_BYTES`] are returned untouched.
pub fn apply_replace<'a>(body: &'a [u8], spec: &ReplaceSpec) -> Cow<'a, [u8]> {
    apply_replace_with(body, spec, &mut Budget::new())
}

/// [`apply_replace`] spending the response's shared backtracking [`Budget`].
pub fn apply_replace_with<'a>(
    body: &'a [u8],
    spec: &ReplaceSpec,
    budget: &mut Budget,
) -> Cow<'a, [u8]> {
    if body.len() > MAX_REPLACE_BYTES {
        return Cow::Borrowed(body);
    }
    spec.re
        .replace_all(body, spec.replacement.as_slice(), budget)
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
        assert_eq!(run("/ad(s?)/X$1/", "ad ads"), "X Xs");
        assert_eq!(run("/foo/BAR/i", "Foo foo"), "BAR BAR");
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
        assert!(ReplaceSpec::parse("/(?<=a+)b/x/")
            .unwrap_err()
            .contains("neither regex engine"));
        assert!(ReplaceSpec::parse("/a/b/q").is_err());
        assert!(ReplaceSpec::parse("nope").is_err());
        assert!(ReplaceSpec::parse("//x/").is_err());
    }

    #[test]
    fn caps_and_binary() {
        let big = vec![b'a'; MAX_REPLACE_BYTES + 1];
        let s = ReplaceSpec::parse("/a/b/").unwrap();
        assert!(matches!(apply_replace(&big, &s), Cow::Borrowed(_)));
        let bin = [0xff, b'a', 0xfe];
        assert_eq!(&*apply_replace(&bin, &s), &[0xff, b'b', 0xfe]);
        assert!(is_textual_content_type("text/html; charset=utf-8"));
        assert!(!is_textual_content_type("image/png"));
    }
}
