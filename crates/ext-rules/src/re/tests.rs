use super::*;
use crate::replace::ReplaceSpec;
use crate::types::BodyTransform;
use std::time::Instant;

fn flags() -> JsFlags {
    JsFlags::new(1 << 20)
}

fn rx(src: &str) -> JsRegex {
    JsRegex::new(src, flags()).unwrap()
}

#[test]
fn tier1_unchanged() {
    // Patterns the sites compile today stay on the plain engine and agree with it on every input.
    let pats = [
        r"^/\/(sub1|sub2)\/page\.html/$",
        r"a\.(b|c)\.com",
        r"[\s\S]*?\n",
        r"\bword\b",
        r"^[a-z]{2,}\d+$",
        r"(?i)abc",
        r"é+",
        r"\w+@\w+",
        r".{1,20}x",
        r"ad(s?)",
        r"^$",
    ];
    let inputs = [
        "abc",
        "ABC",
        "a.b.com",
        "x\ny",
        "word",
        "wörd é",
        "ab12",
        "ads ad",
        "",
        "\u{2028}x",
    ];
    for p in pats {
        let ours = rx(p);
        assert!(!ours.is_fallback(), "{p}");
        let plain = regex::RegexBuilder::new(p)
            .size_limit(1 << 20)
            .build()
            .unwrap();
        for i in inputs {
            assert_eq!(ours.is_match(i), plain.is_match(i), "{p} on {i:?}");
        }
    }
}

#[test]
fn size_retry_compiles_7_real_patterns() {
    // The seven real patterns over the 1 MiB limit (html-filter 2, $replace 2, header 1, $to 1,
    // plain 1) compile on the second tier and still match.
    let yj1 = format!(
        ";}}}}function abc(d){{const e=A,f=B{}]();}}}}",
        "x".repeat(600)
    );
    let yj2 = format!(
        ");}}}}function abc(d){{const e=A,f=B{}]()));}}",
        "x".repeat(600)
    );
    let seven: [(&str, String, String); 7] = [
        (r"[\w\W]{14000}", "x".repeat(14000), "x".repeat(100)),
        (
            r"^\(async\(\)=>\{function.{1,200}\.head.{1,100}\.bind.{1,900}location\.href.{1,100}\}\)\(\);$",
            "(async()=>{function a(){x.head.y.bind.z.location.href.w}})();".into(),
            "(async()=>{function a(){}})();".into(),
        ),
        (
            r"(;\}\}function [A-Za-z]+\([A-Za-z]?\)\{const [a-z]+=[A-Z]\,(?:const )?[a-z]+=[A-Z]).{500,2000}\]\(\);\}\}",
            yj1,
            ";}}function abc(d){const e=A,f=B]();}}".into(),
        ),
        (
            r"(\);\}\}function [A-Za-z]+\([A-Za-z]?\)\{const [a-z]+=[A-Z]\,(?:const )?[a-z]+=[A-Z]).{500,2000}\]\(\)\)\);\}",
            yj2,
            ");}}function abc(d){const e=A,f=B]()));}".into(),
        ),
        (
            r"https?:\/\/[a-z]{2}\.[a-z]{10,15}\.com\/[0-9a-zA-Z]{1,5}\/\d{1,5}\?[a-z]{1,5}=.{700,1200}$",
            format!("https://ab.abcdefghij.com/a1/12?q={}", "x".repeat(800)),
            "https://ab.abcdefghij.com/a1/12?q=short".into(),
        ),
        (
            r"utm_campaign=\w{40,}",
            format!("utm_campaign={}", "x".repeat(40)),
            "utm_campaign=short".into(),
        ),
        (
            r"^https:\/\/www\.vogue\.com\/[-\w]{120,}$",
            format!("https://www.vogue.com/{}", "a".repeat(130)),
            format!("https://www.vogue.com/{}", "a".repeat(50)),
        ),
    ];
    for (src, pos, neg) in &seven {
        assert!(
            regex::RegexBuilder::new(src)
                .size_limit(1 << 20)
                .build()
                .is_err(),
            "{src} was expected to exceed the 1 MiB limit"
        );
        let re = rx(src);
        assert!(!re.is_fallback(), "{src}");
        assert!(re.is_match(pos), "{src} should match");
        assert!(!re.is_match(neg), "{src} should not match");
    }
}

#[test]
fn js_classes_are_ascii() {
    // JS `\w` / `\d` / `\b` are ASCII; the second tier follows (`\w` does not match `é`).
    let t = js_translate(r"\w{40,}", false, false);
    assert_eq!(t, "[0-9A-Za-z_]{40,}");
    let c = |p: &str, dotall| regex::Regex::new(&js_translate(p, dotall, false)).unwrap();
    assert!(c(r"\bab\b", false).is_match("a ab c"));
    assert!(!c(r"^\w+$", false).is_match("café"));
    assert!(c(r"^\w+$", false).is_match("cafe_1"));
    assert!(!c(r"^\d+$", false).is_match("٣"));
    // `.` stops at line terminators unless the `s` flag is set; `[^]` matches anything.
    let dot = c(r"^a.b$", false);
    assert!(dot.is_match("axb") && !dot.is_match("a\nb") && !dot.is_match("a\u{2028}b"));
    assert!(c(r"^a[^]b$", false).is_match("a\nb"));
    assert!(c(r"^A\cJ$", false).is_match("A\n"));
    assert!(c(r"^A$", false).is_match("A"));
    // "Any character" spelled as a class stays any character, and small.
    assert!(c(r"^[\w\W]{3}$", false).is_match("é\n\u{1F600}"));
    assert!(!c(r"^[\w\W]{3}$", false).is_match("ab"));
    assert!(c(r"^[\w-]+$", false).is_match("a-b"));
    // Inside the backtracking engine `\b` is spelled with look-arounds.
    let fb = rx(r"(?=a)\bab\b");
    assert!(fb.is_fallback() && fb.is_match("x ab y") && !fb.is_match("xab"));
}

#[test]
fn escaped_bracket_in_class_stays_a_literal() {
    let src = js_translate(r"^[[a]+$", false, false);
    let re = regex::Regex::new(&src).unwrap();
    assert!(re.is_match("[a") && !re.is_match("b"));
}

#[test]
fn pathological_trips_closed() {
    // Exponential look-ahead: given up after the step limit, counted, and "no match".
    let re = rx(r"^(a|a)+\1b");
    assert!(re.is_fallback());
    let t = Instant::now();
    assert!(!re.is_match(&format!("{}cb", "a".repeat(30))));
    assert_eq!(re.trips(), 1);
    eprintln!("pathological: {:?}", t.elapsed());
    assert!(
        t.elapsed() < Duration::from_millis(1500),
        "{:?}",
        t.elapsed()
    );
    // The same pattern as a `$replace` over a 3 MB body leaves it untouched.
    let spec = ReplaceSpec::parse(r"/^(a|a)+\1b/b/g").unwrap();
    let mut body = vec![b'a'; 3 * 1024 * 1024 - 2];
    body.extend_from_slice(b"cb");
    let t = Instant::now();
    let out = crate::replace::apply_replace(&body, &spec);
    assert!(matches!(out, Cow::Borrowed(_)));
    eprintln!("pathological: {:?}", t.elapsed());
    assert!(
        t.elapsed() < Duration::from_millis(1500),
        "{:?}",
        t.elapsed()
    );
}

#[test]
fn budget_shared_across_rules() {
    // Each rule alone fits the attempt allowance; together they do not, so the second is skipped.
    let a = ReplaceSpec::parse("/(?<=a)b/X/g").unwrap();
    let b = ReplaceSpec::parse("/(?<=a)X/Y/g").unwrap();
    let body = "ab".repeat(12_000).into_bytes();
    let one = crate::replace::apply_replace(&body, &a);
    assert_eq!(one.as_ref(), "aX".repeat(12_000).as_bytes());
    let plan = crate::types::ResponsePlan {
        body: vec![BodyTransform::Replace(&a), BodyTransform::Replace(&b)],
        ..Default::default()
    };
    let out = plan.apply_body(&body);
    assert_eq!(
        out.as_ref(),
        "aX".repeat(12_000).as_bytes(),
        "second rule skipped"
    );
    let again = crate::replace::apply_replace(&one, &b);
    assert_eq!(
        again.as_ref(),
        "aY".repeat(12_000).as_bytes(),
        "alone it applies"
    );
}

#[test]
fn non_utf8_body_is_left_alone_by_fallback() {
    let s = ReplaceSpec::parse("/(?<=a)b/X/").unwrap();
    let body = [b'a', b'b', 0xff];
    assert_eq!(crate::replace::apply_replace(&body, &s).as_ref(), &body);
}

#[test]
fn backref_and_lookahead_replace() {
    let s = ReplaceSpec::parse(r"/(\w)\1/<$1>/g").unwrap();
    assert_eq!(
        crate::replace::apply_replace(b"aab cc d", &s).as_ref(),
        b"<a>b <c> d"
    );
    let s = ReplaceSpec::parse(r"/a(?=b)/X/g").unwrap();
    assert_eq!(
        crate::replace::apply_replace(b"ab ac ab", &s).as_ref(),
        b"Xb ac Xb"
    );
    // An empty match advances one character and does not loop.
    let s = ReplaceSpec::parse(r"/(?=b)/-/g").unwrap();
    assert_eq!(
        crate::replace::apply_replace("ébb".as_bytes(), &s).as_ref(),
        "é-b-b".as_bytes()
    );
}

#[test]
fn group_of_first_match() {
    let re = rx(r"^(?!x)(\w+)\.com$");
    assert_eq!(re.group("abc.com", 1).as_deref(), Some("abc"));
    assert_eq!(re.group("xbc.com", 1), None);
}

#[test]
fn budget_deadline_and_attempt_cap() {
    let mut b = Budget::new();
    assert!(b.charge());
    b.start = Some(Instant::now() - FALLBACK_DEADLINE - Duration::from_millis(1));
    assert!(!b.charge(), "past the deadline");
    assert!(!b.charge(), "and it stays gone");
    let mut b = Budget::new();
    for _ in 0..MAX_FALLBACK_ATTEMPTS {
        assert!(b.charge());
    }
    assert!(!b.charge(), "attempt cap");
}
