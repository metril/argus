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
    // The step limit (asserted above through the give-up count) is what bounds the work; this
    // only catches a run that is not bounded at all (about 2^30 steps), on any loaded machine.
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    // The same pattern as a `$replace` over a 3 MB body leaves it untouched.
    let spec = ReplaceSpec::parse(r"/^(a|a)+\1b/b/g").unwrap();
    let mut body = vec![b'a'; 3 * 1024 * 1024 - 2];
    body.extend_from_slice(b"cb");
    let t = Instant::now();
    let out = crate::replace::apply_replace(&body, &spec);
    assert!(matches!(out, Cow::Borrowed(_)));
    eprintln!("pathological: {:?}", t.elapsed());
    // The step limit (asserted above through the give-up count) is what bounds the work; this
    // only catches a run that is not bounded at all (about 2^30 steps), on any loaded machine.
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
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
    b.start = Some(Instant::now() - time_bound() - Duration::from_millis(1));
    assert!(!b.charge(), "past the deadline");
    assert!(!b.charge(), "and it stays gone");
    let mut b = Budget::new();
    for _ in 0..MAX_FALLBACK_ATTEMPTS {
        assert!(b.charge());
    }
    assert!(!b.charge(), "attempt cap");
}

// ---- fail-closed tri-state, body-site bounds, count special case, JS meaning, windows, cache ----

fn hot() -> String {
    format!("{}cb", "a".repeat(30))
}

#[test]
fn try_match_is_tri_state() {
    let re = rx(r"^(a|a)+\1b");
    assert!(re.is_fallback() && re.is_gated());
    let mut b = Budget::new();
    assert_eq!(re.try_match("aaab", &mut b), Some(true));
    assert_eq!(re.try_match("zzz", &mut b), Some(false));
    assert_eq!(re.trips(), 0);
    // The URL-site step limit is 100,000: exponential input gives up.
    assert_eq!(re.try_match(&hot(), &mut b), None);
    assert_eq!(re.trips(), 1);
    // `is_match` reads a give-up as "no match", never as a match.
    assert!(!re.is_match(&hot()));
    // A plain pattern never gives up.
    let p = rx("^a+$");
    assert!(!p.is_gated());
    assert_eq!(p.try_match("aaa", &mut Budget::new()), Some(true));
}

#[test]
fn an_exhausted_budget_gives_up_without_running() {
    let re = rx(r"^(a|a)+\1b");
    let mut b = Budget::new();
    b.start = Some(Instant::now() - time_bound() - Duration::from_millis(1));
    assert_eq!(re.try_match("aaab", &mut b), None, "refused, not run");
    assert!(b.exhausted());
    assert_eq!(re.trips(), 1);
    // Plain patterns do not spend the budget.
    assert_eq!(rx("a").try_match("a", &mut b), Some(true));
}

#[test]
fn body_sites_refuse_unbounded_look_around_and_back_references() {
    let body = || JsFlags::new(1 << 20).body();
    // Unbounded look-ahead / look-behind / back-referenced group: cost outside the step count.
    for src in [r"(?=[\s\S]*X)a", r"(?!.*X)a", r"(a+)\1", r"(a*)b\1"] {
        let e = JsRegex::new(src, body()).unwrap_err();
        assert!(e.contains("unbounded"), "{src}: {e}");
        // The same pattern is fine on a URL (a few KB, 100,000 steps).
        assert!(JsRegex::new(src, flags()).is_ok(), "{src} on a URL site");
    }
    // A variable-length look-behind is refused everywhere (fancy-regex does not support it).
    for src in [r"(?<=a+)b", r"(?<!a*)b"] {
        assert!(JsRegex::new(src, body()).is_err() && JsRegex::new(src, flags()).is_err());
    }
    // Bounded ones are accepted, including the shapes of the real body rules.
    for src in [
        r"(?=a{1,9})b",
        r"(?!a{0,5})b",
        r"(a{1,9})\1",
        r#"\{"id":\d{9,11}(?:(?!"ads":\{"id":"").)+?"ads":\{"id":"\d+".+?"__typename":"X"\},?"#,
        r"x(?=\/\*! jQuery)",
        r"(?=x)\bab\b",
    ] {
        assert!(JsRegex::new(src, body()).is_ok(), "{src}");
    }
}

#[test]
fn counted_any_character_is_a_length_test() {
    // Forms recognised: the whole pattern is one of `[\w\W]` `[\W\w]` `[\d\D]` `[\D\d]`
    // `[\s\S]` `[\S\s]` `[^]` (or `.` with the `s` flag), repeated `{n}`, `{n,}` or `{n,m}`.
    for src in [
        r"[\w\W]{14000}",
        r"[\s\S]{14000}",
        r"[^]{14000}",
        r"[\w\W]{14000,}",
        r"[\d\D]{14000,15000}",
    ] {
        let re = rx(src);
        assert!(!re.is_lazy() && !re.is_fallback(), "{src}");
        assert!(re.is_match(&"x".repeat(14000)), "{src}");
        assert!(re.is_match(&format!("{}\n", "x".repeat(20000))), "{src}");
        assert!(!re.is_match(&"x".repeat(13999)), "{src}");
        assert_eq!(re.min_len(), 14000);
    }
    let dot = JsRegex::new(".{14000}", flags().dotall(true)).unwrap();
    assert!(dot.is_match(&"\n".repeat(14000)) && !dot.is_match(&"\n".repeat(13999)));
    // Counted in UTF-16 code units like JS (an astral character is two).
    let re = rx(r"[\w\W]{14000}");
    assert!(re.is_match(&"😀".repeat(7000)));
    assert!(!re.is_match(&format!("{}x", "😀".repeat(6999))));
    assert!(re.is_match(&format!("{}xx", "😀".repeat(6999))));
    // Anything else is not a length test (it would run on the engine, which is slow on these).
    for src in [
        r"^[\w\W]{14000}$",
        r"a[\w\W]{14000}",
        r"([\w\W]){14000}",
        r"[\w\W]{14000}x",
        r"(?:[\w\W]{14000}|b)",
        r"[a-z]{14000}",
    ] {
        let js = js_translate(src, false, false);
        assert_eq!(facts_of(&js, &flags()).1, None, "{src}");
    }
    assert_eq!(
        facts_of(&js_translate(r"[\w\W]{14000,}", false, false), &flags()).1,
        Some(14000)
    );
    // The old behaviour was seconds per call (measured: 1.2 s on 14,000 characters).
    let t = Instant::now();
    assert!(re.is_match(&"x".repeat(200_000)));
    assert!(
        t.elapsed() < Duration::from_millis(100),
        "{:?}",
        t.elapsed()
    );
}

#[test]
fn js_class_hyphen_and_space() {
    // Annex B: a hyphen next to a class escape in a class is a literal.
    for (src, yes, no) in [
        (r"^[\w-.]+$", "a-b.c_9", "a!b"),
        (r"^[\d-x]+$", "5-x", "a"),
        (r"^[.-\w]+$", "a-b.c", "!"),
        (r"^[\s-a]+$", " -a", "b"),
    ] {
        let re = rx(src);
        assert!(re.is_match(yes) && !re.is_match(no), "{src}");
    }
    // A real range next to an escape-free class is unchanged.
    assert!(rx(r"^[a-c-]+$").is_match("a-c") && !rx(r"^[a-c-]+$").is_match("d"));
    // JS `\s` has U+FEFF and not U+0085 (second tier only; the first keeps Unicode `\s`).
    let c = |p: &str| regex::Regex::new(&js_translate(p, false, false)).unwrap();
    assert!(c(r"^\s$").is_match("\u{feff}") && !c(r"^\s$").is_match("\u{85}"));
    assert!(!c(r"^\S$").is_match("\u{feff}") && c(r"^\S$").is_match("\u{85}"));
    assert!(c(r"^[\s]+$").is_match(" \u{a0}\u{2028}\u{feff}\t"));
    assert!(c(r"^[^\s]$").is_match("a") && !c(r"^[^\s]$").is_match("\u{feff}"));
}

fn tokopedia_body(organic: usize, ad_at: usize) -> (String, String) {
    let organic_item =
        r#"{"id":111111111,"name":"item","ads":{"id":""},"__typename":"ProductCarouselV2"},"#;
    let ad = r#"{"id":222222222,"name":"ad","ads":{"id":"77"},"__typename":"ProductCarouselV2"},"#;
    let mut before = String::from("[");
    let mut after = String::from("[");
    for n in 0..organic {
        if n == ad_at {
            before.push_str(ad);
        }
        before.push_str(organic_item);
        after.push_str(organic_item);
    }
    before.push(']');
    after.push(']');
    (before, after)
}

#[test]
fn a_big_body_with_one_real_match_is_still_cleaned() {
    let spec = ReplaceSpec::parse(
        r#"/\{"id":\d{9,11}(?:(?!"ads":\{"id":"").)+?"ads":\{"id":"\d+".+?"__typename":"ProductCarouselV2"\},?//g"#,
    )
    .unwrap();
    // More than three windows of organic items, the ad at the start, in the middle, at the end,
    // and straddling the first window boundary.
    let items = 4 * WINDOW / 70;
    let per = 85usize;
    for ad_at in [0, items / 2, items - 1, WINDOW / per] {
        let (before, after) = tokopedia_body(items, ad_at);
        assert!(before.len() > 3 * WINDOW, "{}", before.len());
        let t = Instant::now();
        let out = crate::replace::apply_replace(before.as_bytes(), &spec);
        assert_eq!(
            out.as_ref(),
            after.as_bytes(),
            "ad at item {ad_at}: the ad is removed and nothing else"
        );
        eprintln!(
            "window {ad_at}: {:?} for {} bytes",
            t.elapsed(),
            before.len()
        );
    }
    // No ad: untouched, and not given up.
    let (_, clean) = tokopedia_body(items, usize::MAX);
    let out = crate::replace::apply_replace(clean.as_bytes(), &spec);
    assert!(matches!(out, Cow::Borrowed(_)));
}

#[test]
fn replace_without_g_replaces_the_first_match_only() {
    let s = ReplaceSpec::parse("/(?<=a)b/X/").unwrap();
    assert_eq!(
        crate::replace::apply_replace(b"ab ab ab", &s).as_ref(),
        b"aX ab ab"
    );
    let s = ReplaceSpec::parse("/(?<=a)b/X/g").unwrap();
    assert_eq!(
        crate::replace::apply_replace(b"ab ab ab", &s).as_ref(),
        b"aX aX aX"
    );
}

#[test]
fn lru_evicts_the_least_recently_used_and_stays_under_the_cap() {
    let v = |n: u32| -> Arc<dyn Any + Send + Sync> { Arc::new(n) };
    let mut l = Lru::default();
    l.insert(1, v(1), 40, 100);
    l.insert(2, v(2), 40, 100);
    assert!(l.get(1).is_some()); // 1 is now the most recent
    l.insert(3, v(3), 40, 100); // 120 > 100: evicts 2
    assert!(l.get(2).is_none() && l.get(1).is_some() && l.get(3).is_some());
    assert_eq!(l.used, 80);
    // An entry bigger than the cap still goes in (alone).
    l.insert(4, v(4), 500, 100);
    assert_eq!((l.entries.len(), l.used), (1, 500));
    l.remove(4);
    assert_eq!((l.entries.len(), l.used), (0, 0));
}

#[test]
fn a_big_pattern_is_validated_then_compiled_on_first_use_once() {
    let src = r"https:\/\/x\.example\/[a-z]{3}.{500,2000}end";
    let re = rx(src);
    assert!(re.is_gated() && !re.is_fallback() && re.is_lazy());
    assert_eq!(re.compiles(), 0, "nothing compiled until it is asked");
    let url = format!("https://x.example/abc{}end", "z".repeat(600));
    // Cheap checks do not compile: too short, and the trait-level `may_match`.
    assert!(!re.is_match("https://x.example/abcend"));
    assert!(re.may_match(&url));
    assert_eq!(re.compiles(), 0);
    // Eight threads hit the cold pattern together: one compile.
    let re = Arc::new(re);
    let hs: Vec<_> = (0..8)
        .map(|_| {
            let (re, url) = (re.clone(), url.clone());
            std::thread::spawn(move || re.is_match(&url))
        })
        .collect();
    assert!(hs.into_iter().all(|h| h.join().unwrap()));
    assert_eq!(re.compiles(), 1);
    assert!(re.is_match(&url));
    assert_eq!(re.compiles(), 1, "cached");
    // Dropping the pattern frees its cache entry.
    let before = cache_stats().1;
    drop(re);
    assert!(cache_stats().1 < before);
}

#[test]
fn the_tail_of_a_lazy_cache_is_evicted_and_recompiled_on_demand() {
    set_cache_cap(1);
    let a = rx(r"https:\/\/a\.example\/[a-z]{3}.{500,2000}end");
    let b = rx(r"https:\/\/b\.example\/[a-z]{3}.{500,2000}end");
    let u = |h: &str| format!("https://{h}.example/abc{}end", "z".repeat(600));
    assert!(a.is_match(&u("a")));
    assert!(b.is_match(&u("b")));
    assert_eq!(
        cache_stats().0,
        1,
        "cap below one entry keeps only the newest"
    );
    assert!(a.is_match(&u("a")), "still correct after eviction");
    assert_eq!((a.compiles(), b.compiles()), (2, 1));
    set_cache_cap(24 << 20);
}

// ---- every loop spends the shared allowance: engine runs are bounded by it, not by the input ----

#[test]
fn url_sites_have_a_lower_step_limit_than_body_sites() {
    // The smallest exponential input that gives up, for each limit: the body limit is 10x the
    // URL one, so it holds out for longer inputs.
    let first_trip = |f: JsFlags| {
        let re = JsRegex::new(r"^(a|a)+\1b", f).unwrap();
        (4..40)
            .find(|n| {
                let s = format!("{}cb", "a".repeat(*n));
                re.try_match(&s, &mut Budget::new()).is_none()
            })
            .unwrap()
    };
    let (url, body) = (first_trip(flags()), first_trip(flags().body()));
    assert!(url < body, "URL sites trip earlier: {url} vs {body}");
    assert_eq!(flags().steps, SHORT_STEPS);
    assert_eq!(flags().body().steps, FALLBACK_STEPS);
}

#[test]
fn hls_segments_stop_spending_when_the_allowance_is_gone() {
    let h = crate::hls::HlsPrune::parse(r"/^(a|a)+\1b/").unwrap();
    let mut pl = String::from("#EXTM3U\n");
    for _ in 0..200 {
        pl.push_str(&format!("{}cb\n", "a".repeat(18)));
    }
    let mut b = Budget::limited(3);
    let out = crate::hls::apply_hls_with(pl.as_bytes(), &[&h], &mut b);
    assert!(matches!(out, Cow::Borrowed(_)), "nothing removed");
    assert!(b.exhausted());
    assert_eq!(h.engine_runs(), 3, "200 segments, 3 attempts");
}

#[test]
fn html_text_checks_stop_spending_when_the_allowance_is_gone() {
    let r = crate::parse::re_from(r"/^(a|a)+\1b/").unwrap();
    let mut b = Budget::limited(2);
    let hot = format!("{}cb", "a".repeat(18));
    for _ in 0..100 {
        assert!(!r.try_match(&hot, &mut b).unwrap_or(false));
    }
    assert_eq!(r.engine_runs(), 2);
}

#[test]
fn removeparam_cookie_and_header_loops_share_the_allowance() {
    // A benign input: every parameter would be a full engine run.
    let rp = crate::removeparam::RemoveParam::parse(r"/^(a|a)+\1b/").unwrap();
    let q: Vec<String> = (0..40).map(|_| "aaab".to_string()).collect();
    let url = format!("https://x.test/p?{}", q.join("&"));
    let mut b = Budget::limited(5);
    assert_eq!(crate::removeparam::apply_with(&url, &[&rp], &mut b), None);
    assert!(
        b.exhausted(),
        "gave up at the 6th parameter: the rule is absent"
    );
    // With room, the same rule removes every parameter.
    let mut b = Budget::new();
    assert_eq!(
        crate::removeparam::apply_with(&url, &[&rp], &mut b).as_deref(),
        Some("https://x.test/p")
    );
    // Cookies.
    let c = crate::CookieSpec::parse(r"/^(a|a)+\1b/").unwrap();
    let header: Vec<String> = (0..40).map(|_| "aaab=1".to_string()).collect();
    let mut b = Budget::limited(4);
    let _ = crate::filter_request_cookie_with(&header.join("; "), &[&c], &mut b);
    assert!(b.exhausted());
    // Headers: many values of one header.
    let h = crate::HeaderMatch::parse(r"x-h:/^(a|a)+\1b/").unwrap();
    let vals: Vec<(&str, &str)> = (0..40).map(|_| ("x-h", "aaab")).collect();
    let mut b = Budget::limited(4);
    assert!(
        !h.matches_with(&vals, &mut b),
        "gave up: the condition does not hold"
    );
    assert!(b.exhausted());
}

// ---- lazy backtracking patterns use their front before and after they compile ----

/// `{35,2000}` on a one-segment URL with a look-ahead: tier 3, compiles to the 1 MiB rung (lazy),
/// and its start gate (a 2,000-state automaton) only exists because the front opens the bound.
const BIG_URL: &str = r"^https:\/\/[a-z-]{5,13}\.[a-z]{2,7}\/[a-z0-9]{1,20}\?[A-Za-z0-9]{15,26}=(?=.*[A-Z])[A-Za-z0-9%]{35,2000}$";

fn big_url() -> JsRegex {
    let re = JsRegex::new(BIG_URL, JsFlags::new(1 << 20).icase(false)).unwrap();
    assert!(re.is_lazy() && re.is_fallback(), "fixture is lazy tier 3");
    re
}

const BIG_HIT: &str =
    "https://abcdef.com/abc?abcdefghijklmnop=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaB";
/// Long enough and `https` (so it passes the length and literal checks), but a host with a
/// digit and two path segments: the start gate dies at byte 13.
fn big_miss() -> String {
    format!(
        "https://beacon3.example.net/v2/collect?id1={}&t=1",
        "aB3xY9".repeat(14)
    )
}

#[test]
fn a_lazy_pattern_is_ruled_out_by_its_front_without_compiling() {
    let re = big_url();
    let miss = big_miss();
    assert!(re
        .0
        .gated()
        .unwrap()
        .front()
        .is_some_and(|f| f.gate.is_some()));
    assert!(!re.may_match(&miss), "the resident gate answers");
    assert!(!re.is_match(&miss));
    assert_eq!(re.try_match(&miss, &mut Budget::new()), Some(false));
    assert_eq!(
        re.try_match_prefiltered(&miss, &mut Budget::new()),
        Some(false)
    );
    assert_eq!(re.compiles(), 0, "ruled out without a compile");
    assert_eq!(cache_stats().0, 0);
    // A URL the gate accepts compiles and matches.
    assert!(re.may_match(BIG_HIT));
    assert_eq!(re.try_match(BIG_HIT, &mut Budget::new()), Some(true));
    assert_eq!(re.compiles(), 1);
}

#[test]
fn a_compiled_lazy_pattern_still_skips_the_backtracker_on_what_its_front_rules_out() {
    let re = big_url();
    assert_eq!(re.try_match(BIG_HIT, &mut Budget::new()), Some(true));
    assert_eq!(re.engine_runs(), 1);
    // The index asks `may_match`, then `try_match_prefiltered`: neither reaches the engine.
    let miss = big_miss();
    assert!(!re.may_match(&miss));
    assert_eq!(
        re.try_match_prefiltered(&miss, &mut Budget::new()),
        Some(false)
    );
    assert_eq!(re.try_match(&miss, &mut Budget::new()), Some(false));
    assert_eq!(
        re.engine_runs(),
        1,
        "the backtracker did not run for a gated-out URL"
    );
    // Even a caller that skipped `may_match` hits the front, not the engine.
    assert_eq!(
        re.try_match_prefiltered(&miss, &mut Budget::new()),
        Some(false)
    );
    assert_eq!(re.engine_runs(), 1);
}

#[test]
fn a_front_is_a_superset_that_keeps_a_big_repeat_small() {
    assert_eq!(
        cap_repeats("^a{2,5}[a-z]{64}$"),
        None,
        "small bounds untouched"
    );
    let c = cap_repeats("^a[b-d]{35,2000}$").unwrap();
    let wide = regex::Regex::new(&c).unwrap();
    for n in [35usize, 36, 2000, 5000] {
        assert!(wide.is_match(&format!("a{}", "c".repeat(n))), "{n}");
    }
    assert!(!wide.is_match(&format!("a{}", "c".repeat(34))));
    assert!(!wide.is_match("ax"));
    // `{lo,}` is "lo or more": the front accepts 5,000 where the pattern stops at 2,000.
    let g = Gate::build(&c).unwrap();
    assert!(
        g.dfa.memory_usage() < GATE_BYTES,
        "{}",
        g.dfa.memory_usage()
    );
    assert!(
        Gate::build("^a[b-d]{35,2000}$").is_none(),
        "uncapped it is too big for a gate"
    );
}

#[test]
fn a_compile_that_uses_up_the_allowance_leaves_the_rule_absent_for_that_request_only() {
    let re = big_url();
    // Nothing left: not even a compile.
    let mut spent = Budget::default();
    while spent.charge() {}
    assert_eq!(re.try_match(BIG_HIT, &mut spent), None);
    assert_eq!(re.compiles(), 0, "no allowance, no compile");
    // A sliver left: the compile (many times longer) uses it up. This request gets "given up"...
    let mut b = Budget::with_left(Duration::from_micros(1));
    assert_eq!(re.try_match(BIG_HIT, &mut b), None);
    assert!(b.exhausted());
    assert_eq!(re.compiles(), 1);
    // ... and the pattern stays cached for the next one, which pays nothing.
    assert_eq!(cache_stats().0, 1);
    assert_eq!(re.try_match(BIG_HIT, &mut Budget::new()), Some(true));
    assert_eq!(re.compiles(), 1, "not compiled again");
}

#[test]
fn a_cached_lazy_pattern_needs_no_allowance() {
    let re = big_url();
    assert_eq!(re.try_match(BIG_HIT, &mut Budget::new()), Some(true));
    let mut spent = Budget::default();
    while spent.charge() {}
    // The engine is resident: the front says yes, then the (refused) engine run is the only thing
    // an empty budget stops.
    assert_eq!(re.try_match(&big_miss(), &mut spent), Some(false));
}

#[test]
fn the_cache_accounts_the_lazy_dfa_caches_of_the_threads() {
    let re = big_url();
    assert_eq!(re.try_match(BIG_HIT, &mut Budget::new()), Some(true));
    let (n, used) = cache_stats();
    assert_eq!(n, 1);
    let rung = 1 << 20;
    let l = match &re.0.gated().unwrap().slot {
        Slot::Lazy(l) => l.clone(),
        Slot::Ready(_) => unreachable!(),
    };
    assert!(
        l.caches >= TIER2_DFA,
        "at least one thread's cache: {}",
        l.caches
    );
    assert_eq!(used, l.cost + l.caches);
    assert!(used > rung, "{used}");
}

#[test]
fn a_big_body_raises_the_attempt_allowance_like_the_time_allowance() {
    // Many small elements add up: 1 MiB of them buys one more allowance, not unlimited.
    let mut b = Budget::new();
    for _ in 0..1024 {
        b.allow_bytes(1024);
    }
    for k in 0..2 * MAX_FALLBACK_ATTEMPTS {
        assert!(b.charge(), "attempt {k}");
    }
    assert!(!b.charge());
    // Without a body the plain cap holds, and so it does under a MiB.
    let mut b = Budget::new();
    b.allow_bytes(1000);
    for _ in 0..MAX_FALLBACK_ATTEMPTS {
        assert!(b.charge());
    }
    assert!(!b.charge());
}
