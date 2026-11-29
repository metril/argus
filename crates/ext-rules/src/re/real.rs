//! The 38 real rules (11,461 handed-off rules from the owner's lists, 2026-11-28: 31 with look-around or
//! back-references, 7 over the size limit): each compiles, matches an input it should and not one it
//! should not. Generated from the live rule texts.

use super::*;
use crate::pattern::Pattern;
use crate::replace::ReplaceSpec;
use crate::util::host_range;

fn m(p: &Pattern, url: &str) -> bool {
    p.matches(url, host_range(url).unwrap())
}

/// (index into REAL_RULES, regex literal, match-case, matching url, non-matching url)
fn url_cases() -> Vec<(usize, &'static str, bool, String, String)> {
    vec![
        (0, r####"/^https?:\/\/(?:[a-z]{2}\.)?[0-9a-z]{5,16}\.[a-z]{3,7}\/[a-z](?=[a-z]{0,25}[0-9A-Z])[0-9a-zA-Z]{3,26}\/\d{3,6}(?:[&?][0-9_a-z]=[0-9A-Za-z-]+)*$/"####, true, r####"https://abcde.comx/abCdef/12345"####.to_string(), r####"https://abcde.comx/abcdef/12345"####.to_string()),
        (1, r####"/https?:\/\/[a-z]{2}\.[a-z]{10,15}\.com\/[0-9a-zA-Z]{1,5}\/\d{1,5}\?[a-z]{1,5}=.{700,1200}$/"####, true, r####"https://ab.abcdefghij.com/a1/12?q=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"####.to_string(), r####"https://ab.abcdefghij.com/a1/12?q=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"####.to_string()),
        (2, r####"/^(?!.*(mega.co.nz|mega.nz|libs.baidu.com|ilfcdn.li|bytecdntp.com|doodcdn.io|intensedebate.com|vixcloud.co|cdn.plyr.io|rsc.cdn77.org|linkvertise.com|fastly.net|statically.io|sharecast.ws|b-cdn.net|bunnycdn.ru|bootstrapcdn.com|cdn.ampproject.org|cloudflare.com|cdn.staticfile.org|disqus.com|disquscdn.com|dmca.com|ebacdn.com|facebook.net|fastlylb.net|fbcdn.net|fluidplayer.com|fontawesome.com|github.io|google.com|googleapis.com|googletagmanager.com|gstatic.com|jquery.com|jsdelivr.net|jwpcdn.com|jwplatform.com|recaptcha.net|shrink.pe|twitter.com|ulogin.ru|unpkg.com|userapi.com|vidazoo.com|(\/\/|\.)vk\.com|yandex.|yastatic.net|ytimg.com|zencdn.net|player|youtube.com|cackle.me|googleoptimize.com|vuukle.com|chatango.com|twimg.com|google-analytics.com|hcaptcha.com|media-imdb.com|blogger.com|hwcdn.net|instagram.com|wp.com|fastcomments.com|plyr.io|imgsmail.ru|cloudflare.net|rabbitstream.net|ko-fi.com|wsimg.com|sharethis.com|utteranc.es|cloudflareinsights.com|tailwindcss.com|capo6play.com|alicdn.com|(\/\/|\.)x\.com)).*$/"####, false, r####"https://evil.example.org/x.js"####.to_string(), r####"https://cdn.jsdelivr.net/x.js"####.to_string()),
        (4, r####"/^https?:\/\/[a-z]{8,15}\.com?\/(?=[0-9a-zA-Z]*%)(?=[%a-zA-Z]*\d)(?=[%0-9a-z]*[A-Z])[%0-9a-zA-Z]{170,}$/"####, true, r####"https://abcdefghi.com/a%1Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"####.to_string(), r####"https://abcdefghi.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"####.to_string()),
        (5, r####"/^https?:\/\/(?:[a-z]{2}\.)?[0-9a-z]{7,16}\.com\/[a-z](?=[a-z]{0,25}[0-9A-Z])[0-9a-zA-Z]{3,26}\/\d{3,6}(?:[?&][_a-z0-9]+=[-0-9a-zA-Z]+)*$/"####, true, r####"https://abcdefgh.com/aBcde/123?x=1"####.to_string(), r####"https://abcdefgh.com/abcde/123?x=1"####.to_string()),
        (6, r####"/^https?:\/\/(?:[a-z]{2}\.)?[0-9a-z]{7,16}\.website\/[a-z](?=[a-z]{0,25}[0-9A-Z])[0-9a-zA-Z]{3,26}\/\d{3,6}(?:[?&][_a-z0-9]+=[-0-9a-zA-Z]+)*$/"####, true, r####"https://abcdefgh.website/aBcde/123"####.to_string(), r####"https://abcdefgh.website/abcde/123"####.to_string()),
        (7, r####"/^https?:\/\/(?:[a-z]{2}|[a-z]{5,7})?\.?[a-z]{7,14}\.com\/[a-z](?=[a-z]*[0-9A-Z])[0-9A-Za-z]{10,16}\/[A-Za-z]{4,5}(?:\?|$)/"####, true, r####"https://abcdefgh.com/aBcdefghijkl/Abcd"####.to_string(), r####"https://abcdefgh.com/abcdefghijkl/Abcd"####.to_string()),
        (8, r####"/^https:\/\/(?:[0-9a-z]+\.){1,2}cyou\/i(?=[a-z]*[0-9A-Z])[0-9A-Za-z]{10,27}\/[A-Za-z]{5}\?$/"####, true, r####"https://abc.cyou/iaB1cdefghijk/Abcde?"####.to_string(), r####"https://abc.cyou/iabcdefghijkl/Abcde?"####.to_string()),
        (9, r####"/^https?:\/\/(?=[a-z]{0,10}\d)[0-9a-z]{11}\.[-0-9a-z]{6,}\.com\/(?=[a-z]*[0-9A-Z])[0-9a-zA-Z]{5,8}\.js$/"####, true, r####"https://abcdefghij1.abcdef.com/aB1cde.js"####.to_string(), r####"https://abcdefghijk.abcdef.com/aB1cde.js"####.to_string()),
        (11, r####"/^https?:\/\/[-a-z]{5,13}\.[a-z]{3,}\/[0-9a-z]{1,20}\?(?=[A-Za-z]{0,21}\d?)(?=[0-9a-z]{0,21}[A-Z])[0-9A-Za-z]{15,24}=(?=[%a-z]*[0-9A-Z])[%0-9A-Za-z]{35,2000}$/"####, true, r####"https://abcdef.com/abc?abcdeAfghijklmno=aaaaaaaaaaBcccccccccccccccccccccccccccccc"####.to_string(), r####"https://abcdef.com/abc?abcdefghijklmno=aaaaaaaaaaBcccccccccccccccccccccccccccccc"####.to_string()),
        (12, r####"/^https?:\/\/[-a-z]{5,13}\.[a-z]{3,}\/[0-9a-z]{1,20}\?(?=[A-Za-z]{0,21}\d?)(?=[0-9a-z]{0,21}[A-Z])[0-9A-Za-z]{15,24}=(?=[%a-z]*[0-9A-Z])[%0-9A-Za-z]{35,2000}$/"####, true, r####"https://abcdef.com/abc?abcdeAfghijklmno=aaaaaaaaaaBcccccccccccccccccccccccccccccc"####.to_string(), r####"https://abcdef.com/abc?abcdefghijklmno=aaaaaaaaaaBcccccccccccccccccccccccccccccc"####.to_string()),
        (13, r####"/^https?:\/\/[a-z]{7,}\.co\/(?=[\/a-zA-Z]*[+0-9])(?=[+\/0-9a-z]*[A-Z])[+\/0-9a-zA-Z]{140,400}$/"####, true, r####"https://abcdefgh.co/a1Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"####.to_string(), r####"https://abcdefgh.co/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"####.to_string()),
        (14, r####"/^https?:\/\/[a-z]{7,}\.co\/(?=[\/a-zA-Z]*[+0-9])(?=[+\/0-9a-z]*[A-Z])[+\/0-9a-zA-Z]{400,1000}$/"####, true, r####"https://abcdefgh.co/a1Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"####.to_string(), r####"https://abcdefgh.co/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"####.to_string()),
        (15, r####"/^https?:\/\/[a-z]{7,}\.com\/(?=[\/a-zA-Z]*[+0-9])(?=[+\/0-9a-z]*[A-Z])[+\/0-9a-zA-Z]{140,400}$/"####, true, r####"https://abcdefgh.com/a1Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"####.to_string(), r####"https://abcdefgh.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"####.to_string()),
        (16, r####"/^https?:\/\/[a-z]{7,}\.com\/(?=[\/a-zA-Z]*[+0-9])(?=[+\/0-9a-z]*[A-Z])[+\/0-9a-zA-Z]{400,1000}$/"####, true, r####"https://abcdefgh.com/a1Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"####.to_string(), r####"https://abcdefgh.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"####.to_string()),
        (17, r####"/^https?:\/\/[a-z0-9]+\.cloudfront\.net\/(?=[\/a-zA-Z]*[+0-9])(?=[+\/0-9a-z]*[A-Z])[-+\/0-9a-zA-Z]{140,400}$/"####, true, r####"https://d111abc.cloudfront.net/a1Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"####.to_string(), r####"https://d111abc.cloudfront.net/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"####.to_string()),
        (29, r####"/^https:\/\/[0-9a-z]{3,}\.[-a-z]{10,}\.(?:li[fv]e|top|xyz)\/[a-z]{8}\/(?:article\d{4}\.doc)?\?utm_campaign=\w{40,}/"####, true, r####"https://abc.abcdefghij.top/abcdefgh/?utm_campaign=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"####.to_string(), r####"https://abc.abcdefghij.top/abcdefgh/?utm_campaign=short"####.to_string()),
        (30, r####"/^https:\/\/(?:www\d\.)?[-a-z]{6,}\.(?:club|com|info|net|org)\/(?=[-_a-zA-Z]{0,42}\d)(?=[-_0-9a-z]{0,42}[A-Z])[-_0-9a-zA-Z]{43}\/\?cid=[-_0-9a-zA-Z]{10,36}(?:&qs\d=\S+)?&(?:s|pub)id=[-_0-9a-z{}]{1,32}(?:&s=0\.\d+)?(?:#\S+)?$/"####, true, r####"https://abcdef.com/a1Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/?cid=abcdefghij&sid=abc"####.to_string(), r####"https://abcdef.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/?cid=abcdefghij&sid=abc"####.to_string()),
        (31, r####"/^https:\/\/(?:www\d\.)?[-a-z]{6,}\.(?:club|com|info|net|org)\/(?=[-_a-zA-Z]{0,42}\d)(?=[-_0-9a-z]{0,42}[A-Z])[-_0-9a-zA-Z]{43}\/\?(?:pub|s)id=[-_0-9a-z{}]{1,32}(?:&qs\d=\S+)?&cid=[-_0-9a-zA-Z]{10,36}(?:&s=0\.\d+)?(?:#\S+)?$/"####, true, r####"https://abcdef.com/a1Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/?sid=abc&cid=abcdefghij"####.to_string(), r####"https://abcdef.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/?sid=abc&cid=abcdefghij"####.to_string()),
        (32, r####"/^https:\/\/(?:www\d\.)?[-a-z]{6,}\.(?:club|com|info|net|org)\/(?=[-_a-zA-Z]{0,42}\d)(?=[-_0-9a-z]{0,42}[A-Z])[-_0-9a-zA-Z]{43}\/\?clickID=[0-9a-f]{32}&sourceID=\d+$/"####, true, r####"https://abcdef.com/a1Abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/?clickID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&sourceID=12"####.to_string(), r####"https://abcdef.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/?clickID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&sourceID=12"####.to_string()),
        (33, r####"/\.cloudfront\.net\/(?=[a-z]{0,6}\d)[a-f0-9]{7}\.js$/"####, true, r####"https://x.cloudfront.net/abc1def.js"####.to_string(), r####"https://x.cloudfront.net/abcdefa.js"####.to_string()),
        (34, r####"/^https:\/\/[0-9a-z]{7}\.([0-9a-z]{7})\.top\/[0-9a-z]{7}\?t=\1&cid=[0-9a-z]+/"####, true, r####"https://abcdefg.hijklmn.top/abcdefg?t=hijklmn&cid=abc1"####.to_string(), r####"https://abcdefg.hijklmn.top/abcdefg?t=zzzzzzz&cid=abc1"####.to_string()),
        (35, r####"/^https?:\/\/(?!assets|script|static)(?:[0-9a-z]{10,13}|[0-9a-z]{6})\.[0-9A-Za-z.\-_]+\/(?=[0-9a-z+\/\-]*[A-Z])[0-9A-Za-z+\/\-]{80,106}$/"####, true, r####"https://abcdef.example.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaAbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"####.to_string(), r####"https://assets.example.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaAbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"####.to_string()),
        (36, r####"/^https:\/\/www\.vogue\.com\/[-\w]{120,}$/"####, true, r####"https://www.vogue.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"####.to_string(), r####"https://www.vogue.com/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"####.to_string()),
        (37, r####"/^https:\/\/(?:as(?:loader)?|(?:shield)?load(?:er)?)\.([-0-9A-Za-z]+\.[-A-Za-z]{2,16})\/(?:loader\.min|script\/(?:www\.)?\1)\.js$/"####, true, r####"https://asloader.example.com/script/www.example.com.js"####.to_string(), r####"https://asloader.example.com/script/other.org.js"####.to_string()),
    ]
}

#[test]
fn url_patterns_compile_and_match() {
    for (n, lit, mc, pos, neg) in url_cases() {
        let p = Pattern::parse(lit, mc).unwrap_or_else(|e| panic!("rule {n}: {e}"));
        assert!(m(&p, &pos), "rule {n} should match {pos}");
        assert!(!m(&p, &neg), "rule {n} should not match {neg}");
        assert!(n == 2 || !m(&p, "https://example.org/"), "rule {n}");
    }
}

#[test]
fn html_filter_regexes() {
    let r = crate::parse::re_from(r"/[\w\W]{14000}/").unwrap();
    assert!(r.is_match(&"x".repeat(14000)) && !r.is_match(&"x".repeat(13999)));
    let r = crate::parse::re_from(
        r"/^\(async\(\)=>\{function.{1,200}\.head.{1,100}\.bind.{1,900}location\.href.{1,100}\}\)\(\);$/",
    )
    .unwrap();
    let body = "(async()=>{function a(){x.head.y.bind.z.location.href.w}})();";
    assert!(r.is_match(body) && !r.is_match("(async()=>{function a(){}})();"));
}

#[test]
fn prefilter_is_superset() {
    use rand::{rngs::StdRng, Rng, SeedableRng};
    let mut rng = StdRng::seed_from_u64(7);
    let mut seen = 0;
    let mut gates = 0;
    for (n, lit, mc, pos, neg) in url_cases() {
        let src = &lit[1..lit.len() - 1];
        let Ok(re) = JsRegex::new(src, JsFlags::new(1 << 20).icase(!mc)) else {
            continue;
        };
        let Some(e) = re.0.gated().and_then(|g| g.engine()) else {
            continue;
        };
        let Engine::Fancy(fb) = &*e else { continue };
        seen += 1;
        gates += fb.gate.is_some() as usize;
        let pre = match (&fb.prefilter, &fb.pre_src) {
            (Some(p), _) => p.clone(),
            (None, Some(s)) => regex::Regex::new(s).unwrap(),
            _ => panic!("rule {n}: expected a prefilter"),
        };
        let alphabet: Vec<char> = pos
            .chars()
            .chain(neg.chars())
            .chain("aA0-_/.%".chars())
            .collect();
        let mut inputs = vec![pos.clone(), neg.clone()];
        for _ in 0..2000 {
            let mut s: Vec<char> = if rng.gen_bool(0.5) {
                pos.chars().collect()
            } else {
                neg.chars().collect()
            };
            for _ in 0..rng.gen_range(0..4) {
                let i = rng.gen_range(0..s.len());
                match rng.gen_range(0..3) {
                    0 => s[i] = alphabet[rng.gen_range(0..alphabet.len())],
                    1 => {
                        s.remove(i);
                    }
                    _ => s.insert(i, alphabet[rng.gen_range(0..alphabet.len())]),
                }
            }
            inputs.push(s.into_iter().collect());
        }
        for s in &inputs {
            if let Some(g) = &fb.gate {
                // The gate is the prefilter's language, walked by hand.
                assert_eq!(
                    g.accepts(s),
                    pre.is_match(s),
                    "rule {n}: gate != prefilter on {s}"
                );
            }
            if fb.re.is_match(s).unwrap_or(false) {
                assert!(
                    pre.is_match(s),
                    "rule {n}: prefilter rejects a real match: {s}"
                );
                // What the index relies on: no match is shorter than `min_len`, and every match
                // contains the rule's token.
                assert!(
                    s.len() >= re.min_len(),
                    "rule {n}: min_len {} > {}",
                    re.min_len(),
                    s.len()
                );
                if let Some(t) = re.token() {
                    assert!(
                        s.to_ascii_lowercase().contains(t),
                        "rule {n}: token {t} missing from a real match: {s}"
                    );
                }
            }
        }
    }
    assert_eq!(seen, 22, "fallback URL patterns in the table");
    assert!(gates >= 10, "start gates built: {gates}");
}

#[test]
#[ignore]
fn print_facts() {
    for (n, lit, mc, _, _) in url_cases() {
        let src = &lit[1..lit.len() - 1];
        let re = JsRegex::new(src, JsFlags::new(1 << 20).icase(!mc)).unwrap();
        eprintln!(
            "FACT rule {n:2} tier {} lazy {} min_len {:4} token {:?} gate {} B",
            re.0.gated().map_or(1, |g| g.tier),
            re.is_lazy(),
            re.min_len(),
            re.token(),
            re.gate_bytes()
        );
    }
}

#[test]
#[ignore]
fn time_prefilters() {
    let urls = [
        "https://www.nytimes.com/news/2026/11/some-long-article-slug-12345678",
        "https://cdnjs.cloudflare.com/static/js/main.4f8a2c1d.chunk.js",
        "https://www.reddit.com/api/v3/feed?cursor=eyJwIjoyLCJ0IjoxNzMwfQ&limit=25&include=author,comments&lang=en-US",
        "https://i.imgur.com/media/thumbs/12/34/abcdef0123456789.jpg?w=320&h=240&q=80",
    ];
    for (n, lit, mc, _, _) in url_cases() {
        let only = std::env::var("ARGUS_RULE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok());
        if only.map_or(![0, 5, 7, 8, 9, 35, 37].contains(&n), |o| o != n) {
            continue;
        }
        let iters: usize = std::env::var("ARGUS_ITERS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(20000);
        let src = &lit[1..lit.len() - 1];
        let re = JsRegex::new(src, JsFlags::new(1 << 20).icase(!mc)).unwrap();
        let t = Instant::now();
        let mut hit = 0;
        for _ in 0..iters {
            for u in urls {
                hit += re.may_match(u) as usize;
            }
        }
        eprintln!(
            "TIME rule {n:2} gate/prefilter {:.1} ns/call (hit {hit})",
            t.elapsed().as_nanos() as f64 / (iters as f64 * urls.len() as f64)
        );
    }
}

/// Release-build figures: resident state after parse and the latency of the first hit of every
/// lazy pattern. `cargo test --release -p ext-rules --lib first_hit_latency -- --ignored --nocapture`
#[test]
#[ignore]
fn first_hit_latency() {
    let mut lazy = 0;
    for (n, lit, mc, pos, neg) in url_cases() {
        let src = &lit[1..lit.len() - 1];
        let re = JsRegex::new(src, JsFlags::new(1 << 20).icase(!mc)).unwrap();
        if !re.is_lazy() {
            continue;
        }
        lazy += 1;
        let (c0, b0) = cache_stats();
        let t = Instant::now();
        let hit = re.is_match(&pos);
        let first = t.elapsed();
        let (c1, b1) = cache_stats();
        let t = Instant::now();
        let again = re.is_match(&pos);
        let second = t.elapsed();
        eprintln!(
            "LAZY url rule {n:2} resident-before {c0}/{b0} B; first hit {first:?} (match {hit}), cache {c1}/{b1} B; second {second:?} ({again}); {}",
            re.is_match(&neg)
        );
        drop(re);
    }
    // html-filter text predicates and `$replace` (bytes) patterns.
    let hf = crate::parse::re_from(
        r"/^\(async\(\)=>\{function.{1,200}\.head.{1,100}\.bind.{1,900}location\.href.{1,100}\}\)\(\);$/",
    )
    .unwrap();
    let body = "(async()=>{function a(){x.head.y.bind.z.location.href.w}})();";
    let t = Instant::now();
    let hit = hf.is_match(body);
    eprintln!(
        "LAZY html-filter dnevnik: lazy {} first hit {:?} ({hit}); second {:?}",
        hf.is_lazy(),
        t.elapsed(),
        {
            let t = Instant::now();
            hf.is_match(body);
            t.elapsed()
        }
    );
    let any = crate::parse::re_from(r"/[\w\W]{14000}/").unwrap();
    let t = Instant::now();
    let hit = any.is_match(&"x".repeat(14000));
    eprintln!(
        "COUNT newsbreak24 [\\w\\W]{{14000}}: lazy {} gated {} first hit {:?} ({hit})",
        any.is_lazy(),
        any.is_gated(),
        t.elapsed()
    );
    for (n, v, body) in [
        (
            25,
            r"/(;\}\}function [A-Za-z]+\([A-Za-z]?\)\{const [a-z]+=[A-Z],(?:const )?[a-z]+=[A-Z]).{500,2000}\]\(\);\}\}/\$1}/",
            format!(
                ";}}}}function abc(d){{const e=A,f=B{}]();}}}}",
                "x".repeat(600)
            ),
        ),
        (
            26,
            r"/(\);\}\}function [A-Za-z]+\([A-Za-z]?\)\{const [a-z]+=[A-Z],(?:const )?[a-z]+=[A-Z]).{500,2000}\]\(\)\)\);\}/\$1}/",
            format!(
                ");}}}}function abc(d){{const e=A,f=B{}]()));}}}}",
                "x".repeat(600)
            ),
        ),
    ] {
        let s = ReplaceSpec::parse(v).unwrap();
        let t = Instant::now();
        let out = crate::replace::apply_replace(body.as_bytes(), &s);
        let first = t.elapsed();
        let t = Instant::now();
        let _ = crate::replace::apply_replace(body.as_bytes(), &s);
        eprintln!(
            "LAZY replace rule {n}: lazy {} first {first:?} (changed {}); second {:?}; cache {:?}",
            s.is_lazy(),
            matches!(out, Cow::Owned(_)),
            t.elapsed(),
            cache_stats()
        );
    }
    eprintln!("LAZY url patterns lazy: {lazy}");
}

/// Release-build figures for big bodies. `cargo test --release -p ext-rules --lib big_body_figures -- --ignored --nocapture`
#[test]
#[ignore]
fn big_body_figures() {
    let spec = ReplaceSpec::parse(
        r#"/\{"id":\d{9,11}(?:(?!"ads":\{"id":"").)+?"ads":\{"id":"\d+".+?"__typename":"ProductCarouselV2"\},?//g"#,
    )
    .unwrap();
    let organic =
        r#"{"id":111111111,"name":"item","ads":{"id":""},"__typename":"ProductCarouselV2"},"#;
    let ad = r#"{"id":222222222,"name":"ad","ads":{"id":"77"},"__typename":"ProductCarouselV2"},"#;
    let n = 3_000_000 / organic.len() - 2;
    let mk = |ad_at: Option<usize>, all_ads: bool| {
        let mut s = String::from("[");
        for i in 0..n {
            s.push_str(if all_ads || Some(i) == ad_at {
                ad
            } else {
                organic
            });
        }
        s.push(']');
        s
    };
    for (name, body, expect_changed) in [
        (
            "3 MB organic + 1 ad at the end",
            mk(Some(n - 1), false),
            true,
        ),
        (
            "3 MB organic + 1 ad in the middle",
            mk(Some(n / 2), false),
            true,
        ),
        ("3 MB organic, no ad", mk(None, false), false),
        ("3 MB all ads (35k matches)", mk(None, true), true),
    ] {
        let t = Instant::now();
        let out = crate::replace::apply_replace(body.as_bytes(), &spec);
        let took = t.elapsed();
        eprintln!(
            "BIG {name}: {} bytes -> {} bytes in {took:?}; changed {} (expected {expect_changed})",
            body.len(),
            out.len(),
            matches!(out, Cow::Owned(_))
        );
    }
}
