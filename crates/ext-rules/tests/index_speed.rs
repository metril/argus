//! Per-request cost of the extended-rule index on real lists (ignored; public API only).
//!
//! Run (release, quiet machine): `ARGUS_LISTS_DIR=<dir of filter list files> cargo test --release
//! -p ext-rules --test index_speed -- --ignored --nocapture`. `ARGUS_BENCH_ROUNDS` (default 3)
//! sets the passes. Prints `RES <metric> <ns/request>` and `ALLOC <metric> <allocs> <bytes>` per
//! request; compare two builds by alternating their binaries. With `--features regex-stats` it
//! also prints `STAT <metric> per1000 ...`: how many times a gated regex's prefilter / plain /
//! backtracking engine (and, separately, its start gate) ran per 1,000 requests, and `STATRULES` per rule (by minimum length).
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Instant;

use ext_rules::{ExtIndex, RequestInfo, ResourceType, ResponseInfo};
use filter_engine::pipeline::{build_set, ListInput};

struct Counting;
static ON: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if ON.load(Relaxed) {
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(l.size() as u64, Relaxed);
        }
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if ON.load(Relaxed) {
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(n as u64, Relaxed);
        }
        System.realloc(p, l, n)
    }
}
#[global_allocator]
static G: Counting = Counting;

/// User-space hardware counters of this thread (Linux `perf_event_open`; silent where it is
/// refused): `PERF <set> cycles instructions branch-misses L1d-load-misses` per request.
#[cfg(target_os = "linux")]
mod hw {
    #[repr(C)]
    struct Attr {
        kind: u32,
        size: u32,
        config: u64,
        sample_period: u64,
        sample_type: u64,
        read_format: u64,
        flags: u64,
        wakeup: u32,
        bp_type: u32,
        bp_addr: u64,
    }
    extern "C" {
        fn syscall(n: i64, ...) -> i64;
        fn ioctl(fd: i32, req: u64, ...) -> i32;
        fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    }
    pub struct Counters(Vec<i32>);
    impl Counters {
        /// cycles, instructions, branch misses, L1d read misses
        pub fn open() -> Option<Self> {
            let mut fds = Vec::new();
            for (kind, config) in [(0u32, 0u64), (0, 1), (0, 5), (3, 1 << 16)] {
                let a = Attr {
                    kind,
                    size: std::mem::size_of::<Attr>() as u32,
                    config,
                    sample_period: 0,
                    sample_type: 0,
                    read_format: 0,
                    // disabled | exclude_kernel | exclude_hv
                    flags: 1 | 1 << 5 | 1 << 6,
                    wakeup: 0,
                    bp_type: 0,
                    bp_addr: 0,
                };
                let fd = unsafe { syscall(298, &a as *const Attr, 0i32, -1i32, -1i32, 0u64) };
                if fd < 0 {
                    return None;
                }
                fds.push(fd as i32);
            }
            Some(Self(fds))
        }
        pub fn start(&self) {
            for &fd in &self.0 {
                unsafe {
                    ioctl(fd, 0x2403, 0);
                    ioctl(fd, 0x2400, 0);
                }
            }
        }
        pub fn stop(&self) -> [u64; 4] {
            let mut out = [0u64; 4];
            for (i, &fd) in self.0.iter().enumerate() {
                unsafe {
                    ioctl(fd, 0x2401, 0);
                    let mut b = [0u8; 8];
                    read(fd, b.as_mut_ptr(), 8);
                    out[i] = u64::from_ne_bytes(b);
                }
            }
            out
        }
    }
}

struct Req {
    url: String,
    t: ResourceType,
    src: Option<String>,
}

fn corpus(hosts_from_rules: &[String]) -> Vec<Req> {
    let sites = [
        "www.nytimes.com",
        "www.bbc.com",
        "en.wikipedia.org",
        "www.reddit.com",
        "github.com",
        "stackoverflow.com",
        "www.amazon.com",
        "news.ycombinator.com",
        "www.cnn.com",
        "medium.com",
        "www.youtube.com",
        "docs.rs",
        "www.twitch.tv",
        "weather.com",
        "www.imdb.com",
    ];
    let cdns = [
        "cdnjs.cloudflare.com",
        "fonts.gstatic.com",
        "d1a2b3.cloudfront.net",
        "i.imgur.com",
        "pagead2.googlesyndication.com",
        "www.google-analytics.com",
        "connect.facebook.net",
        "ads.pubmatic.com",
        "cdn.taboola.com",
        "bat.bing.com",
        "script.hotjar.com",
    ];
    let paths: [(ResourceType, &str); 10] = [
        (
            ResourceType::Document,
            "/news/2026/11/some-long-article-slug-12345678",
        ),
        (ResourceType::Script, "/static/js/main.4f8a2c1d.chunk.js"),
        (ResourceType::Script, "/pagead/js/adsbygoogle.js"),
        (
            ResourceType::Image,
            "/media/thumbs/12/34/abcdef0123456789.jpg?w=320&h=240&q=80",
        ),
        (
            ResourceType::Xhr,
            "/api/v3/feed?cursor=eyJwIjoyLCJ0IjoxNzMwfQ&limit=25&include=author,comments&lang=en-US",
        ),
        (
            ResourceType::Xhr,
            "/collect?v=1&t=pageview&dl=https%3A%2F%2Fexample.com&tid=UA-1-1&utm_source=a&fbclid=1",
        ),
        (ResourceType::Font, "/fonts/inter-var-latin.woff2"),
        (ResourceType::Stylesheet, "/static/css/app.9c3b1e.css"),
        (ResourceType::Subdocument, "/embed/player?id=abc123&autoplay=0"),
        (ResourceType::Media, "/video/clip-720p.mp4"),
    ];
    let mut v = Vec::new();
    for (i, s) in sites.iter().enumerate() {
        for (j, (t, p)) in paths.iter().enumerate() {
            let page = format!("https://{s}/");
            let (host, src) = if (i + j) % 3 == 0 {
                (cdns[(i * 7 + j) % cdns.len()], Some(page))
            } else if *t == ResourceType::Document {
                (*s, None)
            } else {
                (*s, Some(page))
            };
            v.push(Req {
                url: format!("https://{host}{p}"),
                t: *t,
                src,
            });
        }
    }
    for h in hosts_from_rules {
        for (t, p) in [
            (
                ResourceType::Document,
                "/watch?v=abc&utm_source=nl&fbclid=IwAR0&gclid=EAIa&si=zz",
            ),
            (ResourceType::Xhr, "/api/x?utm_source=a&ref=b&fbclid=1"),
            (ResourceType::Script, "/js/app.js?utm_content=z"),
        ] {
            let src = (t != ResourceType::Document).then(|| "https://www.example.org/".to_string());
            v.push(Req {
                url: format!("https://{h}{p}"),
                t,
                src,
            });
        }
    }
    v
}

fn info<'a>(r: &'a Req, headers: &'a [(&'a str, &'a str)]) -> RequestInfo<'a> {
    let mut i = RequestInfo::new(&r.url, "GET", r.t);
    i.source_url = r.src.as_deref();
    i.headers = headers;
    i
}

fn time<F: FnMut()>(name: &str, reps: usize, n: usize, mut f: F) -> f64 {
    #[cfg(target_os = "linux")]
    let hw = hw::Counters::open();
    #[cfg(target_os = "linux")]
    if let Some(h) = &hw {
        h.start();
    }
    let t = Instant::now();
    for _ in 0..reps {
        f();
    }
    let ns = t.elapsed().as_nanos() as f64 / (reps * n) as f64;
    #[cfg(target_os = "linux")]
    if let Some(h) = &hw {
        let c = h.stop().map(|v| v as f64 / (reps * n) as f64);
        println!(
            "PERF {name} {:.0} {:.0} {:.2} {:.2}",
            c[0], c[1], c[2], c[3]
        );
    }
    ns
}

fn alloc<F: FnMut()>(n: usize, mut f: F) -> (f64, f64) {
    ALLOCS.store(0, Relaxed);
    BYTES.store(0, Relaxed);
    ON.store(true, Relaxed);
    f();
    ON.store(false, Relaxed);
    (
        ALLOCS.load(Relaxed) as f64 / n as f64,
        BYTES.load(Relaxed) as f64 / n as f64,
    )
}

#[test]
#[ignore]
fn index_speed() {
    let Ok(dir) = std::env::var("ARGUS_LISTS_DIR") else {
        eprintln!("ARGUS_LISTS_DIR not set; skipped");
        return;
    };
    let rounds: usize = std::env::var("ARGUS_BENCH_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let mut inputs = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if let Ok(content) = std::fs::read_to_string(&p) {
            inputs.push(ListInput {
                id: p.file_name().unwrap().to_string_lossy().into(),
                content,
                trusted: true,
                ..Default::default()
            });
        }
    }
    inputs.sort_by(|a, b| a.id.cmp(&b.id));
    let built = build_set(&inputs);
    let mut ext = built.ext.clone();
    for r in &mut ext {
        r.trusted = true;
    }
    let mut hosts: Vec<String> = Vec::new();
    for r in &ext {
        if let Some(rest) = r.raw.strip_prefix("||") {
            let e = rest.find(['^', '/', '$', '*', ':']).unwrap_or(rest.len());
            let h = &rest[..e];
            if h.contains('.')
                && h.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            {
                hosts.push(h.to_string());
            }
        }
    }
    hosts.sort();
    hosts.dedup();
    hosts.truncate(300);
    let idx = ExtIndex::build(&ext);
    let all = corpus(&hosts);
    let (mut a, mut c, mut d) = (Vec::new(), Vec::new(), Vec::new());
    for r in all {
        let noop = idx.request_decision(&info(&r, &[])).is_noop();
        if r.t == ResourceType::Document {
            d.push(Req {
                url: r.url.clone(),
                t: r.t,
                src: None,
            });
        }
        if noop {
            a.push(r)
        } else {
            c.push(r)
        }
    }
    println!(
        "INDEX rules={} a={} c={} d={}",
        idx.len(),
        a.len(),
        c.len(),
        d.len()
    );
    // Long third-party XHR URLs (tracking beacons) on single-label hosts: they pass the length,
    // type and party checks of the big look-ahead URL rules, so this set shows whether those
    // rules run their regex. (Not in the main-vs-branch comparison: not part of the old corpus.)
    let lz: Vec<Req> = (0..60)
        .map(|i| Req {
            url: format!(
                "https://files{}.photoshare.xyz/gallery/view/{}?width=1200&height=800&session={}",
                i % 7,
                i,
                "aB3xY9".repeat(14)
            ),
            t: ResourceType::Xhr,
            src: Some("https://www.news.example/".into()),
        })
        .collect();
    let h5 = [(
        "cookie",
        "sid=abc123; _ga=GA1.2.123.456; theme=dark; consent=1; lang=en",
    )];
    let html = [("content-type", "text/html; charset=utf-8")];
    let js = [("content-type", "application/json")];
    let sc = [
        ("content-type", "application/json"),
        ("set-cookie", "sid=abc; Path=/; Secure"),
        ("set-cookie", "_ga=GA1.2; Max-Age=63072000"),
        ("set-cookie", "theme=dark; Path=/"),
    ];
    let only = std::env::var("ARGUS_BENCH_ONLY").ok();
    for round in 0..rounds {
        let mut sink = 0usize;
        for (name, set, hdrs) in [
            ("req_a_nocookie", &a, &[][..]),
            ("req_a_cookie5", &a, &h5[..]),
            ("req_c_nocookie", &c, &[][..]),
            ("req_c_cookie5", &c, &h5[..]),
            ("req_d_nocookie", &d, &[][..]),
        ] {
            if only.as_deref().is_some_and(|o| o != name) {
                continue;
            }
            let reps = (20_000 / set.len().max(1)).max(2);
            let ns = time(name, reps, set.len(), || {
                for r in set.iter() {
                    sink += idx.request_decision(&info(r, hdrs)).header_edits.len();
                }
            });
            println!("RES {name} {ns:.0} (round {round})");
            if round == 0 {
                #[cfg(feature = "regex-stats")]
                {
                    ext_rules::reset_regex_stats();
                    ext_rules::CAND
                        .iter()
                        .for_each(|c| c.store(0, std::sync::atomic::Ordering::Relaxed));
                }
                let (n, b) = alloc(set.len(), || {
                    for r in set.iter() {
                        sink += idx.request_decision(&info(r, hdrs)).header_edits.len();
                    }
                });
                println!("ALLOC {name} {n:.1} {b:.0}");
                #[cfg(feature = "regex-stats")]
                {
                    let s = ext_rules::regex_stats();
                    let per = |v: u64| v as f64 * 1000.0 / set.len() as f64;
                    let by: Vec<String> = ext_rules::regex_stats_by_rule()
                        .iter()
                        .map(|(k, v)| format!("min_len {k}: {:.1}", per(*v)))
                        .collect();
                    println!("STATRULES {name} {}", by.join(", "));
                    let c: Vec<f64> = ext_rules::CAND
                        .iter()
                        .map(|c| per(c.load(std::sync::atomic::Ordering::Relaxed)))
                        .collect();
                    println!(
                        "STATCAND {name} per1000 visited {:.0} type_ok {:.0} gated_type_ok {:.0}",
                        c[0], c[1], c[3]
                    );
                    println!(
                        "STAT {name} per1000 prefilter {:.1} plain {:.1} backtracking {:.1} total {:.1} gate {:.1} lazy_backtracking {:.1}",
                        per(s[0]),
                        per(s[1]),
                        per(s[2]),
                        per(s[0] + s[1] + s[2]),
                        per(s[3]),
                        per(s[4])
                    );
                }
            }
        }
        for (name, set, hdrs) in [
            ("resp_doc_html", &d, &html[..]),
            ("resp_a_setcookie", &a, &sc[..]),
        ]
        .into_iter()
        .chain(
            std::env::var("ARGUS_BENCH_LAZY")
                .is_ok()
                .then_some(("resp_lazy_xhr", &lz, &js[..])),
        ) {
            if only.as_deref().is_some_and(|o| o != name) {
                continue;
            }
            let reps = (20_000 / set.len().max(1)).max(2);
            let run = |sink: &mut usize| {
                for r in set.iter() {
                    let q = info(r, &[]);
                    *sink += idx
                        .response_plan(
                            &q,
                            &ResponseInfo {
                                status: 200,
                                headers: hdrs,
                            },
                        )
                        .header_edits
                        .len();
                }
            };
            let ns = time(name, reps, set.len(), || run(&mut sink));
            println!("RES {name} {ns:.0} (round {round})");
            if round == 0 {
                #[cfg(feature = "regex-stats")]
                ext_rules::reset_regex_stats();
                let (n, b) = alloc(set.len(), || run(&mut sink));
                println!("ALLOC {name} {n:.1} {b:.0}");
                #[cfg(feature = "regex-stats")]
                {
                    let s = ext_rules::regex_stats();
                    let per = |v: u64| v as f64 * 1000.0 / set.len() as f64;
                    println!(
                        "STAT {name} per1000 prefilter {:.1} plain {:.1} backtracking {:.1} total {:.1} gate {:.1} lazy_backtracking {:.1}",
                        per(s[0]),
                        per(s[1]),
                        per(s[2]),
                        per(s[0] + s[1] + s[2]),
                        per(s[3]),
                        per(s[4])
                    );
                }
            }
        }
        std::hint::black_box(sink);
    }
}
