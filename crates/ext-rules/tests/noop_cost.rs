//! No-op cost of the extended index on the production lists (ignored):
//! `MEASURE_MANIFEST=<json> cargo nextest run -p ext-rules --run-ignored only noop_cost --no-capture`.
//! Prints nanoseconds per `ExtIndex::request_decision` on requests no extended rule matches.
//! Only APIs that exist at the pre-P3 commit, so the same file runs there for a before / after.
use std::time::Instant;

use ext_rules::*;
use filter_engine::pipeline::{build_set, ListInput};

pub fn urls() -> Vec<(String, ResourceType)> {
    let hosts = [
        "www.example.org",
        "cdn.static-assets.net",
        "images.news-site.com",
        "api.shop.example",
        "fonts.gstatic.com",
        "assets.cdn-provider.io",
        "video.stream-host.tv",
        "m.social-app.com",
        "static.blog-platform.net",
        "img.forum-host.org",
        "www.wikipedia.org",
        "docs.rust-lang.org",
    ];
    let paths = [
        ("/", ResourceType::Document),
        (
            "/article/2026/11/a-story-about-things",
            ResourceType::Document,
        ),
        ("/static/js/app.3f9a1c.js", ResourceType::Script),
        ("/static/css/main.88aa.css", ResourceType::Stylesheet),
        ("/img/photos/cover-1200x800.jpg", ResourceType::Image),
        ("/fonts/inter-var.woff2", ResourceType::Font),
        ("/api/v2/items?page=3&limit=50", ResourceType::Xhr),
        ("/media/clip-720p.mp4", ResourceType::Media),
        ("/widgets/embed/frame.html", ResourceType::Subdocument),
        ("/search?q=rust+async+runtime&hl=en", ResourceType::Document),
    ];
    let mut v = Vec::new();
    for h in hosts {
        for (p, t) in paths {
            v.push((format!("https://{h}{p}"), t));
        }
    }
    v
}

pub fn build_index() -> ExtIndex {
    let path = std::env::var("MEASURE_MANIFEST").expect("MEASURE_MANIFEST");
    let man: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let inputs: Vec<ListInput> = man
        .iter()
        .map(|m| ListInput {
            id: m["id"].as_str().unwrap().into(),
            content: std::fs::read_to_string(m["path"].as_str().unwrap()).unwrap(),
            trusted: m["trusted"].as_bool().unwrap(),
            ..Default::default()
        })
        .collect();
    let built = build_set(&inputs);
    let mut ext = built.ext.clone();
    for r in &mut ext {
        r.trusted = inputs.iter().any(|i| i.id == r.list && i.trusted);
    }
    ExtIndex::build(&ext)
}

#[test]
#[ignore]
fn noop_cost() {
    if std::env::var("MEASURE_MANIFEST").is_err() {
        return;
    }
    let idx = build_index();
    let all = urls();
    let src = "https://news.example/";
    let noop: Vec<_> = all
        .iter()
        .filter(|(u, t)| {
            let mut i = RequestInfo::new(u, "GET", *t);
            i.source_url = (*t != ResourceType::Document).then_some(src);
            idx.request_decision(&i).is_noop()
        })
        .collect();
    assert!(
        noop.len() * 2 > all.len(),
        "{} of {}",
        noop.len(),
        all.len()
    );
    for round in 0..4 {
        let reps = 400;
        let t0 = Instant::now();
        let mut sink = 0usize;
        for _ in 0..reps {
            for (u, t) in &noop {
                let mut i = RequestInfo::new(u, "GET", *t);
                i.source_url = (*t != ResourceType::Document).then_some(src);
                let d = idx.request_decision(&i);
                sink += usize::from(!d.is_noop());
            }
        }
        let ns = t0.elapsed().as_nanos() as f64 / (reps * noop.len()) as f64;
        println!(
            "NOOP_DECISION round {round}: {ns:.0} ns/request over {} urls (matches {sink})",
            noop.len()
        );
    }
}
