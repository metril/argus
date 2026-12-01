//! No-op cost of the proxy's extended-rule hooks on the production lists (ignored):
//! `MEASURE_MANIFEST=<json> cargo nextest run -p proxy-core --run-ignored only ext_noop_cost --no-capture`.
//! Nanoseconds per request no extended rule matches: `ext::request_decision` alone (what the
//! proxy ran before) and with the checks added for enforcement (urlskip, redirect, ipaddress).
use std::sync::Arc;
use std::time::Instant;

use ext_rules::{ExtIndex, ExtLayers, ResourceType};
use filter_engine::pipeline::{build_set, ListInput};
use proxy_core::ext;
use proxy_core::request_type::RequestType;

fn urls() -> Vec<(String, RequestType)> {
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
        ("/", RequestType::Document),
        (
            "/article/2026/11/a-story-about-things",
            RequestType::Document,
        ),
        ("/static/js/app.3f9a1c.js", RequestType::Script),
        ("/static/css/main.88aa.css", RequestType::Stylesheet),
        ("/img/photos/cover-1200x800.jpg", RequestType::Image),
        ("/fonts/inter-var.woff2", RequestType::Font),
        ("/api/v2/items?page=3&limit=50", RequestType::Xhr),
        ("/media/clip-720p.mp4", RequestType::Media),
        ("/widgets/embed/frame.html", RequestType::Subdocument),
        ("/search?q=rust+async+runtime&hl=en", RequestType::Document),
    ];
    let mut v = Vec::new();
    for h in hosts {
        for (p, t) in paths {
            v.push((format!("https://{h}{p}"), t));
        }
    }
    v
}

#[test]
#[ignore]
fn ext_noop_cost() {
    let Ok(path) = std::env::var("MEASURE_MANIFEST") else {
        return;
    };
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
    let mut ext_rules_v = built.ext.clone();
    for r in &mut ext_rules_v {
        r.trusted = inputs.iter().any(|i| i.id == r.list && i.trusted);
    }
    let index = Arc::new(ExtIndex::build(&ext_rules_v));
    let engine = filter_engine::SharedEngine::new();
    engine.set_enabled(true);
    let live = filter_engine::build_engine(&built.blob, &engine.resources());
    engine.install_set_with(
        Arc::new(built.blob),
        live,
        Some(index.clone()),
        Arc::new(ext_rules_v),
        Arc::new(built.ip),
        Arc::new(built.domains),
        Arc::new(built.origins),
    );
    let generation = engine.generation();
    let base_idx: &ExtIndex = generation.aux::<ExtIndex>().expect("index");
    let idx = ExtLayers::one(base_idx);
    let gens = ext::ExtGens::new(generation.clone(), None, false);
    println!(
        "INDEX request_rules={} urlskip={} redirect={} ip={} cname={}",
        idx.has_request_rules(),
        idx.has_urlskip_rules(),
        idx.has_redirect_rules(),
        idx.has_ip_rules(),
        idx.has_cname_rules()
    );
    let headers = hyper::HeaderMap::new();
    let src = "https://news.example/";
    let all = urls();
    let noop: Vec<_> = all
        .iter()
        .filter(|(u, t)| {
            let s = if *t == RequestType::Document { "" } else { src };
            ext::request_decision(idx, u, "GET", s, *t, &headers, ext::DecisionCtx::default())
                .is_none()
                && !base_idx.ip_candidate(&ext_rules::RequestInfo::new(
                    u,
                    "GET",
                    ResourceType::Other,
                ))
        })
        .collect();
    assert!(
        noop.len() * 2 > all.len(),
        "{} of {}",
        noop.len(),
        all.len()
    );
    let reps = 400;
    for round in 0..4 {
        let t0 = Instant::now();
        let mut sink = 0usize;
        for _ in 0..reps {
            for (u, t) in &noop {
                let s = if *t == RequestType::Document { "" } else { src };
                let d = ext::request_decision(
                    idx,
                    u,
                    "GET",
                    s,
                    *t,
                    &headers,
                    ext::DecisionCtx::default(),
                );
                sink += usize::from(d.is_some());
            }
        }
        let a = t0.elapsed().as_nanos() as f64 / (reps * noop.len()) as f64;

        let t0 = Instant::now();
        for _ in 0..reps {
            for (u, t) in &noop {
                let s = if *t == RequestType::Document { "" } else { src };
                let d = ext::request_decision(
                    idx,
                    u,
                    "GET",
                    s,
                    *t,
                    &headers,
                    ext::DecisionCtx::default(),
                );
                sink += usize::from(d.is_some());
                // The checks the enforcement adds on the same request.
                let nav = *t == RequestType::Document;
                if nav && idx.has_urlskip_rules() {
                    sink += usize::from(ext::skip_target(idx, u, "GET", false, None).is_some());
                }
                if idx.has_redirect_rules() {
                    sink += usize::from(
                        d.as_ref()
                            .is_some_and(|d| ext::best_redirect(idx, d, true).is_some()),
                    );
                }
                sink += usize::from(
                    ext::IpCheck::arm(&gens, u, "GET", s, *t, ext_rules::Excepted::No, &|| {
                        std::sync::Arc::new(|_| false)
                    })
                    .is_some(),
                );
            }
        }
        let b = t0.elapsed().as_nanos() as f64 / (reps * noop.len()) as f64;
        println!(
            "NOOP round {round}: request_decision {a:.0} ns; with the new checks {b:.0} ns; delta {:.0} ns ({} urls, sink {sink})",
            b - a,
            noop.len()
        );
    }
    // The own layer: a profile whose own rules hold nothing that acts on requests keeps the
    // single-index path (`own` is dropped), one with five request-side rules pays the two-layer
    // path on every request.
    let own_rules = |text: &str| {
        let ov = filter_engine::overlay_from_rules(text).unwrap().unwrap();
        ext::index_overlay(&ov);
        ov.generation()
    };
    let resp_only = own_rules("||only.test^$replace=/a/b/\n");
    let five = own_rules(
        "||a1.test^$removeparam=x\n||a2.test^$removeparam=y\n||a3.test^$denyallow=z.test\n\
         ||a4.test^$requestheader=x-a\n||a5.test^$method=get\n",
    );
    for (name, own) in [
        ("response-only own rules", resp_only),
        ("five own rules", five),
    ] {
        let gens = ext::ExtGens::new(generation.clone(), Some(own), false);
        let l = gens.layers();
        let t0 = Instant::now();
        let mut sink = 0usize;
        for _ in 0..reps {
            for (u, t) in &noop {
                let s = if *t == RequestType::Document { "" } else { src };
                let d = ext::request_decision(
                    l,
                    u,
                    "GET",
                    s,
                    *t,
                    &headers,
                    ext::DecisionCtx::default(),
                );
                sink += usize::from(d.is_some());
            }
        }
        let c = t0.elapsed().as_nanos() as f64 / (reps * noop.len()) as f64;
        println!("NOOP {name}: request_decision {c:.0} ns (sink {sink})");
    }
    // The response side: `response_plan` for responses no extended rule matches. An own layer
    // with nothing a response can act on keeps the single-index path; five own response rules
    // pay the two-layer path.
    let req_only = own_rules("||a1.test^$removeparam=x\n||a2.test^$method=get\n");
    let five_resp = own_rules(
        "||a1.test^$replace=/a/b/\n||a2.test^$removeheader=x-a\n||a3.test^$csp=img-src 'none'\n\
         ||a4.test^$cookie=c\na5.test##^script:has-text(x)\n",
    );
    let html = [("content-type", "text/html")];
    let resp = ext_rules::ResponseInfo {
        status: 200,
        headers: &html,
    };
    for (name, own) in [
        ("no own layer", None),
        ("own rules that only act on requests", Some(req_only)),
        ("five own response rules", Some(five_resp)),
    ] {
        let gens = ext::ExtGens::new(generation.clone(), own, false);
        let l = gens.response_layers();
        let t0 = Instant::now();
        let mut sink = 0usize;
        for _ in 0..reps {
            for (u, t) in &noop {
                let mut r = ext_rules::RequestInfo::new(u, "GET", ext::resource_type(*t));
                r.source_url = (*t != RequestType::Document).then_some(src);
                sink += usize::from(!l.response_plan(&r, &resp).is_noop());
            }
        }
        let c = t0.elapsed().as_nanos() as f64 / (reps * noop.len()) as f64;
        println!("NOOP response, {name}: response_plan {c:.0} ns (sink {sink})");
    }
}
