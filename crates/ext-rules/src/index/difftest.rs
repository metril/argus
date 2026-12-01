//! Differential tests: the production evaluation against the pre-optimisation reference
//! ([`super::reference`]) over synthetic rules and (ignored, `ARGUS_LISTS_DIR`) the real lists.
//!
//! Every decision must be identical, with one documented exception: `matched` (a log-only list,
//! read by nothing outside this crate) no longer names exact-name `$cookie` rules whose cookie is
//! not in the request's `Cookie` / the response's `Set-Cookie` headers. Those rules are non-acting
//! by construction; the test checks `matched` equals the reference's minus exactly those.
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::reference::RefIdx;
use super::*;

const HOSTS: &[&str] = &[
    "a.example",
    "b.example",
    "sub.a.example",
    "x.sub.a.example",
    "ads.net",
    "cdn.ads.net",
    "t.co",
    "example.org",
    "page.example",
    "a.example.org",
    "notexample.org",
    "tracker.test",
    "site.com",
    "site.co.uk",
];
const PATHS: &[&str] = &[
    "/",
    "/ads/x.js",
    "/track?id=1",
    "/a/b/c.gif",
    "/banner.png",
    "/adserver/v1/img",
    "/x?u=a.example",
    "/p?utm_source=a&utm_medium=b&keep=1&fbclid=zz",
    "/p?ref=1&gclid=2&x=y",
    "/ads/",
    "/Track/UP.js",
    "/video/master.m3u8",
    "/api/data.json?cb=1",
    "/feed.xml",
    "/go?url=https%3A%2F%2Fa.example%2F",
];
const COOKIES: &[&str] = &[
    "_ga", "_gid", "sid", "session", "uid", "consent", "theme", "NID", "fr", "track", "a", "b",
];

fn pick<'a, T: ?Sized>(r: &mut StdRng, v: &[&'a T]) -> &'a T {
    v[r.gen_range(0..v.len())]
}

fn cookie_spec(r: &mut StdRng) -> String {
    let name = match r.gen_range(0..10) {
        0 => String::new(),
        1 => "/^_g/".into(),
        2 => "/^(sid|uid)$/i".into(),
        _ => pick(r, COOKIES).to_string(),
    };
    let mut s = name.clone();
    if !name.is_empty() && r.gen_bool(0.12) {
        s.push_str(pick(
            r,
            &[";maxAge=3600", ";sameSite=lax", ";maxAge=0;sameSite=strict"],
        ));
    }
    s
}

fn gen_rule(r: &mut StdRng) -> String {
    let host = pick(r, HOSTS);
    let pat = match r.gen_range(0..12) {
        0 => format!("||{host}^"),
        1 => format!("||{host}/ads/"),
        2 => format!("|https://{host}/"),
        3 => "/adserver/".to_string(),
        4 => "*/ads/*".to_string(),
        5 => "/banner\\d*\\.png/".to_string(),
        6 => "/^https?:\\/\\/[a-z]+\\.ads\\./".to_string(),
        7 => "track".to_string(),
        // A tenth of the pattern-less slots: patterns on the backtracking engine (look-ahead,
        // look-behind, back-reference).
        _ if r.gen_bool(0.1) => match r.gen_range(0..3) {
            0 => "/^https?:\\/\\/[a-z.]+\\/(?=ads|track)[a-z]+/".to_string(),
            1 => "/\\/([a-z]+)\\/\\1/".to_string(),
            _ => format!("/^https?:\\/\\/(?!{host})[a-z.]+\\.(?:com|net)\\//"),
        },
        _ => String::new(),
    };
    let mut opts: Vec<String> = Vec::new();
    let mut exc = r.gen_bool(0.2);
    match r.gen_range(0..32) {
        29 => opts.push(format!(
            "requestheader={}",
            pick(
                r,
                &[
                    "x-a",
                    "x-a:~1",
                    "x-a:1*",
                    "user-agent:bot",
                    "user-agent:/^Mozilla/i",
                    "x-a:*b?",
                    "x-a:",
                    "x-a:~",
                    "cookie:*_ga*",
                ]
            )
        )),
        30 => opts.push(format!(
            "header={}",
            pick(
                r,
                &[
                    "x-ad:*1",
                    "x-ad:~0",
                    "x-ad:~",
                    "x-ad:",
                    "content-type:JSON",
                    "content-type:text/?tml*",
                    "content-type:/^text/i",
                ]
            )
        )),
        31 => {
            // A response header exception that must cancel a request-header block too.
            exc = true;
            opts.push(format!("header={}", pick(r, &["x-a", "x-a:~1", "x-ad"])));
        }
        0..=7 => opts.push(format!("cookie={}", cookie_spec(r))),
        8 => opts.push("cookie".into()),
        9 => opts.push(format!(
            "removeparam={}",
            pick(r, &["utm_source", "fbclid", "/^utm_/", "gclid", ""])
        )),
        10 => opts.push("replace=/a/b/".into()),
        11 => opts.push(format!(
            "header={}",
            pick(r, &["x-ad", "x-ad:/1/", "content-type:application/json"])
        )),
        12 => opts.push(format!(
            "redirect={}:{}",
            pick(r, &["noopjs", "1x1.gif"]),
            r.gen_range(0..4)
        )),
        13 => opts.push(format!(
            "redirect-rule={}",
            pick(r, &["noopjs", "noop.txt"])
        )),
        14 => opts.push("removeheader=request:x-a".into()),
        15 => opts.push("removeheader=refresh".into()),
        16 => opts.push("urltransform=/a/b/".into()),
        17 => opts.push("permissions=geolocation=()".into()),
        18 => opts.push("urlskip=?url".into()),
        19 => {
            // Typed, value-less (exceptions cancel every policy) and `$important` shapes.
            match r.gen_range(0..6) {
                0 => opts.push("csp".into()),
                1 => opts.push(format!("csp=script-src {}", pick(r, &["'none'", "'self'"]))),
                _ => opts.push(format!(
                    "{}csp=script-src {}",
                    pick(r, &["", "doc,", "frame,", "subdocument,"]),
                    pick(r, &["'none'", "'self'"])
                )),
            }
            if r.gen_bool(0.2) {
                opts.push("important".into());
            }
        }
        20 => opts.push("jsonprune=a.b".into()),
        21 => opts.push("cname".into()),
        22 => opts.push(format!(
            "ipaddress={}",
            pick(r, &["1.2.3.4", "10.0.0.*", "/^2\\./"])
        )),
        23 => opts.push(
            pick(
                r,
                &[
                    "popup",
                    "popunder",
                    "generichide",
                    "genericblock",
                    "genericblock,important",
                    "elemhide",
                    "specifichide",
                    "document",
                    "stealth=referrer",
                    "inline-script",
                    "inline-font",
                    "inline-script,inline-font",
                    "referrerpolicy=origin",
                    "referrerpolicy=unsafe-url",
                    "referrerpolicy",
                    "urlblock",
                ],
            )
            .to_string(),
        ),
        24 => {
            exc = false;
            opts.push("script".into());
        }
        26 => {
            exc = true;
            opts.push(
                pick(
                    r,
                    &[
                        "extension",
                        "extension=\"A\"",
                        "extension=~\"A\"|~B",
                        "extension='A'|B",
                    ],
                )
                .to_string(),
            );
        }
        27 => opts.push(format!(
            "app={}",
            pick(r, &["a.exe", "~a.exe|~b.*", "org.x.*"])
        )),
        28 => opts.push("document,extension".into()),
        _ => opts.push("xmlprune=//a".into()),
    }
    if r.gen_bool(0.2) {
        opts.push(format!(
            "method={}",
            pick(r, &["post", "get|put", "~get", "post|~put"])
        ));
    }
    if r.gen_bool(0.1) {
        opts.push(format!(
            "denyallow={}",
            pick(r, &["a.example", "ads.net|t.co"])
        ));
    }
    if r.gen_bool(0.12) {
        opts.push(format!(
            "to={}",
            pick(
                r,
                &[
                    "a.example|b.example",
                    "~a.example",
                    "ads.net",
                    "example.org"
                ]
            )
        ));
    }
    if r.gen_bool(0.25) {
        opts.push(format!(
            "domain={}",
            pick(
                r,
                &[
                    "a.example",
                    "~sub.a.example",
                    "a.example|~x.sub.a.example",
                    "page.example|t.co",
                    "ads.*",
                    "site.*",
                    "~site.*",
                    "/^p[a-z]+\\.example$/"
                ]
            )
        ));
    }
    if r.gen_bool(0.25) {
        opts.push(
            pick(
                r,
                &[
                    "script",
                    "image",
                    "xhr",
                    "~script",
                    "document",
                    "third-party",
                    "~third-party",
                    "1p",
                    "3p",
                    "match-case",
                    "subdocument",
                    "media",
                ],
            )
            .to_string(),
        );
    }
    if r.gen_bool(0.12) {
        opts.push("important".into());
    }
    if r.gen_bool(0.12) {
        opts.push(format!(
            "top={}",
            pick(
                r,
                &[
                    "a.example",
                    "~a.example",
                    "a.example|~sub.a.example",
                    "page.example|t.co",
                    "ads.*",
                    "~site.*",
                    "/^p[a-z]+\\.example$/",
                    "~/^p[a-z]+\\.example$/",
                ]
            )
        ));
    }
    let mut text = format!("{}{pat}${}", if exc { "@@" } else { "" }, opts.join(","));
    if r.gen_bool(0.04) {
        text.push_str(",badfilter");
    }
    text
}

fn gen_dom_rule(r: &mut StdRng) -> String {
    let doms = match r.gen_range(0..6) {
        0 => String::new(),
        1 => pick(r, HOSTS).to_string(),
        2 => format!("{},{}", pick(r, HOSTS), pick(r, HOSTS)),
        3 => format!("{},~{}", pick(r, HOSTS), pick(r, HOSTS)),
        4 => "a.*".to_string(),
        _ => format!("~{}", pick(r, HOSTS)),
    };
    let body = pick(
        r,
        &[
            "##^script:has-text(x)",
            "##^script:upward(1)",
            "##^div:has(> script):has-text(x)",
            "##^script",
            "#@#^script",
            "#%#//scriptlet('abort-on-property-read', 'x')",
            "#@%#//scriptlet('abort-on-property-read', 'x')",
            "#?#div:has(p)",
            "##.ad:style(display:none)",
            "$$script[tag-content=\"a\"]",
        ],
    );
    let prefix = pick(
        r,
        &[
            "",
            "",
            "",
            "",
            "[$url=||a.example^]",
            "[$url=/^https:\\/\\/b\\./]",
            "[$app=x.exe]",
            "[$app=~x.exe]",
            "[$path=/p,url=||a.example/p]",
        ],
    );
    format!("{prefix}{doms}{body}")
}

/// Rules whose cookie rules are numerous, so the cookie map is exercised heavily.
fn synthetic_rules(
    seed: u64,
    net: usize,
    dom: usize,
    bulk_cookie: usize,
    half_untrusted: bool,
) -> Vec<ExtRule> {
    let mut r = StdRng::seed_from_u64(seed);
    let mut v: Vec<String> = (0..net).map(|_| gen_rule(&mut r)).collect();
    v.extend((0..dom).map(|_| gen_dom_rule(&mut r)));
    for i in 0..bulk_cookie {
        // The shape of the real lists' 435 pattern-less `$cookie=NAME` rules.
        v.push(format!("$cookie=bulk{i}"));
    }
    v.extend(
        [
            "$cookie=sid,third-party",
            "$cookie=session,domain=a.example",
            "$cookie=uid,important",
            "@@$cookie=uid",
            "@@||a.example^$cookie=sid",
            "@@$cookie",
            "$cookie=/^bulk1/",
            "||a.example^$cookie=consent;maxAge=60",
            "$cookie=NID,popup",
            "@@||b.example^$cookie=bulk3,important",
            "$cookie=theme,domain=site.*",
            "$cookie=fr,method=post",
            "$cookie=track,to=ads.net",
            r"/^https?:\/\/[a-z]{3,}\.com\/(?=ads)[a-z]+\/[a-z.]+$/$to=com,third-party",
            r"@@/^https?:\/\/(?!sub)[a-z.]+\.net\/ads\//$to=net",
            r"/\/a\/(?:b\/)(?<=b\/)c\./$image",
            r"/^https?:\/\/(?:[a-z]+\.)?([a-z]+)\.[a-z]+\/.*\1/$to=co|org",
            r"/(?<!x)banner\.png$/$script,image,important",
            "$cookie=a,badfilter",
            "$cookie=a",
            "$cookie=b",
            "@@$cookie=b,domain=page.example",
        ]
        .map(String::from),
    );
    v.into_iter()
        .enumerate()
        .map(|(i, t)| {
            let mut e = ExtRule::new(filter_engine::formats::ExtKind::Other, &t);
            e.trusted = !(half_untrusted && i % 2 == 0);
            e
        })
        .collect()
}

struct Req {
    url: String,
    src: Option<String>,
    method: &'static str,
    rt: ResourceType,
    third: Option<bool>,
    popup: bool,
    popunder: bool,
    popup_check: bool,
    headers: Vec<(String, String)>,
    /// The top document's URL, when the caller knows it.
    top: Option<String>,
    drops: bool,
    /// Judge it as made by a page a `$genericblock` exception covers, and how far it reaches.
    gb: Option<filter_engine::GenericOff>,
    /// Judge it as made by a page a `$urlblock` / `$document` exception covers.
    po: PageOff,
    /// What the page-level exceptions of the page switch off (the response side).
    pm: u32,
}

fn random_cookie_header(r: &mut StdRng, names: &[String]) -> Vec<(String, String)> {
    let n = *pick(r, &[&0usize, &0, &1, &5, &40]);
    if n == 0 {
        return vec![];
    }
    let mut parts: Vec<String> = Vec::new();
    for i in 0..n {
        let name = if r.gen_bool(0.5) && !names.is_empty() {
            names[r.gen_range(0..names.len())].clone()
        } else if r.gen_bool(0.6) {
            pick(r, COOKIES).to_string()
        } else {
            format!("junk{i}")
        };
        parts.push(match r.gen_range(0..8) {
            0 => format!(" {name} = v{i} "),
            1 => name,
            2 => String::new(),
            _ => format!("{name}=v{i}"),
        });
    }
    let split = r.gen_bool(0.2) && parts.len() > 1;
    let hn: &str = pick(r, &["Cookie", "cookie", "COOKIE"]);
    if split {
        let (a, b) = parts.split_at(parts.len() / 2);
        vec![(hn.into(), a.join("; ")), ("cookie".into(), b.join(";"))]
    } else {
        vec![(hn.into(), parts.join("; "))]
    }
}

fn random_req(r: &mut StdRng, hosts: &[String], paths: &[String], names: &[String]) -> Req {
    let host = &hosts[r.gen_range(0..hosts.len())];
    let path = &paths[r.gen_range(0..paths.len())];
    let rts = [
        ResourceType::Document,
        ResourceType::Subdocument,
        ResourceType::Stylesheet,
        ResourceType::Script,
        ResourceType::Image,
        ResourceType::Font,
        ResourceType::Media,
        ResourceType::Xhr,
        ResourceType::WebSocket,
        ResourceType::Ping,
        ResourceType::Object,
        ResourceType::Other,
    ];
    let popunder = r.gen_bool(0.04);
    let popup_check = r.gen_bool(0.06);
    // pop-up and pop-under checks are document requests
    let rt = if popunder || popup_check {
        ResourceType::Document
    } else {
        rts[r.gen_range(0..rts.len())]
    };
    let src = ((rt != ResourceType::Document || popunder || popup_check) && r.gen_bool(0.8))
        .then(|| format!("https://{}/", hosts[r.gen_range(0..hosts.len())]));
    Req {
        url: format!("https://{host}{path}"),
        src,
        method: pick(r, &["GET", "POST", "put", "GET", "OPTIONS"]),
        rt,
        third: r.gen_bool(0.4).then(|| r.gen_bool(0.5)),
        popup: r.gen_bool(0.05),
        popunder,
        popup_check,
        headers: {
            let mut h = random_cookie_header(r, names);
            if r.gen_bool(0.3) {
                h.push((
                    pick(r, &["X-A", "x-a"]).into(),
                    pick(r, &["1", "abc", "2b"]).into(),
                ));
            }
            if r.gen_bool(0.2) {
                h.push((
                    "User-Agent".into(),
                    pick(r, &["Mozilla/5.0", "curl bot/1"]).into(),
                ));
            }
            h
        },
        top: r
            .gen_bool(0.7)
            .then(|| format!("https://{}/", hosts[r.gen_range(0..hosts.len())])),
        drops: r.gen_bool(0.5),
        gb: match r.gen_range(0..10) {
            0..=1 => Some(filter_engine::GenericOff::Normal),
            2..=3 => Some(filter_engine::GenericOff::Important),
            _ => None,
        },
        po: match r.gen_range(0..10) {
            0 => PageOff::Base,
            1 => PageOff::Own,
            _ => PageOff::No,
        },
        pm: match r.gen_range(0..12) {
            0 => target::REPLACE | target::JSONPRUNE | target::HTML | target::HLS,
            1 => target::COOKIE | target::REMOVEHEADER | target::PERMISSIONS,
            2 => target::ALL,
            _ => 0,
        },
    }
}

fn pairs(h: &[(String, String)]) -> Vec<(&str, &str)> {
    h.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect()
}

fn info<'a>(q: &'a Req, h: &'a [(&'a str, &'a str)]) -> RequestInfo<'a> {
    RequestInfo {
        source_url: q.src.as_deref(),
        third_party: q.third,
        opened_as_popup: q.popup,
        popunder: q.popunder,
        popup_check: q.popup_check,
        headers: h,
        want_cookie_drops: q.drops,
        generic_block_off: q.gb,
        page_off: q.po,
        page_mask: [q.pm; 2],
        top_url: q.top.as_deref(),
        ..RequestInfo::new(&q.url, q.method, q.rt)
    }
}

/// Cookie names an independent reading of the `Cookie` headers yields.
fn cookie_header_names(h: &[(&str, &str)]) -> HashSet<String> {
    let mut s = HashSet::new();
    for (n, v) in h {
        if n.eq_ignore_ascii_case("cookie") {
            for p in v.split(';') {
                let p = p.trim();
                if !p.is_empty() {
                    s.insert(p.split('=').next().unwrap().trim().to_string());
                }
            }
        }
    }
    s
}

fn set_cookie_names(h: &[(&str, &str)]) -> HashSet<String> {
    h.iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| {
            v.split(';')
                .next()
                .unwrap()
                .split('=')
                .next()
                .unwrap()
                .trim()
                .to_string()
        })
        .collect()
}

/// `id -> cookie name` for the rules the new index keeps in its cookie map.
fn map_rules(n: &NetIdx) -> HashMap<u32, String> {
    n.cookie
        .iter()
        .flat_map(|(k, v)| v.iter().map(move |&i| (i, k.to_string())))
        .collect()
}

fn expect_matched(old: &[u32], map: &HashMap<u32, String>, present: &HashSet<String>) -> Vec<u32> {
    old.iter()
        .copied()
        .filter(|i| map.get(i).is_none_or(|n| present.contains(n)))
        .collect()
}

pub(super) struct Harness {
    pub idx: ExtIndex,
    rf: RefIdx,
    req_map: HashMap<u32, String>,
    resp_map: HashMap<u32, String>,
    pub compared: usize,
    pub nontrivial: usize,
    /// Requests made from a page a `$urlblock` / `$document` exception covers whose decision that
    /// exception changed.
    pub lifted: usize,
    /// Responses that got a `$csp` / `$inline-*` policy, and one that got a `$referrerpolicy`.
    pub csp_plans: usize,
    pub referrer_plans: usize,
}

impl Harness {
    pub fn new(rules: &[ExtRule]) -> Self {
        let idx = ExtIndex::build(rules);
        let rf = RefIdx::new(&idx);
        let (req_map, resp_map) = (map_rules(&idx.req), map_rules(&idx.resp));
        Self {
            idx,
            rf,
            req_map,
            resp_map,
            compared: 0,
            nontrivial: 0,
            lifted: 0,
            csp_plans: 0,
            referrer_plans: 0,
        }
    }

    fn rules(&self, ids: &[u32]) -> String {
        ids.iter()
            .map(|&i| format!("#{i} {}", self.idx.rules[i as usize].raw))
            .collect::<Vec<_>>()
            .join(" | ")
    }

    /// Compare everything the index answers for `q`; `Err` names the first differences.
    fn check_request(&mut self, q: &Req) -> Result<(), String> {
        let h = pairs(&q.headers);
        let info = info(q, &h);
        let mut diffs = String::new();
        macro_rules! same {
            ($what:expr, $new:expr, $old:expr) => {{
                self.compared += 1;
                let (n, o) = ($new, $old);
                if n != o {
                    let _ = write!(diffs, "\n  {}: new {n:?} old {o:?}", $what);
                }
            }};
        }
        let new = self.idx.request_decision(&info);
        let old = self.idx.ref_request_decision(&self.rf, &info);
        let want = expect_matched(&old.matched, &self.req_map, &cookie_header_names(&h));
        same!("matched", &new.matched, &want);
        let (mut n2, mut o2) = (new.clone(), old.clone());
        n2.matched.clear();
        o2.matched.clear();
        same!("decision", &n2, &o2);
        if !new.is_noop() || !new.matched.is_empty() {
            self.nontrivial += 1;
        }
        if q.po != PageOff::No {
            let plain = RequestInfo {
                page_off: PageOff::No,
                ..info
            };
            if format!("{:?}", self.idx.request_decision(&plain)) != format!("{new:?}") {
                self.lifted += 1;
            }
        }
        same!(
            "stealth_off",
            self.idx.stealth_off(&info),
            self.idx.ref_stealth_off(&self.rf, &info)
        );
        for blocked in [false, true] {
            same!(
                "urlskip_target",
                self.idx.urlskip_target(&info, blocked),
                self.idx.ref_urlskip_target(&self.rf, &info, blocked)
            );
        }
        for ip in ["1.2.3.4", "10.0.0.7", "2.2.2.2", "9.9.9.9"] {
            let ip: IpAddr = ip.parse().unwrap();
            same!(
                "ip_decision",
                self.idx.ip_decision(&info, ip),
                self.idx.ref_ip_decision(&self.rf, &info, ip)
            );
        }
        same!(
            "cname_decision",
            self.idx.cname_decision(&info, "cdn.cname.example"),
            self.idx
                .ref_cname_decision(&self.rf, &info, "cdn.cname.example")
        );
        same!(
            "removeparam_exemption",
            self.idx.removeparam_exemption(&info),
            self.idx.ref_removeparam_exemption(&self.rf, &info)
        );
        same!(
            "page_exempt",
            self.idx.page_exempt(&info),
            self.idx.ref_page_exempt(&self.rf, &info)
        );
        if q.rt == ResourceType::Document {
            same!(
                "generichide",
                self.idx.generichide(&q.url),
                self.idx.ref_generichide(&self.rf, &q.url)
            );
        }
        if q.rt == ResourceType::Document {
            same!(
                "page_exceptions",
                self.idx.page_exceptions(&q.url),
                self.idx.ref_page_exceptions(&self.rf, &q.url)
            );
            same!(
                "genericblock",
                self.idx.genericblock(&q.url),
                self.idx.ref_genericblock(&self.rf, &q.url)
            );
        }
        // the index equals a linear scan, both stages
        for resp in [false, true] {
            same!(
                "scan",
                self.idx.debug_net_matches(&info, resp, true),
                self.idx.debug_net_matches(&info, resp, false)
            );
        }
        if diffs.is_empty() {
            return Ok(());
        }
        let ids: Vec<u32> = old.matched.iter().chain(&new.matched).copied().collect();
        Err(format!(
            "request {} src={:?} {} {:?} third={:?} popup={} popunder={} popup_check={} headers={:?}{diffs}\n  rules: {}",
            q.url,
            q.src,
            q.method,
            q.rt,
            q.third,
            q.popup,
            q.popunder,
            q.popup_check,
            q.headers,
            self.rules(&ids)
        ))
    }

    fn check_response(&mut self, q: &Req, resp_headers: &[(String, String)]) -> Result<(), String> {
        let h = pairs(&q.headers);
        let info = info(q, &h);
        let rh = pairs(resp_headers);
        let ri = ResponseInfo {
            status: 200,
            headers: &rh,
        };
        let new = self.idx.response_plan(&info, &ri);
        let old = self.idx.ref_response_plan(&self.rf, &info, &ri);
        let mut diffs = String::new();
        macro_rules! same {
            ($what:expr, $new:expr, $old:expr) => {{
                self.compared += 1;
                let (n, o) = ($new, $old);
                if n != o {
                    let _ = write!(diffs, "\n  {}: new {n:?} old {o:?}", $what);
                }
            }};
        }
        let want = expect_matched(&old.matched, &self.resp_map, &set_cookie_names(&rh));
        same!("matched", &new.matched, &want);
        same!("block", new.block, old.block);
        same!(
            "header_edits",
            format!("{:?}", new.header_edits),
            format!("{:?}", old.header_edits)
        );
        same!("body", format!("{:?}", new.body), format!("{:?}", old.body));
        same!(
            "requires_decoded_body",
            new.requires_decoded_body,
            old.requires_decoded_body
        );
        same!(
            "html_removals",
            format!("{:?}", new.html_removals),
            format!("{:?}", old.html_removals)
        );
        same!(
            "injections",
            format!("{:?}", new.injections),
            format!("{:?}", old.injections)
        );
        same!("disabled", new.disabled, old.disabled);
        same!("csp", &new.csp, &old.csp);
        same!(
            "referrer_policy",
            &new.referrer_policy,
            &old.referrer_policy
        );
        self.csp_plans += !new.csp.is_empty() as usize;
        self.referrer_plans += new.referrer_policy.is_some() as usize;
        same!("cookie_touches", &new.cookie_touches, &old.cookie_touches);
        same!(
            "userscripts_off",
            &new.userscripts_off,
            &old.userscripts_off
        );
        if !new.cookie_touches.is_empty() || !new.header_edits.is_empty() || !new.matched.is_empty()
        {
            self.nontrivial += 1;
        }
        if diffs.is_empty() {
            return Ok(());
        }
        let ids: Vec<u32> = old.matched.iter().chain(&new.matched).copied().collect();
        Err(format!(
            "response for {} {:?} headers={resp_headers:?}{diffs}\n  rules: {}",
            q.url,
            q.rt,
            self.rules(&ids)
        ))
    }
}

fn random_response(r: &mut StdRng, names: &[String]) -> Vec<(String, String)> {
    let mut h: Vec<(String, String)> = Vec::new();
    let ct = pick(
        r,
        &[
            "text/html; charset=utf-8",
            "text/html",
            "application/json",
            "application/xml",
            "application/vnd.apple.mpegurl",
            "text/plain",
            "application/javascript",
            "image/png",
        ],
    );
    h.push(("Content-Type".into(), ct.to_string()));
    if r.gen_bool(0.2) {
        h.push((
            "content-length".into(),
            r.gen_range(0..2_000_000u64).to_string(),
        ));
    }
    if r.gen_bool(0.1) {
        h.push(("content-encoding".into(), "gzip".into()));
    }
    if r.gen_bool(0.1) {
        h.push(("x-ad".into(), "1".into()));
    }
    if r.gen_bool(0.1) {
        h.push(("permissions-policy".into(), "camera=()".into()));
    }
    for _ in 0..*pick(r, &[&0usize, &1, &3, &5, &8]) {
        let name = if r.gen_bool(0.6) && !names.is_empty() {
            names[r.gen_range(0..names.len())].clone()
        } else {
            pick(r, COOKIES).to_string()
        };
        let attrs = pick(
            r,
            &[
                "",
                "; Path=/",
                "; Max-Age=86400; Secure",
                "; SameSite=None; Secure",
                "; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
                "; Max-Age=30; SameSite=Strict",
            ],
        );
        h.push((
            pick(r, &["Set-Cookie", "set-cookie"]).to_string(),
            format!("{name}=v{attrs}"),
        ));
    }
    h
}

fn run(h: &mut Harness, seed: u64, n: usize, hosts: &[String], paths: &[String], names: &[String]) {
    let mut r = StdRng::seed_from_u64(seed);
    let mut fails: Vec<String> = Vec::new();
    for _ in 0..n {
        let q = random_req(&mut r, hosts, paths, names);
        if let Err(e) = h.check_request(&q) {
            fails.push(e);
        }
        let rh = random_response(&mut r, names);
        if let Err(e) = h.check_response(&q, &rh) {
            fails.push(e);
        }
        if fails.len() >= 5 {
            break;
        }
    }
    assert!(
        fails.is_empty(),
        "{} difference(s):\n{}",
        fails.len(),
        fails.join("\n")
    );
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn synthetic_rules_decide_like_the_reference() {
    let mut total = 0;
    let mut nontrivial = 0;
    let (mut csp_plans, mut referrer_plans) = (0, 0);
    for (seed, untrusted) in [(0u64, false), (1, false), (2, false), (3, true), (4, true)] {
        let rules = synthetic_rules(
            0xC00C1E + seed,
            450,
            60,
            120 * (seed as usize % 3),
            untrusted,
        );
        let mut h = Harness::new(&rules);
        assert!(
            h.idx.len() > rules.len() / 2,
            "parsed {} of {}",
            h.idx.len(),
            rules.len()
        );
        let mut names: Vec<String> = COOKIES.iter().map(|s| s.to_string()).collect();
        names.extend((0..130).map(|i| format!("bulk{i}")));
        run(&mut h, seed, 300, &strings(HOSTS), &strings(PATHS), &names);
        total += h.compared;
        nontrivial += h.nontrivial;
        csp_plans += h.csp_plans;
        referrer_plans += h.referrer_plans;
        // rules on the backtracking engine take part (otherwise nothing is proved about them)
        assert!(h.idx.fallbacks.len() >= 5, "{}", h.idx.fallbacks.len());
        // the map is used (otherwise the test proves nothing about it)
        assert!(!h.idx.req.cookie.is_empty() && !h.idx.resp.cookie.is_empty());
    }
    eprintln!("synthetic: {total} decisions compared, {nontrivial} non-trivial");
    assert!(total > 20_000 && nontrivial > 500, "{total} {nontrivial}");
    // The header modifiers take part (otherwise nothing is proved about them).
    assert!(
        csp_plans > 30 && referrer_plans > 3,
        "{csp_plans} csp plans, {referrer_plans} referrer plans"
    );
}

#[test]
fn map_cookie_rules_still_act() {
    // Directed: the shapes the map must keep working, with exact expected outcomes.
    let rules: Vec<ExtRule> = [
        "$cookie=sid",
        "$cookie=uid",
        "@@||ok.example^$cookie=uid",
        "$cookie=/^_g/",
        "$cookie=pat,domain=a.example",
        "||a.example^$cookie=sid2",
        "$cookie=keep;maxAge=60",
        "$cookie=imp,important",
        "@@$cookie=imp",
    ]
    .iter()
    .map(|t| {
        let mut e = ExtRule::new(filter_engine::formats::ExtKind::Other, t);
        e.trusted = true;
        e
    })
    .collect();
    let mut h = Harness::new(&rules);
    assert!(h.idx.req.cookie.contains_key("sid") && h.idx.req.cookie.contains_key("uid"));
    assert!(
        !h.idx.req.cookie.contains_key("sid2"),
        "pattern rules stay on the normal path"
    );
    assert!(
        !h.idx.req.cookie.contains_key("pat"),
        "$domain rules stay on the normal path"
    );
    assert!(h.idx.req.cookie.contains_key("imp"));
    let hdr = [("cookie", "x=1; sid=2; uid=3; _ga=4; imp=5; sid2=6")];
    fn q<'a>(u: &'a str, hdr: &'a [(&'a str, &'a str)]) -> RequestInfo<'a> {
        RequestInfo {
            headers: hdr,
            ..RequestInfo::new(u, "GET", ResourceType::Xhr)
        }
    }
    let d = h.idx.request_decision(&q("https://other.example/", &hdr));
    assert_eq!(
        d.header_edits,
        vec![HeaderEdit::SetAll(
            "cookie".into(),
            vec!["x=1; sid2=6".into()]
        )]
    );
    let d = h.idx.request_decision(&q("https://ok.example/", &hdr));
    assert_eq!(
        d.header_edits,
        vec![HeaderEdit::SetAll(
            "cookie".into(),
            vec!["x=1; uid=3; sid2=6".into()]
        )]
    );
    let d = h.idx.request_decision(&RequestInfo {
        headers: &[("cookie", "z=1")],
        ..RequestInfo::new("https://a.example/", "GET", ResourceType::Xhr)
    });
    assert!(
        d.is_noop()
            && !d
                .matched
                .iter()
                .any(|&i| h.idx.req.cookie.values().any(|v| v.contains(&i)))
    );
    // the differential check agrees on all of them
    for u in [
        "https://other.example/",
        "https://ok.example/",
        "https://a.example/",
    ] {
        let qq = Req {
            url: u.into(),
            src: None,
            method: "GET",
            rt: ResourceType::Xhr,
            third: None,
            popup: false,
            popunder: false,
            popup_check: false,
            headers: vec![("cookie".into(), hdr[0].1.into())],
            top: None,
            drops: true,
            gb: None,
            po: PageOff::No,
            pm: 0,
        };
        h.check_request(&qq).unwrap();
        h.check_response(
            &qq,
            &[
                ("set-cookie".into(), "sid=1; Path=/".into()),
                ("set-cookie".into(), "keep=1".into()),
            ],
        )
        .unwrap();
    }
}

/// `ARGUS_LISTS_DIR=<dir of list files> cargo test --release -p ext-rules --lib real_lists --
/// --ignored --nocapture`: the owner's lists against the reference, thousands of requests.
#[test]
#[ignore]
fn real_lists_decide_like_the_reference() {
    let Ok(dir) = std::env::var("ARGUS_LISTS_DIR") else {
        eprintln!("ARGUS_LISTS_DIR not set; skipped");
        return;
    };
    let mut inputs = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if let Ok(content) = std::fs::read_to_string(&p) {
            inputs.push(filter_engine::pipeline::ListInput {
                id: p.file_name().unwrap().to_string_lossy().into(),
                content,
                trusted: true,
                ..Default::default()
            });
        }
    }
    inputs.sort_by(|a, b| a.id.cmp(&b.id));
    let built = filter_engine::pipeline::build_set(&inputs);
    for half_untrusted in [false, true] {
        let mut ext = built.ext.clone();
        for r in &mut ext {
            // deterministic: in the second pass the lists whose id bytes sum to odd are untrusted
            let odd = r.list.bytes().map(|b| b as u32).sum::<u32>() % 2 == 1;
            r.trusted = !(half_untrusted && odd);
        }
        let mut h = Harness::new(&ext);
        eprintln!(
            "real: {} rules, {} cookie-map entries (req)",
            h.idx.len(),
            h.idx.req.cookie.len()
        );
        // hosts and cookie names taken from the rules themselves, so ext rules actually match
        let mut hosts: Vec<String> = strings(HOSTS);
        let mut names: Vec<String> = COOKIES.iter().map(|s| s.to_string()).collect();
        for r in &ext {
            if let Some(rest) = r.raw.strip_prefix("||") {
                let e = rest.find(['^', '/', '$', '*', ':']).unwrap_or(rest.len());
                let host = &rest[..e];
                if host.contains('.')
                    && host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                {
                    hosts.push(host.to_string());
                }
            }
            if let Some(v) = r.raw.split("$cookie=").nth(1) {
                let n = v.split([',', ';']).next().unwrap_or("");
                if !n.is_empty() && !n.starts_with('/') {
                    names.push(n.to_string());
                }
            }
        }
        hosts.sort();
        hosts.dedup();
        names.sort();
        names.dedup();
        let mut paths = strings(PATHS);
        paths.extend(strings(&[
            "/watch?v=abc&utm_source=nl&fbclid=IwAR0",
            "/js/app.js?utm_content=z",
            "/collect?v=1&t=pageview",
            "/pagead/js/adsbygoogle.js",
            "/ads/banner/300x250.gif",
            "/embed/player?id=abc",
        ]));
        let n: usize = std::env::var("ARGUS_DIFF_REQUESTS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(6000);
        run(&mut h, 99, n, &hosts, &paths, &names);
        // The gates are not covered by the comparison above (the reference calls the same
        // gate): every backtracking URL regex of the lists against every URL the generator can
        // make, and URLs sampled from each pattern's own language, must have a real match
        // accepted by its gate, its minimum length, its literals and its whole token.
        let res: Vec<&crate::re::JsRegex> = h
            .idx
            .rules
            .iter()
            .filter_map(|r| r.net.as_ref())
            .filter_map(|n| n.pat.regex())
            .filter(|r| r.is_fallback())
            .collect();
        let urls: Vec<String> = hosts
            .iter()
            .take(1500)
            .flat_map(|ho| paths.iter().map(move |p| format!("https://{ho}{p}")))
            .collect();
        let real = crate::re::real::check_gate_soundness(&res, &urls, 5);
        eprintln!(
            "gate soundness: {} fallback URL rules x {} URLs (+ sampled), {real} real matches checked",
            res.len(),
            urls.len()
        );
        assert!(
            res.is_empty() || real > 0,
            "no real match was ever produced: the check is vacuous"
        );
        eprintln!(
        "real (half untrusted: {half_untrusted}): {} decisions compared over {n} requests + responses, {} non-trivial, {} changed by a page exception",
        h.compared, h.nontrivial, h.lifted
    );
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static MATCH_CALLS: Cell<u64> = const { Cell::new(0) };
}

/// Cost of old vs new in one process, interleaved, with `matches()` call counts:
/// `ARGUS_LISTS_DIR=... cargo test --release -p ext-rules --lib compare_cost -- --ignored --nocapture`.
#[test]
#[ignore]
fn compare_cost() {
    let Ok(dir) = std::env::var("ARGUS_LISTS_DIR") else {
        return;
    };
    let mut inputs = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if let Ok(content) = std::fs::read_to_string(&p) {
            inputs.push(filter_engine::pipeline::ListInput {
                id: p.file_name().unwrap().to_string_lossy().into(),
                content,
                trusted: true,
                ..Default::default()
            });
        }
    }
    let built = filter_engine::pipeline::build_set(&inputs);
    let mut ext = built.ext.clone();
    for r in &mut ext {
        r.trusted = true;
    }
    let idx = ExtIndex::build(&ext);
    let rf = RefIdx::new(&idx);
    let urls: Vec<(String, ResourceType)> = [
        ("https://www.nytimes.com/", ResourceType::Document),
        (
            "https://www.bbc.com/static/js/main.4f8a2c1d.chunk.js",
            ResourceType::Script,
        ),
        (
            "https://i.imgur.com/media/thumbs/abcdef.jpg?w=320",
            ResourceType::Image,
        ),
        (
            "https://github.com/api/v3/feed?cursor=eyJwIjoyLCJ0IjoxNzMwfQ&limit=25",
            ResourceType::Xhr,
        ),
        (
            "https://fonts.gstatic.com/s/roboto/v30/x.woff2",
            ResourceType::Font,
        ),
        ("https://en.wikipedia.org/wiki/Rust", ResourceType::Document),
    ]
    .iter()
    .map(|(u, t)| (u.to_string(), *t))
    .collect();
    let hdr = [(
        "cookie",
        "sid=abc123; _ga=GA1.2.123.456; theme=dark; consent=1; lang=en",
    )];
    for round in 0..4 {
        for (label, h) in [("nocookie", &[][..]), ("cookie5", &hdr[..])] {
            let (mut tn, mut to) = (0u128, 0u128);
            let (mut cn, mut co) = (0u64, 0u64);
            for (u, t) in &urls {
                let info = RequestInfo {
                    headers: h,
                    source_url: Some("https://www.example.org/"),
                    ..RequestInfo::new(u, "GET", *t)
                };
                MATCH_CALLS.with(|c| c.set(0));
                let s = std::time::Instant::now();
                for _ in 0..30 {
                    std::hint::black_box(idx.request_decision(&info));
                }
                tn += s.elapsed().as_nanos();
                cn += MATCH_CALLS.with(|c| c.get()) / 30;
                MATCH_CALLS.with(|c| c.set(0));
                let s = std::time::Instant::now();
                for _ in 0..30 {
                    std::hint::black_box(idx.ref_request_decision(&rf, &info));
                }
                to += s.elapsed().as_nanos();
                co += MATCH_CALLS.with(|c| c.get()) / 30;
            }
            let k = (30 * urls.len()) as f64;
            println!(
                "round {round} request {label}: new {:.0} ns ({} matches/req) old {:.0} ns ({} matches/req)",
                tn as f64 / k, cn / urls.len() as u64, to as f64 / k, co / urls.len() as u64
            );
        }
        let rh = [("content-type", "text/html; charset=utf-8")];
        let (mut tn, mut to) = (0u128, 0u128);
        let (mut cn, mut co) = (0u64, 0u64);
        for (u, _) in urls.iter().filter(|(_, t)| *t == ResourceType::Document) {
            let info = RequestInfo::new(u, "GET", ResourceType::Document);
            let ri = ResponseInfo {
                status: 200,
                headers: &rh,
            };
            MATCH_CALLS.with(|c| c.set(0));
            let s = std::time::Instant::now();
            for _ in 0..30 {
                std::hint::black_box(idx.response_plan(&info, &ri));
            }
            tn += s.elapsed().as_nanos();
            cn += MATCH_CALLS.with(|c| c.get()) / 30;
            MATCH_CALLS.with(|c| c.set(0));
            let s = std::time::Instant::now();
            for _ in 0..30 {
                std::hint::black_box(idx.ref_response_plan(&rf, &info, &ri));
            }
            to += s.elapsed().as_nanos();
            co += MATCH_CALLS.with(|c| c.get()) / 30;
        }
        println!(
            "round {round} response_plan doc: new {:.0} ns ({} matches) old {:.0} ns ({} matches)",
            tn as f64 / 60.0,
            cn / 2,
            to as f64 / 60.0,
            co / 2
        );
    }
}
