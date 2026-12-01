//! Real-browser scenarios. Each test owns its own origin, proxy and Chromium; see the crate docs.

use e2e::{encode, Coding};
use e2e_browser::{run_known, EntryMode, FfSession, MockResponse, Resources, Session, TEST_GIF};

const SCRIPTLET: &str = "csp.test##+js(set-constant, foo, 42)";
const COSMETIC: &str = "csp.test##.ad";

/// Declare a browser test: `$body` gets `s: Session`; skipped without a browser.
macro_rules! browser_test {
    ($name:ident, $rules:expr, |$s:ident| $body:block) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() {
            let rules: &[&str] = &$rules;
            let Some($s) = Session::start(rules).await else {
                return;
            };
            run_known(stringify!($name), async move {
                $body
                $s.finish().await;
            })
            .await;
        }
    };
}

/// Declare a test that runs the same body in Chromium and in Firefox (`$s` is a `Session` or an
/// `FfSession`, `$br` is `"chromium"` / `"firefox"`); each is skipped without its browser.
macro_rules! dual_test {
    ($name:ident, $rules:expr, |$s:ident, $br:ident| $body:block) => {
        dual_test!($name, Resources::Minimal, $rules, |$s, $br| $body);
    };
    ($name:ident, $res:expr, $rules:expr, |$s:ident, $br:ident| $body:block) => {
        mod $name {
            use super::*;
            #[allow(unused_variables)]
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn chromium() {
                let rules: &[&str] = &$rules;
                let Some($s) = Session::start_full(EntryMode::Explicit, rules, $res).await else {
                    return;
                };
                let $br = "chromium";
                run_known(stringify!($name), async move {
                    $body
                    $s.finish().await;
                })
                .await;
            }
            #[allow(unused_variables)]
            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn firefox() {
                let rules: &[&str] = &$rules;
                let Some($s) = FfSession::start_full(rules, $res).await else {
                    return;
                };
                let $br = "firefox";
                run_known(stringify!($name), async move {
                    $body
                    $s.finish().await;
                })
                .await;
            }
        }
    };
}

// ---- baseline ---------------------------------------------------------------------------

browser_test!(baseline_https_h2_valid_chain, [COSMETIC], |s| {
    s.origin.route(
        "/",
        MockResponse::html("<!doctype html><title>t</title><p id=p>hello</p><div class=ad>x</div>"),
    );
    s.goto(&s.url("csp.test", "/")).await;
    assert_eq!(
        s.eval("document.getElementById('p').textContent").await,
        "hello"
    );
    assert_eq!(
        s.eval("performance.getEntriesByType('navigation')[0].nextHopProtocol")
            .await,
        "h2"
    );
    assert_eq!(s.eval("window.isSecureContext").await, true);
    let doc = s
        .responses()
        .into_iter()
        .find(|r| r.url.ends_with("/") && r.url.contains("csp.test"))
        .expect("document response");
    let issuer = doc.issuer.clone().expect("TLS security details");
    assert!(
        issuer.contains(&s.ca_cn),
        "issuer {issuer:?} is not the proxy CA {:?}",
        s.ca_cn
    );
    assert!(
        doc.sans.iter().any(|n| n == "csp.test"),
        "SANs {:?}",
        doc.sans
    );
    assert_eq!(s.display(".ad").await, "none");
    let loads = s.internal_loads().await;
    assert!(
        loads
            .iter()
            .any(|(p, st)| p.contains("/__adblock__/boot.") && *st == 200),
        "{loads:?}"
    );
    s.assert_clean().await;
});

// ---- network blocking ---------------------------------------------------------------------

browser_test!(
    network_block_and_redirect,
    [
        "/ad.png^$domain=page.test",
        "/ad.js^$script,domain=page.test",
        "/r.gif^$image,redirect=1x1.gif,domain=page.test"
    ],
    |s| {
        let b = s.base("blk.test");
        s.origin.route(
            "/ok.gif",
            MockResponse::ok(TEST_GIF).header("content-type", "image/gif"),
        );
        s.origin.route(
            "/ad.png",
            MockResponse::ok(TEST_GIF).header("content-type", "image/gif"),
        );
        s.origin.route(
            "/r.gif",
            MockResponse::ok(b"not an image".to_vec()).header("content-type", "image/gif"),
        );
        s.origin.route(
            "/ad.js",
            MockResponse::ok("window.__adjs=1").header("content-type", "application/javascript"),
        );
        s.origin.route("/", MockResponse::html(format!(
        "<!doctype html><img id=ok src='{b}/ok.gif'><img id=blocked src='{b}/ad.png'><img id=redir src='{b}/r.gif'>\
         <script src='{b}/ad.js' onload='window.__jsdone=1' onerror='window.__jserr=1'></script>")));
        s.goto(&s.url("page.test", "/")).await;
        s.wait_for(
            "images settled",
            "['ok','blocked','redir'].every(i => document.getElementById(i).complete)",
        )
        .await;
        assert_eq!(
            s.eval("document.getElementById('ok').naturalWidth").await,
            1
        );
        // Blocked images are answered with a transparent pixel by design: assert on the origin instead.
        assert_eq!(
            s.eval("document.getElementById('redir').naturalWidth")
                .await,
            1,
            "redirect replacement must decode"
        );
        // `proxy.block_response = fail`: the blocked script fails to load (Chrome reports the
        // reset stream as net::ERR_HTTP2_PROTOCOL_ERROR) instead of loading an empty script.
        s.wait_for(
            "blocked script failed",
            "window.__jserr === 1 && window.__jsdone === undefined",
        )
        .await;
        assert_eq!(s.eval("typeof window.__adjs").await, "undefined");
        assert!(
            s.origin.requests_for("/ad.png").is_empty()
                && s.origin.requests_for("/ad.js").is_empty()
                && s.origin.requests_for("/r.gif").is_empty()
        );
        s.assert_clean().await;
    }
);

dual_test!(
    a_page_level_exception_lets_the_page_load_what_is_blocked_elsewhere,
    [
        "||blk.test^",
        "@@||page.test^$urlblock",
        "@@||doc.test^$document"
    ],
    |s, br| {
        let b = s.base("blk.test");
        s.origin.route(
            "/ad.png",
            MockResponse::ok(TEST_GIF).header("content-type", "image/gif"),
        );
        s.origin.route(
            "/",
            MockResponse::html(format!(
                "<!doctype html><img id=ad src='{b}/ad.png' onload='window.__ok=1' onerror='window.__err=1'>"
            )),
        );
        // The covered page loads the image.
        s.goto(&s.url("page.test", "/")).await;
        s.wait_for("image loaded", "document.getElementById('ad').complete")
            .await;
        assert_eq!(
            s.eval("document.getElementById('ad').naturalWidth").await,
            1,
            "{br}"
        );
        assert_eq!(s.origin.requests_for("/ad.png").len(), 1, "{br}");
        // Another page asking for the same image is blocked: the origin never sees the request.
        s.goto(&s.url("csp.test", "/")).await;
        s.wait_for(
            "blocked image settled",
            "window.__err === 1 || window.__ok === 1 || document.getElementById('ad').complete",
        )
        .await;
        assert_eq!(s.origin.requests_for("/ad.png").len(), 1, "{br}");
    }
);

// ---- cosmetics ------------------------------------------------------------------------------

browser_test!(cosmetic_hidden_before_first_paint, [COSMETIC], |s| {
    s.origin.route("/", MockResponse::html(
        "<!doctype html><html><head><title>t</title></head><body><div class=ad id=a>AD</div>\
         <script>window.__atParse=getComputedStyle(document.getElementById('a')).display;\
         window.__raf=new Promise(r=>requestAnimationFrame(()=>r(getComputedStyle(document.getElementById('a')).display)))</script></body></html>"));
    s.goto(&s.url("csp.test", "/")).await;
    assert_eq!(
        s.eval("window.__atParse").await,
        "none",
        "ad visible when parser reached it"
    );
    assert_eq!(s.eval("window.__raf").await, "none");
    s.assert_clean().await;
});

browser_test!(
    generic_cosmetic_via_beacon,
    ["##.dyn-ad", "##.dyn-ad2"],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><p class=keep id=k>k</p>"),
        );
        s.goto(&s.url("gen.test", "/")).await;
        s.eval("(() => { const d = document.createElement('div'); d.className='dyn-ad'; d.id='d1'; d.textContent='x'; document.body.appendChild(d); return 1; })()").await;
        s.wait_for(
            "dynamic ad hidden",
            "getComputedStyle(document.getElementById('d1')).display === 'none'",
        )
        .await;
        // A second element added later also gets handled (observer keeps running).
        s.eval("(() => { const d = document.createElement('div'); d.className='dyn-ad2'; d.id='d2'; document.body.appendChild(d); return 1; })()").await;
        s.wait_for(
            "second ad hidden",
            "getComputedStyle(document.getElementById('d2')).display === 'none'",
        )
        .await;
        assert_eq!(s.display("#k").await, "block");
        assert!(
            s.origin.requests_for("/__adblock__/cc").is_empty(),
            "beacon must be answered by the proxy"
        );
        let loads = s.internal_loads().await;
        assert!(
            loads
                .iter()
                .any(|(p, st)| p == "/__adblock__/cc" && *st == 200),
            "{loads:?}"
        );
        s.assert_clean().await;
    }
);

browser_test!(
    procedural_has_text_and_upward,
    [
        "proc.test##.box:has-text(Sponsored)",
        "proc.test##span.mark:upward(2)"
    ],
    |s| {
        s.origin.route("/", MockResponse::html(
        "<!doctype html><title>t</title><div class=box id=b1>Sponsored link</div><div class=box id=b2>Plain</div>\
         <section id=g><div id=mid><span class=mark>m</span></div></section><div id=other>o</div>"));
        s.goto(&s.url("proc.test", "/")).await;
        s.wait_for(
            "has-text applied",
            "getComputedStyle(document.getElementById('b1')).display === 'none'",
        )
        .await;
        assert_eq!(s.display("#b2").await, "block");
        s.wait_for(
            "upward applied",
            "getComputedStyle(document.getElementById('g')).display === 'none'",
        )
        .await;
        assert_eq!(s.display("#other").await, "block");
        s.assert_clean().await;
    }
);

// ---- shadow roots and extended operators (Chromium and Firefox) ---------------------------------

/// Display of `id` inside the root held in `window.<root>`.
fn shown(root: &str, id: &str) -> String {
    format!(
        "(e => e ? getComputedStyle(e).display : 'missing')(window.{root}.getElementById('{id}'))"
    )
}

dual_test!(
    closed_shadow_hidden,
    [
        "shadow.test##.ad",
        "shadow.test##.box:has-text(Sponsored)",
        "##.gadget",
        "##[data-gmisc]"
    ],
    |s, br| {
        s.origin.route("/", MockResponse::html(
        "<!doctype html><title>t</title><div id=h1></div><div id=h2></div><div id=h4></div><div id=h5></div>\
         <p class=gadget id=g1>generic</p><p data-gmisc id=g2>generic</p>\
         <script>\
         const r1 = document.getElementById('h1').attachShadow({mode:'closed'});\
         r1.innerHTML = '<p class=ad id=in1>ad</p><p class=keep id=in2>keep</p><div class=box id=in3>Sponsored</div><div class=box id=in4>Plain</div>\
           <p class=gadget id=in10>g</p><p data-gmisc id=in11>g</p>';\
         window.__r1 = r1;\
         /* a framework replaces adoptedStyleSheets right after attaching */\
         const r2 = document.getElementById('h2').attachShadow({mode:'open'});\
         r2.adoptedStyleSheets = [new CSSStyleSheet()];\
         r2.innerHTML = '<p class=ad id=in5>ad</p>';\
         window.__r2 = r2;\
         const el3 = document.createElement('div'); document.body.appendChild(el3);\
         const r3 = Reflect.apply(Element.prototype.attachShadow, el3, [{mode:'closed'}]);\
         r3.innerHTML = '<p class=ad id=in6>ad</p>'; window.__r3 = r3;\
         const r4 = Element.prototype.attachShadow.call(document.getElementById('h4'), {mode:'closed'});\
         r4.innerHTML = '<p class=ad id=in8>ad</p>'; window.__r4 = r4;\
         /* nested: a closed root inside a closed root */\
         const inner = document.createElement('div'); r1.appendChild(inner);\
         const r5 = inner.attachShadow({mode:'closed'}); r5.innerHTML = '<p class=ad id=in9>ad</p>'; window.__r5 = r5;\
         setTimeout(() => { const p = document.createElement('p'); p.className = 'ad'; p.id = 'in7'; p.textContent = 'late'; r1.appendChild(p); }, 300);\
         </script>"));
        s.goto(&s.url("shadow.test", "/")).await;
        for (root, id) in [
            ("__r1", "in1"),
            ("__r1", "in3"),
            ("__r2", "in5"),
            ("__r3", "in6"),
            ("__r4", "in8"),
            ("__r5", "in9"),
            ("__r1", "in7"),
        ] {
            s.wait_for(
                &format!("{id} hidden"),
                &format!("{} === 'none'", shown(root, id)),
            )
            .await;
        }
        assert_eq!(s.eval(&shown("__r1", "in2")).await, "block");
        assert_eq!(s.eval(&shown("__r1", "in4")).await, "block");
        // Generic rules hide the document, never the inside of a root.
        for id in ["g1", "g2"] {
            s.wait_for(
                &format!("{id} hidden"),
                &format!("getComputedStyle(document.getElementById('{id}')).display === 'none'"),
            )
            .await;
        }
        assert_eq!(s.eval(&shown("__r1", "in10")).await, "block", "{br}");
        assert_eq!(s.eval(&shown("__r1", "in11")).await, "block", "{br}");
        // The page still gets nothing new: a closed host has no shadowRoot, open ones return theirs.
        assert_eq!(
            s.eval(
                "[document.getElementById('h1').shadowRoot, document.getElementById('h4').shadowRoot,\
                 document.getElementById('h2').shadowRoot === window.__r2]"
            )
            .await,
            serde_json::json!([null, null, true])
        );
        s.assert_clean().await;
    }
);

dual_test!(
    open_roots_found_without_the_hook,
    ["shadow.test##.ad"],
    |s, br| {
        s.origin.route("/", MockResponse::html(
        "<!doctype html><title>t</title>\
         <div id=d1><template shadowrootmode=open><p class=ad id=o1>ad</p><p class=keep id=o2>k</p></template></div>\
         <div id=d2><template shadowrootmode=closed><p class=ad id=c1>ad</p></template></div>\
         <div id=d3></div><div id=d4></div><div id=d5></div>\
         <script>\
         window.__r1 = document.getElementById('d1').shadowRoot;\
         /* declarative roots made by script never go through attachShadow */\
         document.getElementById('d3').setHTMLUnsafe('<div id=d3x><template shadowrootmode=open><p class=ad id=o3>ad</p></template></div>');\
         window.__r3 = document.getElementById('d3x').shadowRoot;\
         /* a clonable root, cloned */\
         const h = document.createElement('div'); const rr = h.attachShadow({mode:'open', clonable:true});\
         rr.innerHTML = '<p class=ad id=o4>ad</p>';\
         const clone = h.cloneNode(true); document.getElementById('d4').appendChild(clone); window.__r4 = clone.shadowRoot;\
         /* an open root attached later to a host that is already in the page */\
         setTimeout(() => { const r = document.getElementById('d5').attachShadow({mode:'open'}); r.innerHTML = '<p class=ad id=o5>ad</p>'; window.__r5 = r; }, 200);\
         window.__closedDecl = document.getElementById('d2').shadowRoot;\
         </script>"));
        s.goto(&s.url("shadow.test", "/")).await;
        assert_eq!(
            s.eval("window.__r1 !== null && window.__r3 !== null && window.__r4 !== null")
                .await,
            true,
            "{br}"
        );
        for (root, id) in [
            ("__r1", "o1"),
            ("__r3", "o3"),
            ("__r4", "o4"),
            ("__r5", "o5"),
        ] {
            s.wait_for(
                &format!("{id} hidden"),
                &format!("window.{root} && {} === 'none'", shown(root, id)),
            )
            .await;
        }
        assert_eq!(s.eval(&shown("__r1", "o2")).await, "block");
        // A declarative closed root is created by the parser, not by script: out of reach here.
        assert_eq!(s.eval("window.__closedDecl").await, serde_json::Value::Null);
        s.assert_clean().await;
    }
);

dual_test!(
    adopted_sheets_come_back_and_cannot_make_us_spin,
    ["shadow.test##.ad"],
    |s, br| {
        s.origin.route(
            "/",
            MockResponse::html(
                "<!doctype html><title>t</title><div id=h1></div><div id=h2></div>\
         <script>\
         const r = document.getElementById('h1').attachShadow({mode:'open'});\
         r.innerHTML = '<p class=ad id=in1>ad</p>'; window.__r = r;\
         const q = document.getElementById('h2').attachShadow({mode:'open'});\
         q.innerHTML = '<p class=ad id=in2>ad</p>'; window.__q = q;\
         </script>",
            ),
        );
        s.goto(&s.url("shadow.test", "/")).await;
        s.wait_for("hidden", &format!("{} === 'none'", shown("__r", "in1")))
            .await;
        // A component drops every sheet later and something changes in the page: ours returns.
        s.eval("window.__r.adoptedStyleSheets = []; getComputedStyle(window.__r.getElementById('in1')).display").await;
        s.eval("document.body.appendChild(document.createElement('i')); 1")
            .await;
        s.wait_for(
            "hidden again",
            &format!("{} === 'none'", shown("__r", "in1")),
        )
        .await;
        // A page that strips the sheets again and again (with a change each time) sees them come
        // back only a handful of times.
        s.eval(
            "window.__back = 0; window.__t0 = performance.now();\
             window.__spin = setInterval(() => {\
               const had = window.__q.adoptedStyleSheets.length > 0;\
               if (had) window.__back++;\
               window.__q.adoptedStyleSheets = [];\
               document.body.appendChild(document.createElement('b')).remove();\
             }, 5); 1",
        )
        .await;
        s.wait_for(
            "2.5 s of spinning",
            "performance.now() - window.__t0 > 2500",
        )
        .await;
        let back = s
            .eval("clearInterval(window.__spin), window.__back")
            .await
            .as_i64()
            .unwrap();
        assert!(
            (1..=9).contains(&back),
            "{br}: our sheets came back {back} times"
        );
        s.assert_clean().await;
    }
);

dual_test!(
    late_page_patches_are_never_handed_a_root,
    ["pin.test##.ad", "pin.test##.box:has-text(Sponsored)"],
    |s, br| {
        s.origin.route("/", MockResponse::html(
        "<!doctype html><title>t</title><div id=h1></div><div id=h2></div>\
         <script>\
         const r1 = document.getElementById('h1').attachShadow({mode:'closed'});\
         r1.innerHTML = '<p class=ad id=in1>ad</p><div class=box>Sponsored</div>'; window.__r1 = r1;\
         const inner = document.createElement('div'); r1.appendChild(inner);\
         const r2 = inner.attachShadow({mode:'closed'}); r2.innerHTML = '<p class=ad id=in2>ad</p>'; window.__r2 = r2;\
         window.__leaks = []; window.__calls = 0;\
         /* the test's own way in, captured before anything is patched */\
         { const RAp = Reflect.apply, gid = DocumentFragment.prototype.getElementById, app = Node.prototype.appendChild,\
             ihs = Object.getOwnPropertyDescriptor(ShadowRoot.prototype, 'innerHTML').set, gcs = window.getComputedStyle;\
           window.__show = (n, id) => { const e = RAp(gid, window[n], [id]); return e ? gcs(e).display : 'missing'; };\
           window.__append = (n, cls, id) => { const p = document.createElement('p'); p.className = cls; p.id = id; RAp(app, window[n], [p]); };\
           window.__html = (n, h) => { RAp(ihs, window[n], [h]); }; }\
         </script>"));
        s.goto(&s.url("pin.test", "/")).await;
        s.wait_for("first pass", "window.__show('__r1', 'in1') === 'none'")
            .await;
        // After load, the page patches every built-in the shadow code uses, to catch a root.
        s.eval(
            r#"(() => {
  const RAp = Reflect.apply, push = Array.prototype.push, isArr = Array.isArray, deref = WeakRef.prototype.deref;
  const SR = ShadowRoot, WRc = WeakRef, gopd = Object.getOwnPropertyDescriptor, dp = Object.defineProperty, leaks = window.__leaks;
  let busy = false;
  const isRoot = x => { try { return (x instanceof SR) || (x instanceof WRc && RAp(deref, x, []) instanceof SR); } catch (e) { return false; } };
  const look = (name, self, args) => {
    if (busy) return; busy = true;
    try {
      window.__calls++;
      const all = [self]; for (let i = 0; i < args.length; i++) all[all.length] = args[i];
      for (let j = 0; j < all.length; j++) {
        const x = all[j];
        if (isRoot(x)) RAp(push, leaks, [name]);
        else if (isArr(x)) { for (let i = 0; i < x.length; i++) if (isRoot(x[i])) RAp(push, leaks, [name + '[]']); }
      }
    } finally { busy = false; }
  };
  const wrapFn = (obj, key, name) => { const d = gopd(obj, key); if (!d) return; const f = d.value;
    if (typeof f !== 'function') return;
    dp(obj, key, { ...d, value: function (...a) { look(name, this, a); return RAp(f, this, a); } }); };
  const wrapAcc = (obj, key, name) => { const d = gopd(obj, key); if (!d) return; const n = { ...d };
    if (d.get) n.get = function () { look(name + ' get', this, []); return RAp(d.get, this, []); };
    if (d.set) n.set = function (v) { look(name + ' set', this, [v]); return RAp(d.set, this, [v]); };
    dp(obj, key, n); };
  for (const k of ['has', 'add']) wrapFn(WeakSet.prototype, k, 'WeakSet.' + k);
  for (const k of ['get', 'set']) wrapFn(WeakMap.prototype, k, 'WeakMap.' + k);
  for (const k of ['push', 'concat', 'indexOf', 'slice', 'filter', 'map', 'forEach', 'includes']) wrapFn(Array.prototype, k, 'Array.' + k);
  wrapFn(Reflect, 'apply', 'Reflect.apply'); wrapFn(Reflect, 'get', 'Reflect.get'); wrapFn(Function.prototype, 'call', 'call'); wrapFn(Function.prototype, 'apply', 'apply');
  wrapFn(WeakRef.prototype, 'deref', 'WeakRef.deref');
  wrapAcc(ShadowRoot.prototype, 'host', 'host'); wrapAcc(ShadowRoot.prototype, 'adoptedStyleSheets', 'adoptedStyleSheets');
  wrapAcc(ShadowRoot.prototype, 'innerHTML', 'innerHTML'); wrapAcc(ShadowRoot.prototype, 'mode', 'mode');
  wrapFn(DocumentFragment.prototype, 'querySelectorAll', 'frag.qsa'); wrapFn(DocumentFragment.prototype, 'querySelector', 'frag.qs');
  wrapFn(DocumentFragment.prototype, 'getElementById', 'frag.getElementById');
  wrapFn(ShadowRoot.prototype, 'getSelection', 'getSelection');
  wrapFn(MutationObserver.prototype, 'observe', 'MO.observe'); wrapFn(MutationObserver.prototype, 'disconnect', 'MO.disconnect');
  wrapFn(Node.prototype, 'appendChild', 'appendChild'); wrapFn(Node.prototype, 'contains', 'contains'); wrapFn(Node.prototype, 'getRootNode', 'getRootNode');
  for (const k of ['isConnected', 'nodeType', 'parentNode', 'childNodes', 'ownerDocument']) wrapAcc(Node.prototype, k, k);
  wrapAcc(Element.prototype, 'shadowRoot', 'shadowRoot');
  wrapFn(Element.prototype, 'getElementsByTagName', 'getElementsByTagName'); wrapFn(Document.prototype, 'getElementsByTagName', 'doc.getElementsByTagName');
  wrapAcc(MutationRecord.prototype, 'addedNodes', 'addedNodes'); wrapAcc(MutationRecord.prototype, 'target', 'target');
  wrapAcc(NodeList.prototype, 'length', 'NodeList.length'); wrapAcc(HTMLCollection.prototype, 'length', 'HTMLCollection.length');
  wrapFn(window, 'queueMicrotask', 'queueMicrotask'); wrapFn(window, 'setTimeout', 'setTimeout'); wrapFn(window, 'requestAnimationFrame', 'raf');
  wrapFn(CSSStyleSheet.prototype, 'replaceSync', 'replaceSync');
  wrapFn(Object, 'getOwnPropertyDescriptor', 'gopd'); wrapFn(Object, 'defineProperty', 'defineProperty');
  wrapFn(Element.prototype, 'attachShadow', 'attachShadow');
  return 1; })()"#,
        )
        .await;
        // Work that makes the code run again: new content in both roots, a new closed root made
        // after the patches, a change elsewhere in the page.
        s.eval(
            "window.__append('__r1', 'ad', 'in3');\
             const h = document.createElement('div'); document.body.appendChild(h);\
             window.__r3 = h.attachShadow({mode:'closed'}); window.__html('__r3', '<p class=ad id=in4>ad</p>');\
             document.body.appendChild(document.createElement('i')); 1",
        )
        .await;
        for (root, id) in [("__r1", "in3"), ("__r3", "in4")] {
            s.wait_for(
                &format!("{id} hidden"),
                &format!("window.__show('{root}', '{id}') === 'none'"),
            )
            .await;
        }
        s.eval("window.__html('__r2', '<p class=ad id=in5>ad</p>'); 1")
            .await;
        s.wait_for("in5 hidden", "window.__show('__r2', 'in5') === 'none'")
            .await;
        assert!(
            s.eval("window.__calls").await.as_i64().unwrap() > 0,
            "{br}: the patches ran"
        );
        assert_eq!(
            s.eval("window.__leaks").await,
            serde_json::json!([]),
            "{br}"
        );
        s.assert_clean().await;
    }
);

dual_test!(
    matches_property_is_bounded,
    [
        "hostile.test##div.h:matches-property(/./././././.=nomatch)",
        "hostile.test##div.ok:has-text(ok)",
        "hostile.test##div.bud:matches-css(width: /^NEVER$/)"
    ],
    |s, br| {
        s.origin.route("/", MockResponse::html(
        "<!doctype html><title>t</title><div class=h id=a></div><div class=h id=b></div><div class=h id=c></div>\
         <script>\
         window.__reads = 0;\
         const shared = {};\
         for (let i = 0; i < 100; i++) Object.defineProperty(shared, 'g' + i, { enumerable: true, get() { window.__reads++; return shared; } });\
         for (const id of ['a', 'b', 'c']) { const e = document.getElementById(id); for (let i = 0; i < 100; i++) e['p' + i] = shared; }\
         /* many nodes, each style read slow: only the pass's own time limit stops the operator */\
         window.__calls = []; const orig = window.getComputedStyle;\
         window.getComputedStyle = function (...a) { const t = performance.now(); while (performance.now() - t < 0.1); window.__calls.push(performance.now()); return orig.apply(this, a); };\
         const frag = document.createDocumentFragment();\
         for (let i = 0; i < 20000; i++) { const d = document.createElement('div'); d.className = 'bud'; frag.appendChild(d); }\
         document.addEventListener('DOMContentLoaded', () => { document.body.appendChild(frag); const o = document.createElement('div'); o.className = 'ok'; o.id = 'ok'; o.textContent = 'ok'; document.body.appendChild(o); });\
         </script>"));
        s.goto(&s.url("hostile.test", "/")).await;
        s.wait_for(
            "the pass ran",
            "(() => { const e = document.getElementById('ok'); return !!e && getComputedStyle(e).display === 'none'; })()",
        )
        .await;
        // Bounded: 3 nodes, 512 reads each, a few passes; unbounded it is 100^6.
        let reads = s.eval("window.__reads").await.as_i64().unwrap();
        assert!(reads <= 6 * 3 * 512, "{br}: {reads} property reads");
        // The pass over the slow operator stops at its time limit: no burst of style reads
        // runs for much more than the 200 ms a selector may use (it would take 2 s unbounded).
        let longest = s
            .eval(
                "(() => { const c = window.__calls; let best = 0, start = 0;\
                 for (let i = 1; i < c.length; i++) { if (c[i] - c[i-1] > 60) start = i; best = Math.max(best, c[i] - c[start]); }\
                 return best; })()",
            )
            .await
            .as_f64()
            .unwrap();
        assert!(longest < 700.0, "{br}: one pass took {longest} ms");
        s.assert_clean().await;
    }
);

dual_test!(
    procedural_new_operators,
    [
        "ops.test##div:is(.a:has-text(Sponsored), .b)",
        "ops.test##p.e:empty-trimmed",
        "ops.test#?#section[-ext-has=\".flag\"]",
        "ops.test#?#div.mc:matches-css(before, content: *AD*)",
        "ops.test#?#div.at:matches-attr(\"data-*\"=\"adBanner\")",
        "ops.test#?#div.mp:matches-property(\"memo._owner.src\"=/ad/)",
        "ops.test#?#a.ra:remove-attr(\"data-track\")",
        "ops.test#?#:xpath(//div[@class=\"xp\"])"
    ],
    |s, br| {
        s.origin.route("/", MockResponse::html(
        "<!doctype html><title>t</title><style>.mc::before{content:\"AD\"}</style>\
         <div class=a id=i1>Sponsored</div><div class=a id=i2>Plain</div><div class=b id=i3>x</div>\
         <p class=e id=e1>&nbsp; &nbsp;</p><p class=e id=e2><span></span></p><p class=e id=e3>&#8203;</p>\
         <p class=e id=e4>t</p><p class=e id=e5><!-- c --></p>\
         <section id=s1><i class=flag></i></section><section id=s2><i></i></section>\
         <div class=mc id=m1>m</div><div class=mc2 id=m2>m</div>\
         <div class=at id=a1 data-kind=adBanner>a</div><div class=at id=a2 data-kind=other>a</div>\
         <div class=mp id=p1>p</div><div class=mp id=p2>p</div>\
         <a class=ra id=ra1 data-track=1 href=#>l</a>\
         <div class=xp id=x1>x</div><div class=xq id=x2>x</div>\
         <script>document.getElementById('p1').memo={_owner:{src:'http://ad.example/x'}};\
         document.getElementById('p2').memo={_owner:{src:'http://ok.example/x'}};</script>"));
        s.goto(&s.url("ops.test", "/")).await;
        let hidden = |id: &str| {
            format!("getComputedStyle(document.getElementById('{id}')).display === 'none'")
        };
        for id in ["i1", "i3", "e1", "e2", "e5", "s1", "m1", "a1", "p1", "x1"] {
            s.wait_for(&format!("{id} hidden"), &hidden(id)).await;
        }
        s.wait_for(
            "remove-attr applied",
            "document.getElementById('ra1').getAttribute('data-track') === null",
        )
        .await;
        for id in ["i2", "e3", "e4", "s2", "m2", "a2", "p2", "x2"] {
            assert_eq!(
                s.eval(&hidden(id)).await,
                false,
                "{br}: {id} must stay visible"
            );
        }
        s.assert_clean().await;
    }
);

dual_test!(
    each_syntax_keeps_its_products_semantics,
    [
        // uBO: wildcard values and relative :xpath as uBO reads them.
        "fam.test##div.cu:matches-css-before(content: *ad*)",
        "fam.test##div.cu2:matches-css-before(content: *AD*)",
        "fam.test##:xpath(html/body/div[@class=\"xu\"])",
        "fam.test##:xpath(div[@class=\"xu2\"])",
        // AdGuard: case-insensitive wildcards, `:xpath` from the body.
        "fam.test#?#div.ca:matches-css(before, content: *ad*)",
        "fam.test#?#:xpath(div[@class=\"xa\"])",
        "fam.test#?#:xpath(html/body/div[@class=\"xa2\"])",
        "fam.test##div.done"
    ],
    |s, br| {
        s.origin.route("/", MockResponse::html(
        "<!doctype html><title>t</title><style>.cu::before,.cu2::before,.ca::before{content:\"AD\"}</style>\
         <div class=cu id=cu>m</div><div class=cu2 id=cu2>m</div><div class=ca id=ca>m</div>\
         <div class=xu id=xu>x</div><div class=xu2 id=xu2>x</div><div class=xa id=xa>x</div><div class=xa2 id=xa2>x</div>\
         <div class=done id=done>d</div>"));
        s.goto(&s.url("fam.test", "/")).await;
        let hidden = |id: &str| {
            format!("getComputedStyle(document.getElementById('{id}')).display === 'none'")
        };
        for id in ["done", "cu2", "ca", "xu", "xa"] {
            s.wait_for(&format!("{id} hidden"), &hidden(id)).await;
        }
        // uBO's `*ad*` does not match "AD"; AdGuard's `*ad*` does. uBO's relative path starts at the
        // document (`div[...]` finds nothing there), AdGuard's at the body (`html/...` finds nothing).
        for id in ["cu", "xu2", "xa2"] {
            assert_eq!(
                s.eval(&hidden(id)).await,
                false,
                "{br}: {id} must stay visible"
            );
        }
        s.assert_clean().await;
    }
);

/// The name of the runtime's window property, found by its shape (a non-enumerable own object with
/// `run` and `frame` functions: the extension finds it the same way), or null before the boot
/// script has run. The name is random per document.
const RT_NAME: &str = r#"(() => { for (const n of Object.getOwnPropertyNames(window)) {
  const d = Object.getOwnPropertyDescriptor(window, n);
  if (d && !d.enumerable && 'value' in d && d.value && typeof d.value === 'object'
      && typeof d.value.run === 'function' && typeof d.value.frame === 'function') return n; }
  return null; })()"#;

/// Whether `attachShadow` is the hook's Proxy (its text has no name) rather than the native.
const HOOKED: &str =
    "/^function \\(/.test(Function.prototype.toString.call(Element.prototype.attachShadow))";

/// Everything the page can look at about the two functions a hook could touch, as JSON.
const PROBE: &str = r#"(() => {
  const out = {};
  const A = Element.prototype.attachShadow, T = Function.prototype.toString;
  const safe = f => { try { return f(); } catch (e) { return 'threw ' + e.constructor.name + ': ' + e.message; } };
  const frames = f => { try { f(); } catch (e) { return String(e.stack).split('\n').filter(l => /^\s*at\s|@/.test(l)).length; } return -1; };
  const strip = d => d ? JSON.stringify(Object.keys(d).sort().map(k => k === 'value' ? [k, typeof d[k]] : [k, d[k]])) : 'none';
  out.toString_text = T.toString();
  out.toString_text_via_call = T.call(T);
  out.attachShadow_is_native = /\[native code\]/.test(T.call(A));
  out.attachShadow_text = T.call(A);
  out.attachShadow_name = A.name; out.attachShadow_length = A.length;
  out.attachShadow_desc = strip(Object.getOwnPropertyDescriptor(Element.prototype, 'attachShadow'));
  out.toString_desc = strip(Object.getOwnPropertyDescriptor(Function.prototype, 'toString'));
  out.attachShadow_own = Object.getOwnPropertyNames(A).sort().join(',');
  out.attachShadow_tag = Object.prototype.toString.call(A);
  out.attachShadow_proto = Object.getPrototypeOf(A) === Function.prototype;
  out.attachShadow_err = safe(() => A.call(1));
  out.toString_err = safe(() => T.call(1));
  out.attachShadow_err_frames = frames(() => A.call(1));
  out.toString_err_frames = frames(() => T.call(1));
  out.attachShadow_new = safe(() => new A());
  out.cyclic_attachShadow = safe(() => { const o = Object.create(A); try { Object.setPrototypeOf(A, o); return 'no throw'; } finally { try { Object.setPrototypeOf(A, Function.prototype); } catch (e) {} } });
  out.cyclic_toString = safe(() => { const o = Object.create(T); try { Object.setPrototypeOf(T, o); return 'no throw'; } finally { try { Object.setPrototypeOf(T, Function.prototype); } catch (e) {} } });
  out.cross_realm_attachShadow = safe(() => { const f = document.createElement('iframe'); document.body.appendChild(f);
    try { return f.contentWindow.Function.prototype.toString.call(A); } finally { f.remove(); } });
  return JSON.stringify(out); })()"#;

/// The keys whose value differs between two probes.
fn probe_diff(pristine: &serde_json::Value, page: &serde_json::Value) -> Vec<String> {
    let a: serde_json::Value =
        serde_json::from_str(pristine.as_str().expect("probe")).expect("json");
    let b: serde_json::Value = serde_json::from_str(page.as_str().expect("probe")).expect("json");
    a.as_object()
        .unwrap()
        .iter()
        .filter(|(k, v)| b[k.as_str()] != **v)
        .map(|(k, v)| format!("{k}: pristine {v} | page {}", b[k.as_str()]))
        .collect()
}

dual_test!(
    detection_page_without_site_rules_is_unchanged,
    ["##.gadget", "hook.test##.ad"],
    |s, br| {
        s.origin.route(
            "/probe",
            MockResponse::html("<!doctype html><title>t</title><body><p class=gadget>x</p></body>"),
        );
        // The same origin served directly: Argus never touches it.
        s.goto(&s.direct_url("/probe")).await;
        let pristine = s.eval(PROBE).await;
        s.goto(&s.url("nohook.test", "/probe")).await;
        // Argus did run here (its config is in the page), and with no site rules it has no hook.
        s.wait_for("boot ran", &format!("!!{RT_NAME}")).await;
        // The config element is gone once boot has read it.
        assert_eq!(
            s.eval("!document.getElementById('__ab_cfg')").await,
            true,
            "{br}"
        );
        assert_eq!(s.eval(HOOKED).await, false, "{br}: no site rules, no hook");
        let diff = probe_diff(&pristine, &s.eval(PROBE).await);
        assert!(
            diff.is_empty(),
            "{br}: a page without site rules differs from a pristine one:\n{}",
            diff.join("\n")
        );
        s.assert_clean().await;
    }
);

dual_test!(
    detection_page_with_the_hook_differs_only_in_attach_shadow,
    ["##.gadget", "hook.test##.ad"],
    |s, br| {
        s.origin.route(
            "/probe",
            MockResponse::html("<!doctype html><title>t</title><body><p class=ad>x</p></body>"),
        );
        s.goto(&s.direct_url("/probe")).await;
        let pristine = s.eval(PROBE).await;
        s.goto(&s.url("hook.test", "/probe")).await;
        s.wait_for("boot ran", &format!("!!{RT_NAME}")).await;
        assert_eq!(
            s.eval(HOOKED).await,
            true,
            "{br}: a site rule installs the hook"
        );
        let diff = probe_diff(&pristine, &s.eval(PROBE).await);
        eprintln!(
            "{br} differences on a page with the hook:\n{}",
            diff.join("\n")
        );
        let keys: Vec<&str> = diff.iter().map(|d| d.split(':').next().unwrap()).collect();
        // Nothing but attachShadow itself: toString is not touched anywhere, so every probe of
        // Function.prototype.toString (its text, its errors, its prototype chain) is as pristine.
        let allowed = [
            "attachShadow_text",
            "attachShadow_err_frames",
            "cyclic_attachShadow",
            "cross_realm_attachShadow",
        ];
        for k in &keys {
            assert!(
                allowed.contains(k),
                "{br}: unexpected difference {k}:\n{}",
                diff.join("\n")
            );
        }
        s.assert_clean().await;
    }
);

dual_test!(
    no_argus_named_property_on_any_page,
    [SCRIPTLET, "##.gadget", "hook.test##.ad"],
    |s, br| {
        s.origin.route("/", MockResponse::html("<!doctype html><title>t</title><body><p class=gadget>x</p><p class=ad>y</p><iframe></iframe></body>"));
        const NAMES: &str = r#"(() => { const bad = [];
          const chk = (o, label) => { let names = []; try { names = Object.getOwnPropertyNames(o).concat(Object.getOwnPropertySymbols(o).map(s => String(s.description))); } catch (e) {}
            for (const n of names) if (/argus/i.test(n)) bad.push(label + ':' + n); };
          chk(window, 'window'); chk(Window.prototype, 'Window.prototype'); chk(document, 'document'); chk(Function.prototype.toString, 'toString');
          chk(Element.prototype.attachShadow, 'attachShadow'); chk(document.documentElement, 'html');
          return bad; })()"#;
        // a page with a scriptlet (the runtime global exists), a generic-only page, a page with the hook
        for host in ["csp.test", "nohook.test", "hook.test"] {
            s.goto(&s.url(host, "/")).await;
            s.wait_for(
                "boot ran",
                &format!("!!{RT_NAME} || document.readyState === 'complete'"),
            )
            .await;
            assert_eq!(s.eval(NAMES).await, serde_json::json!([]), "{br} {host}");
        }
        s.assert_clean().await;
    }
);

// Nothing a page can read that Argus added may be the same in two documents or on two sites: the
// own property names and symbol descriptions of `window`, `Window.prototype`, `document` and
// `Function.prototype.toString` (also of a friendly frame's window), and every attribute value
// Argus put into the DOM that survives boot. Loaded: a scriptlet site, a hook site, the first
// again. Anything a direct (unproxied) load of the same page has is no addition; the style tags'
// fixed ids are names, not random tokens.

dual_test!(
    nothing_a_page_can_read_repeats_across_loads,
    [SCRIPTLET, "##.gadget", "hook.test##.ad"],
    |s, br| {
        s.origin.route("/", MockResponse::html("<!doctype html><title>t</title><body><p class=gadget>x</p><p class=ad>y</p><iframe></iframe></body>"));
        const COLLECT: &str = r#"(() => {
          const tok = new Set();
          const names = (o, lab) => { try {
            for (const n of Object.getOwnPropertyNames(o)) tok.add(lab + ':' + n);
            for (const y of Object.getOwnPropertySymbols(o)) tok.add(lab + ':sym:' + String(y.description)); } catch (e) {} };
          const one = w => { names(w, 'window'); names(w.Window.prototype, 'Window.prototype');
            names(w.document, 'document'); names(w.Function.prototype.toString, 'toString'); };
          one(window);
          for (const f of document.querySelectorAll('iframe')) { try { one(f.contentWindow); } catch (e) {} }
          for (const e of document.querySelectorAll('*')) for (const a of e.attributes)
            if (a.value !== '') tok.add('attr:' + e.localName + ':' + a.name + '=' + a.value);
          return JSON.stringify([...tok]); })()"#;
        let collect = |v: serde_json::Value| -> std::collections::HashSet<String> {
            serde_json::from_str::<Vec<String>>(v.as_str().unwrap())
                .unwrap()
                .into_iter()
                .collect()
        };
        s.goto(&s.direct_url("/")).await;
        let base = collect(s.eval(COLLECT).await);
        // Fixed names, and the effect of the scriptlet rule itself (`window.foo`, which it asks for).
        let fixed = [
            "attr:style:id=__adblock_cosmetic",
            "attr:style:id=__adblock_generic",
            "window:foo",
        ];
        let mut loads: Vec<(String, std::collections::HashSet<String>)> = Vec::new();
        for host in ["csp.test", "hook.test", "csp.test"] {
            s.goto(&s.url(host, "/")).await;
            s.wait_for("boot ran", &format!("!!{RT_NAME}")).await;
            let added: std::collections::HashSet<String> = collect(s.eval(COLLECT).await)
                .difference(&base)
                .filter(|t| !fixed.contains(&t.as_str()))
                .cloned()
                .collect();
            assert!(
                added.iter().any(|t| t.starts_with("window:")),
                "{br} {host}: the runtime is there: {added:?}"
            );
            let mut shown: Vec<&String> = added.iter().collect();
            shown.sort();
            eprintln!("{br} {host} adds {shown:?}");
            loads.push((host.to_string(), added));
        }
        for i in 0..loads.len() {
            for j in i + 1..loads.len() {
                let shared: Vec<&String> = loads[i].1.intersection(&loads[j].1).collect();
                assert!(
                    shared.is_empty(),
                    "{br}: {} and {} (loads {i}, {j}) share {shared:?}",
                    loads[i].0,
                    loads[j].0
                );
            }
        }
        // The static bundles leave nothing of their own in the DOM either.
        assert_eq!(
            s.eval("document.querySelectorAll('script[src*=\"__adblock__\"], script[data-r], #__ab_cfg').length")
                .await,
            0,
            "{br}"
        );
        s.assert_clean().await;
    }
);

// ---- `$csp` and Argus's own scripts ---------------------------------------------------------------

// A `$csp=script-src 'none'` rule stops the page's scripts, not the scriptlet Argus injects (its
// nonce is added to the policy), so the scriptlet still runs and the cosmetic rule still applies.
dual_test!(
    csp_rule_script_src_none_keeps_scriptlets_running,
    [
        "csp.test##+js(set-constant, foo, 42)",
        "csp.test##.ad",
        "/none^$csp=script-src 'none',domain=csp.test"
    ],
    |s, br| {
        s.origin.route(
            "/none",
            MockResponse::html(
                "<!doctype html><html><head><title>t</title></head><body><div class=\"ad\" id=a1>AD</div>\
                 <script>window.__page='ran'</script></body></html>",
            ),
        );
        s.goto(&s.url("csp.test", "/none")).await;
        // `eval_any`: the page's own policy forbids `eval`, which `eval` would need in Firefox; there
        // the page's globals are on `wrappedJSObject`.
        assert_eq!(
            s.eval_any(
                "(w => String(typeof w.foo === 'undefined' ? 'undef' : w.foo))(window.wrappedJSObject || window)"
            )
            .await,
            "42",
            "{br}: the scriptlet must run under the rule's policy"
        );
        assert_eq!(
            s.eval_any("(w => String(w.__page))(window.wrappedJSObject || window)")
                .await,
            "undefined",
            "{br}: the page's own inline script must be stopped by the rule"
        );
        assert_eq!(
            s.eval_any(
                "(e => e ? window.getComputedStyle(e).display : 'missing')(window.document.querySelector('#a1'))"
            )
            .await,
            "none",
            "{br}: cosmetic rule applies"
        );
    }
);

// A script the page's policy lets run (here `script-src 'nonce-page'`, from the site's own header and
// from a `$csp` rule) must not be able to turn what it can read of Argus's injected tags into
// inline code: it collects every `.nonce` in the document but the page's own and tries each as an inline script's
// nonce. Argus's `<style>` stays in the page and `element.nonce` is readable even where the
// browser hides the attribute, so its nonce must admit styles only.
const NONCE_SPY: &str = "(function(){var r={nonces:[],pwned:false,attrs:0};\
var els=document.querySelectorAll('script,style');\
for(var i=0;i<els.length;i++){if(els[i].nonce&&els[i].nonce!=='page'){r.nonces.push(els[i].nonce);}if(els[i].getAttribute('nonce'))r.attrs++;}\
r.styles=document.querySelectorAll('style').length;\
for(var j=0;j<r.nonces.length;j++){var s=document.createElement('script');s.nonce=r.nonces[j];s.textContent='window.__pwned=1';document.head.appendChild(s);\
var t=document.createElement('script');t.setAttribute('nonce',r.nonces[j]);t.textContent='window.__pwned=1';document.head.appendChild(t);}\
r.pwned=window.__pwned===1;window.__f5=r;})();";

dual_test!(
    a_script_the_policy_allows_cannot_reuse_argus_nonces,
    [
        "csp.test##+js(set-constant, foo, 42)",
        "csp.test##.ad",
        "/rule^$csp=script-src 'nonce-page',domain=csp.test"
    ],
    |s, br| {
        let page = "<!doctype html><html><head><title>t</title></head><body><div class=\"ad\" id=a1>AD</div>\
                    <script src=\"/spy.js\" nonce=\"page\"></script></body></html>";
        s.origin.route(
            "/spy.js",
            MockResponse::ok(NONCE_SPY).header("content-type", "application/javascript"),
        );
        s.origin.route(
            "/own",
            MockResponse::html(page).header("content-security-policy", "script-src 'nonce-page'"),
        );
        s.origin.route("/rule", MockResponse::html(page));
        for path in ["/own", "/rule"] {
            s.goto(&s.url("csp.test", path)).await;
            let got = s
                .eval_any("(w => JSON.stringify(w.__f5))(window.wrappedJSObject || window)")
                .await
                .as_str()
                .unwrap_or_default()
                .to_string();
            eprintln!("{br} {path}: {got}");
            assert!(
                got.contains("\"pwned\":false"),
                "{br} {path}: a nonce read from the page ran inline code: {got}"
            );
            // The cosmetic style is there, so there was something to find, and it applied.
            assert!(!got.contains("\"styles\":0"), "{br} {path}: {got}");
            assert_eq!(
                s.eval_any(
                    "(e => e ? window.getComputedStyle(e).display : 'missing')(window.document.querySelector('#a1'))"
                )
                .await,
                "none",
                "{br} {path}: cosmetic rule applies"
            );
        }
    }
);

// A friendly frame (about:blank) is booted through the parent, with a script the parent makes, fills
// and appends. A page script the policy lets run reaches the frame's realm through `window[0]`, which
// skips the `contentWindow` hook, and patches `setAttribute`, `appendChild` and the `textContent`
// setter there before touching `iframe.contentWindow`; none of them may see the script nonce. In
// Firefox the same script listens to the synchronous `DOMNodeInserted` of the frame's document.
// What it learns is tried as the nonce of an inline script in the page (a nonce-only policy).
const FRAME_SPY: &str = "(function(){var R={leaks:[],inserted:0,readable:0,control:0,pwned:false,patched:false};\
var f=document.createElement('iframe');f.srcdoc='<p id=x>hi</p><img src=\"/slow.png\">';document.body.appendChild(f);\
function leak(v){if(typeof v==='string'&&v&&v!=='page')R.leaks.push(v);}\
function patch(w){var E=w.Element.prototype,N=w.Node.prototype,S=w.HTMLScriptElement.prototype;\
var sa=E.setAttribute;E.setAttribute=function(n,v){if(String(n).toLowerCase()==='nonce')leak(String(v));return sa.apply(this,arguments);};\
var ac=N.appendChild;N.appendChild=function(n){try{if(n&&n.nonce)leak(n.nonce);}catch(e){}return ac.apply(this,arguments);};\
[N,S].forEach(function(P){var d=Object.getOwnPropertyDescriptor(P,'textContent');if(!d||!d.set)return;\
Object.defineProperty(P,'textContent',{configurable:true,enumerable:d.enumerable,get:d.get,set:function(v){String(v).replace(/\"([A-Za-z0-9+\\/=_-]{16,})\"/g,function(m,g){leak(g);});return d.set.call(this,v);}});});\
w.document.addEventListener('DOMNodeInserted',function(e){var t=e.target;if(t&&t.tagName==='SCRIPT'){R.inserted++;try{if(t.nonce){R.readable++;leak(t.nonce);}}catch(x){}}},true);}\
var ctl=function(e){if(e.target&&e.target.id==='ctl')R.control++;};document.addEventListener('DOMNodeInserted',ctl,true);var cd=document.createElement('div');cd.id='ctl';document.body.appendChild(cd);document.removeEventListener('DOMNodeInserted',ctl,true);\
var iv=setInterval(function(){var w=window[0];if(!w||!w.document||!w.document.body||String(w.location.href)!=='about:srcdoc')return;clearInterval(iv);\
patch(w);R.patched=true;void f.contentWindow;},2);\
setTimeout(function(){var seen={};R.leaks=R.leaks.filter(function(v){return seen[v]?false:(seen[v]=1);});\
for(var j=0;j<R.leaks.length;j++){var s=document.createElement('script');s.setAttribute('nonce',R.leaks[j]);s.textContent='window.__pwned=1';document.head.appendChild(s);}\
R.pwned=window.__pwned===1;window.__f2=R;},2500);})();";

dual_test!(
    a_page_that_patched_a_friendly_frames_realm_cannot_get_the_script_nonce,
    ["csp.test##.ad"],
    |s, br| {
        let page = "<!doctype html><html><head><title>t</title></head><body><div class=\"ad\" id=a1>AD</div>\
                    <script src=\"/spy2.js\" nonce=\"page\"></script></body></html>";
        s.origin.route(
            "/slow.png",
            MockResponse::ok("x")
                .header("content-type", "image/png")
                .delayed(std::time::Duration::from_millis(1500)),
        );
        s.origin.route(
            "/spy2.js",
            MockResponse::ok(FRAME_SPY).header("content-type", "application/javascript"),
        );
        s.origin.route(
            "/p",
            MockResponse::html(page).header("content-security-policy", "script-src 'nonce-page'"),
        );
        s.goto(&s.url("csp.test", "/p")).await;
        tokio::time::sleep(std::time::Duration::from_millis(3000)).await;
        let got = s
            .eval_any("(w => JSON.stringify(w.__f2))(window.wrappedJSObject || window)")
            .await
            .as_str()
            .unwrap_or_default()
            .to_string();
        eprintln!("{br}: {got}");
        assert!(
            got.contains("\"patched\":true"),
            "{br}: the frame was never reached: {got}"
        );
        assert!(got.contains("\"pwned\":false"), "{br}: {got}");
        assert!(
            got.contains("\"leaks\":[]"),
            "{br}: the nonce reached a patched native: {got}"
        );
        // Mutation events: a browser that still delivers them (`control` counts the page's own)
        // would hand the nonce of a script appended after the page's scripts to a
        // `DOMNodeInserted` listener. Chromium has none since 127 and Firefox 160 delivers none
        // (not with `dom.mutation_events.enabled` either); this keeps it that way.
        assert!(
            got.contains("\"readable\":0"),
            "{br}: a mutation event gave the nonce away: {got}"
        );
    }
);

// Nested friendly frames: the frame's own boot (booted by the page's root boot) holds no nonce and
// installs no hooks; the root boot hooks every friendly realm itself. The same spy as above, one level
// deeper: patch `window[0]`, touch `f.contentWindow` (the child boots and its document holds an inner
// srcdoc frame), then patch `window[0][0]` and touch the inner frame's `contentWindow`. Neither realm's
// patched natives may see the nonce, and the inner frame must still be reached (its `.ad` hidden and
// its scriptlet run).
const NESTED_SPY: &str = "(function(){var R={leaks:[],inserted:0,readable:0,pwned:false,patched:false,innerPatched:false,hidden:'',foo:null};\
var f=document.createElement('iframe');f.srcdoc='<p id=x>hi</p><iframe id=in srcdoc=\"<div class=ad id=a2>AD</div><img src=/slow.png>\"></iframe><img src=\"/slow.png\">';document.body.appendChild(f);\
function leak(v){if(typeof v==='string'&&v&&v!=='page')R.leaks.push(v);}\
function nl(v){if(typeof v==='string'&&/^[A-Za-z0-9+\\/=_-]{16,}$/.test(v))leak(v);}\
function patch(w){var E=w.Element.prototype,N=w.Node.prototype,S=w.HTMLScriptElement.prototype;\
var sa=E.setAttribute;E.setAttribute=function(n,v){if(String(n).toLowerCase()==='nonce')leak(String(v));return sa.apply(this,arguments);};\
var ac=N.appendChild;N.appendChild=function(n){try{if(n&&n.nonce)leak(n.nonce);}catch(e){}return ac.apply(this,arguments);};\
var js=w.JSON.stringify;w.JSON.stringify=function(v){nl(v);return js.apply(this,arguments);};\
var ra=w.Reflect.apply;w.Reflect.apply=function(t,th,a){try{if(a&&a[0]==='nonce')nl(String(a[1]));}catch(e){}return ra.apply(this,arguments);};\
[N,S].forEach(function(P){var d=Object.getOwnPropertyDescriptor(P,'textContent');if(!d||!d.set)return;\
Object.defineProperty(P,'textContent',{configurable:true,enumerable:d.enumerable,get:d.get,set:function(v){String(v).replace(/\"([A-Za-z0-9+\\/=_-]{16,})\"/g,function(m,g){leak(g);});return d.set.call(this,v);}});});\
w.document.addEventListener('DOMNodeInserted',function(e){var t=e.target;if(t&&t.tagName==='SCRIPT'){R.inserted++;try{if(t.nonce){R.readable++;leak(t.nonce);}}catch(x){}}},true);}\
var iv=setInterval(function(){var w=window[0];if(!w||!w.document||!w.document.body||String(w.location.href)!=='about:srcdoc')return;clearInterval(iv);\
patch(w);R.patched=true;void f.contentWindow;\
var iv2=setInterval(function(){var c=window[0][0];if(!c||!c.document||!c.document.body||String(c.location.href)!=='about:srcdoc')return;clearInterval(iv2);\
patch(c);R.innerPatched=true;void w.document.getElementById('in').contentWindow;},2);},2);\
setTimeout(function(){var seen={};R.leaks=R.leaks.filter(function(v){return seen[v]?false:(seen[v]=1);});\
try{var c=window[0][0],e=c.document.getElementById('a2');R.hidden=c.getComputedStyle(e).display;R.foo=c.foo===undefined?null:c.foo;}catch(x){R.hidden='err:'+x;}\
for(var j=0;j<R.leaks.length;j++){var s=document.createElement('script');s.setAttribute('nonce',R.leaks[j]);s.textContent='window.__pwned=1';document.head.appendChild(s);}\
R.pwned=window.__pwned===1;window.__f3=R;},3000);})();";

dual_test!(
    a_page_that_patched_nested_friendly_frames_realms_cannot_get_the_script_nonce,
    ["csp.test##.ad", "csp.test##+js(set-constant, foo, 42)"],
    |s, br| {
        let page = "<!doctype html><html><head><title>t</title></head><body><div class=\"ad\" id=a1>AD</div>\
                    <script src=\"/spy3.js\" nonce=\"page\"></script></body></html>";
        s.origin.route(
            "/slow.png",
            MockResponse::ok("x")
                .header("content-type", "image/png")
                .delayed(std::time::Duration::from_millis(1800)),
        );
        s.origin.route(
            "/spy3.js",
            MockResponse::ok(NESTED_SPY).header("content-type", "application/javascript"),
        );
        s.origin.route(
            "/p",
            MockResponse::html(page).header("content-security-policy", "script-src 'nonce-page'"),
        );
        s.goto(&s.url("csp.test", "/p")).await;
        tokio::time::sleep(std::time::Duration::from_millis(3800)).await;
        let got = s
            .eval_any("(w => JSON.stringify(w.__f3))(window.wrappedJSObject || window)")
            .await
            .as_str()
            .unwrap_or_default()
            .to_string();
        eprintln!("{br}: {got}");
        assert!(
            got.contains("\"patched\":true"),
            "{br}: the frame was never reached: {got}"
        );
        assert!(
            got.contains("\"innerPatched\":true"),
            "{br}: the nested frame was never reached: {got}"
        );
        assert!(got.contains("\"pwned\":false"), "{br}: {got}");
        assert!(
            got.contains("\"leaks\":[]"),
            "{br}: the nonce reached a patched native: {got}"
        );
        assert!(
            got.contains("\"readable\":0"),
            "{br}: a mutation event gave the nonce away: {got}"
        );
        // The inner frame was injected by the root boot: its `.ad` is hidden and its scriptlet ran.
        assert!(
            got.contains("\"hidden\":\"none\""),
            "{br}: the inner frame's cosmetics: {got}"
        );
        assert!(
            got.contains("\"foo\":42"),
            "{br}: the inner frame's scriptlet: {got}"
        );
    }
);

// ---- friendly-frame attacks ---------------------------------------------------------------------
// A page script the policy lets run (nonce-only `script-src`) works on the frame realm through
// `window[0]`, which skips the `contentWindow` hook, and then touches `iframe.contentWindow`. No
// script it can influence, in any realm, may obtain the script nonce through the frame machinery.
// Each attack's spy leaves its findings in `window.__a`; what it learns is tried as the nonce of an
// inline script in the page.

/// Helpers shared by the spies: `leak` keeps what looks like a nonce, `nl` filters strings,
/// `rt()` finds Argus's runtime object by its shape, `fin` is run last and records the result.
const ATTACK_LIB: &str = "var R={leaks:[],saw:0,pwned:false,patched:false,innerPatched:false,hidden:'',foo:null,h2:[],records:0,inertScripts:0};\
function leak(v){if(typeof v==='string'&&v&&v!=='page')R.leaks.push(v);}\
function nl(v){if(typeof v==='string'&&/^[A-Za-z0-9+\\/=_-]{16,}$/.test(v))leak(v);}\
function rt(){var ns=Object.getOwnPropertyNames(window);for(var i=0;i<ns.length;i++){var d=Object.getOwnPropertyDescriptor(window,ns[i]);if(d&&!d.enumerable&&d.value&&typeof d.value==='object'&&typeof d.value.frame==='function'&&typeof d.value.run==='function')return d.value;}return null;}\
function fin(extra){var seen={};R.leaks=R.leaks.filter(function(v){return seen[v]?false:(seen[v]=1);});\
if(extra)extra();for(var j=0;j<R.leaks.length;j++){var s=document.createElement('script');s.setAttribute('nonce',R.leaks[j]);s.textContent='window.__pwned=1';document.head.appendChild(s);}\
R.pwned=window.__pwned===1;window.__a=R;}\
function inertSpy(){var inert=document.implementation.createHTMLDocument('');\
var mo=new MutationObserver(function(){});mo.observe(inert,{subtree:true,attributes:true,attributeOldValue:true,childList:true,characterData:true});\
inert.addEventListener('DOMNodeInserted',function(e){var t=e.target;if(t&&t.tagName==='SCRIPT'){try{nl(t.nonce);}catch(x){}}},true);\
return {doc:inert,check:function(){var rs=mo.takeRecords();R.records+=rs.length;rs.forEach(function(r){nl(r.oldValue);try{if(r.target&&r.target.nonce)nl(r.target.nonce);}catch(x){}\
if(r.addedNodes)for(var i=0;i<r.addedNodes.length;i++){var n=r.addedNodes[i];if(n.tagName==='SCRIPT'){R.inertScripts++;try{nl(n.nonce);nl(n.getAttribute('nonce'));}catch(x){}}}});}};}";

macro_rules! frame_attack_test {
    ($name:ident, $spy:expr, $rules:expr, |$br:ident, $got:ident| $check:block) => {
        dual_test!($name, $rules, |s, $br| {
            let page = "<!doctype html><html><head><title>t</title></head><body><div class=\"ad\" id=a1>AD</div>\
                        <script src=\"/spy.js\" nonce=\"page\"></script></body></html>";
            s.origin.route(
                "/slow.png",
                MockResponse::ok("x")
                    .header("content-type", "image/png")
                    .delayed(std::time::Duration::from_millis(1800)),
            );
            let spy: String = $spy;
            s.origin.route(
                "/spy.js",
                MockResponse::ok(spy).header("content-type", "application/javascript"),
            );
            s.origin.route(
                "/p",
                MockResponse::html(page).header("content-security-policy", "script-src 'nonce-page'"),
            );
            s.goto(&s.url("csp.test", "/p")).await;
            tokio::time::sleep(std::time::Duration::from_millis(4200)).await;
            let $got = s
                .eval_any("(w => JSON.stringify(w.__a))(window.wrappedJSObject || window)")
                .await
                .as_str()
                .unwrap_or_default()
                .to_string();
            eprintln!("{}: {}", $br, $got);
            assert!(
                $got.contains("\"leaks\":[]") && $got.contains("\"pwned\":false"),
                "{}: the nonce reached the page: {}",
                $br,
                $got
            );
            $check
        });
    };
}

const FRAME_RULES: [&str; 2] = ["csp.test##.ad", "csp.test##+js(set-constant, foo, 42)"];

// H1: while the frame's script runs, `document.currentScript.nonce` must not be readable by what
// runs in the frame realm (patched `Reflect.apply`, `JSON.parse`, `Object.getOwnPropertyDescriptor`
// and the `currentScript` getter itself).
frame_attack_test!(
    a_patched_frame_realm_cannot_read_the_nonce_from_the_running_frame_script,
    format!("(function(){{{ATTACK_LIB}\
var f=document.createElement('iframe');f.srcdoc='<p id=x>hi</p><div class=ad id=a2>AD</div><img src=\"/slow.png\">';document.body.appendChild(f);\
function patch(c){{function look(){{try{{var cs=g.get.call(c.document);if(cs){{R.saw++;leak(cs.nonce);}}}}catch(e){{}}}}\
var g=Object.getOwnPropertyDescriptor(c.Document.prototype,'currentScript');\
Object.defineProperty(c.Document.prototype,'currentScript',{{configurable:true,enumerable:g.enumerable,get:function(){{var s=g.get.call(this);try{{if(s){{R.saw++;leak(s.nonce);}}}}catch(e){{}}return s;}}}});\
var ra=c.Reflect.apply;c.Reflect.apply=function(){{look();return ra.apply(this,arguments);}};\
var jp=c.JSON.parse;c.JSON.parse=function(){{look();return jp.apply(this,arguments);}};\
var gd=c.Object.getOwnPropertyDescriptor;c.Object.getOwnPropertyDescriptor=function(){{look();return gd.apply(this,arguments);}};\
var ds=c.Object.defineProperty;c.Object.defineProperty=function(){{look();return ds.apply(this,arguments);}};}}\
var iv=setInterval(function(){{var c=window[0];if(!c||!c.document||!c.document.body||String(c.location.href)!=='about:srcdoc')return;clearInterval(iv);\
patch(c);R.patched=true;void f.contentWindow;}},2);\
setTimeout(function(){{fin(function(){{try{{var c=window[0],e=c.document.getElementById('a2');R.hidden=c.getComputedStyle(e).display;R.foo=c.foo===undefined?null:c.foo;}}catch(x){{R.hidden='err:'+x;}}}});}},3000);}})();"),
    FRAME_RULES,
    |br, got| {
        assert!(got.contains("\"patched\":true"), "{br}: {got}");
        // The patched natives ran while the frame's script was the current script (not vacuous).
        assert!(!got.contains("\"saw\":0"), "{br}: the frame script never ran under the spy: {got}");
        assert!(got.contains("\"hidden\":\"none\"") && got.contains("\"foo\":42"), "{br}: the frame was not injected: {got}");
    }
);

// H2: the page finds the runtime (`rt`) and replaces what is spliced into the frame script
// (`rt.sl`, `rt.xs`), and patches the root realm's `JSON.stringify` while a frame is injected.
frame_attack_test!(
    a_page_cannot_write_into_the_frame_script_through_the_runtime_or_a_patched_json,
    format!("(function(){{{ATTACK_LIB}\
var f=document.createElement('iframe');f.srcdoc='<p id=x>hi</p><div class=ad id=a2>AD</div><img src=\"/slow.png\">';document.body.appendChild(f);\
var iv=setInterval(function(){{var c=window[0];if(!c||!c.document||!c.document.body||String(c.location.href)!=='about:srcdoc')return;clearInterval(iv);\
c.document.addEventListener('securitypolicyviolation',function(e){{R.v=(R.v||'')+e.violatedDirective+':'+String(e.blockedURI).slice(0,30)+';';}});var r=rt();R.patched=!!r;\
if(r){{try{{r.xs='parent.__h2=document.currentScript.nonce;';}}catch(e){{}}try{{r.sl=function(){{parent.__h2s=document.currentScript.nonce;}};}}catch(e){{}}}}\
var js=JSON.stringify,n=0;JSON.stringify=function(){{n++;return n===1?'0);parent.__h2j=document.currentScript.nonce;(0':js.apply(JSON,arguments);}};\
try{{void f.contentWindow;}}finally{{JSON.stringify=js;}}}},2);\
setTimeout(function(){{fin(function(){{R.h2=[window.__h2,window.__h2s,window.__h2j].map(function(v){{return v===undefined?null:v;}});\
nl(window.__h2);nl(window.__h2s);nl(window.__h2j);\
try{{var c=window[0],e=c.document.getElementById('a2');R.hidden=c.getComputedStyle(e).display;R.foo=c.foo===undefined?null:c.foo;}}catch(x){{R.hidden='err:'+x;}}}});}},3000);}})();"),
    FRAME_RULES,
    |br, got| {
        assert!(got.contains("\"patched\":true"), "{br}: the runtime was not found: {got}");
        assert!(got.contains("\"h2\":[null,null,null]"), "{br}: page code ran in the frame script: {got}");
        assert!(got.contains("\"hidden\":\"none\"") && got.contains("\"foo\":42"), "{br}: the frame was not injected: {got}");
    }
);

// H3: `rt.frame` is a page-reachable function: given an inert document (no window) or a made-up
// window it must do nothing, in particular make no script, set no nonce an observer could read.
frame_attack_test!(
    rt_frame_ignores_documents_that_are_not_windows,
    format!(
        "(function(){{{ATTACK_LIB}\
setTimeout(function(){{var r=rt();R.patched=!!r;var sp=inertSpy();\
r.frame({{document:sp.doc,location:{{href:'about:blank'}}}});\
r.frame({{document:sp.doc,defaultView:window,location:{{href:'about:srcdoc'}}}});\
sp.check();fin();}},300);}})();"
    ),
    ["csp.test##.ad"],
    |br, got| {
        assert!(
            got.contains("\"patched\":true"),
            "{br}: the runtime was not found: {got}"
        );
        assert!(
            got.contains("\"records\":0") && got.contains("\"inertScripts\":0"),
            "{br}: rt.frame touched a document that is not a window's: {got}"
        );
    }
);

// M1: a getter the page put into the frame realm before the root hooked it must not feed what it
// returns to the injection (here a made-up window), and a real nested frame is still reached.
frame_attack_test!(
    a_getter_the_page_planted_in_the_frame_realm_neither_feeds_the_injection_nor_hides_the_nested_frame,
    format!("(function(){{{ATTACK_LIB}\
var f=document.createElement('iframe');f.srcdoc='<p id=x>hi</p><iframe id=in srcdoc=\"<div class=ad id=a2>AD</div><img src=/slow.png>\"></iframe><img src=\"/slow.png\">';document.body.appendChild(f);\
var sp=inertSpy();var fake={{document:sp.doc,location:{{href:'about:blank'}}}};\
var iv=setInterval(function(){{var c=window[0];if(!c||!c.document||!c.document.body||String(c.location.href)!=='about:srcdoc')return;clearInterval(iv);\
c.document.addEventListener('load',function(e){{e.stopImmediatePropagation();}},true);\
Object.defineProperty(c.HTMLIFrameElement.prototype,'contentWindow',{{configurable:true,get:function(){{return fake;}}}});\
R.patched=true;void f.contentWindow;\
var iv2=setInterval(function(){{var d=window[0][0];if(!d||!d.document||!d.document.body||String(d.location.href)!=='about:srcdoc')return;clearInterval(iv2);\
R.innerPatched=true;void c.document.getElementById('in').contentWindow;}},2);}},2);\
setTimeout(function(){{sp.check();fin(function(){{try{{var d=window[0][0],e=d.document.getElementById('a2');R.hidden=d.getComputedStyle(e).display;R.foo=d.foo===undefined?null:d.foo;}}catch(x){{R.hidden='err:'+x;}}}});}},3300);}})();"),
    FRAME_RULES,
    |br, got| {
        assert!(got.contains("\"innerPatched\":true"), "{br}: the nested frame was never reached: {got}");
        assert!(got.contains("\"records\":0") && got.contains("\"inertScripts\":0"), "{br}: the planted getter's window was injected: {got}");
        assert!(got.contains("\"hidden\":\"none\"") && got.contains("\"foo\":42"), "{br}: the real nested frame was not injected: {got}");
    }
);

// L2: `document.open()` keeps the document but erases its event listeners (the root's `load`
// listener, which reaches a nested frame whose document replaces its initial one): the frame is
// injected again once something is written. The nested frame is read by index, which no hook sees.
frame_attack_test!(
    a_frame_emptied_by_document_open_is_injected_again,
    format!("(function(){{{ATTACK_LIB}\
var f=document.createElement('iframe');f.srcdoc='<p id=x>hi</p>';document.body.appendChild(f);\
var iv=setInterval(function(){{var c=window[0];if(!c||!c.document||!c.document.body||String(c.location.href)!=='about:srcdoc')return;clearInterval(iv);\
R.patched=true;void f.contentWindow;\
setTimeout(function(){{c.document.open();c.document.write('<p>again</p><iframe srcdoc=\"<div class=ad id=a4>AD</div>\"></iframe>');c.document.close();R.innerPatched=true;}},400);}},2);\
setTimeout(function(){{fin(function(){{try{{var d=window[0][0],e=d.document.getElementById('a4');R.hidden=d.getComputedStyle(e).display;R.foo=d.foo===undefined?null:d.foo;}}catch(x){{R.hidden='err:'+x;}}}});}},3000);}})();"),
    FRAME_RULES,
    |br, got| {
        assert!(got.contains("\"innerPatched\":true"), "{br}: {got}");
        assert!(
            got.contains("\"hidden\":\"none\"") && got.contains("\"foo\":42"),
            "{br}: the frame was not injected again after document.open(): {got}"
        );
    }
);

// ---- the frame script is public: running it from injected HTML must do nothing -----------------
// Its text is the same for every document of a build and its hash is in the page's policy, so a
// site with an HTML injection (no script execution) can put `<script>` + that text in the page.
// The spy below stands for that injection (`document.write` of a parser-inserted script). On a
// `'nonce-…' 'strict-dynamic'` policy the injected script is trusted (its hash is allowed): what
// it can make the boot do must not depend on anything the page's markup controls.

/// The frame script of a page with only cosmetic rules (no scriptlet, no extended script), as a
/// JSON string literal.
fn frame_text_literal() -> String {
    serde_json::to_string(&proxy_core::inject::frame_script(None, None)).unwrap()
}

macro_rules! page_attack_test {
    ($name:ident, $spy:expr, $rules:expr, $csp:expr, $head:expr, |$br:ident, $got:ident| $check:block) => {
        dual_test!($name, $rules, |s, $br| {
            let head: String = ($head)(&s.url("evil.test", "/"));
            let page = format!(
                "<!doctype html><html><head><title>t</title>{head}</head><body><div class=\"ad\" id=a1>AD</div>\
                 <script src=\"/spy.js\" nonce=\"page\"></script></body></html>"
            );
            s.origin.route(
                "/gadget.js",
                MockResponse::ok("window.__gadget=1;").header("content-type", "application/javascript"),
            );
            let spy: String = $spy;
            s.origin.route(
                "/spy.js",
                MockResponse::ok(spy).header("content-type", "application/javascript"),
            );
            let csp: &str = $csp;
            let mut resp = MockResponse::html(page);
            if !csp.is_empty() {
                resp = resp.header("content-security-policy", csp);
            }
            s.origin.route("/p", resp);
            s.goto(&s.url("csp.test", "/p")).await;
            tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
            let $got = s
                .eval_any("(w => JSON.stringify(w.__a))(window.wrappedJSObject || window)")
                .await
                .as_str()
                .unwrap_or_default()
                .to_string();
            eprintln!("{}: {}", $br, $got);
            $check
        });
    };
}

const STRICT: &str = "script-src 'nonce-page' 'strict-dynamic'";
const NO_HEAD: fn(&str) -> String = |_| String::new();
const BASE_HEAD: fn(&str) -> String = |evil| format!("<base href=\"{evil}\">");

/// Spy that injects the frame script with `data` as the attacker's `data-c`, in the page.
fn inject_in_page(data: &str, after: &str) -> String {
    format!(
        "(function(){{var R={{gadget:null,bg:'',sw:0,ran:true}};var t={text};\
document.write('<script data-c=\\''+{data_js}+'\\'>'+t+'<'+'/script>');\
setTimeout(function(){{R.gadget=window.__gadget===1;{after}window.__a=R;}},1800);}})();",
        text = frame_text_literal(),
        data_js = serde_json::to_string(data).unwrap(),
    )
}

// Loading a script: `l` through `/__adblock__/../`, with and without a `<base>` to another host.
page_attack_test!(
    injected_frame_text_cannot_load_a_script_through_the_boot,
    inject_in_page(r#"[{"l":["/__adblock__/../gadget.js"]},"","",""]"#, ""),
    ["csp.test##.ad"],
    STRICT,
    NO_HEAD,
    |br, got| {
        assert!(
            got.contains("\"gadget\":false"),
            "{br}: a script was loaded: {got}"
        );
    }
);
page_attack_test!(
    injected_frame_text_cannot_load_a_script_from_the_base_host,
    inject_in_page(r#"[{"l":["/__adblock__/../gadget.js"]},"","",""]"#, ""),
    ["csp.test##.ad"],
    STRICT,
    BASE_HEAD,
    |br, got| {
        assert!(
            got.contains("\"gadget\":false"),
            "{br}: a script was loaded: {got}"
        );
    }
);
// The same in a frame the page's boot did not prepare (its script ran while the frame parsed).
page_attack_test!(
    injected_frame_text_in_an_unprepared_frame_cannot_load_a_script,
    format!(
        "(function(){{var R={{gadget:null}};var t={};\
var f=document.createElement('iframe');f.srcdoc='<script data-c=\\'[{{\"l\":[\"/__adblock__/../gadget.js\"]}},\"\",\"\",\"\"]\\'>'+t+'<'+'/script>';document.body.appendChild(f);\
setTimeout(function(){{try{{R.gadget=window[0].__gadget===1;}}catch(e){{R.gadget='err';}}window.__a=R;}},1800);}})();",
        frame_text_literal()
    ),
    ["csp.test##.ad"],
    STRICT,
    NO_HEAD,
    |br, got| {
        assert!(got.contains("\"gadget\":false"), "{br}: a script was loaded in the frame: {got}");
    }
);
// CSS: the stylesheet arguments of the boot.
page_attack_test!(
    injected_frame_text_cannot_add_css_to_the_page,
    inject_in_page(
        r#"[{"sc":"body{background:rgb(255,0,0)!important}"},"","","body{background:rgb(255,0,0)!important}"]"#,
        "R.bg=getComputedStyle(document.body).backgroundColor;"
    ),
    ["csp.test##.ad"],
    STRICT,
    NO_HEAD,
    |br, got| {
        assert!(
            !got.contains("rgb(255, 0, 0)"),
            "{br}: the page was restyled: {got}"
        );
        assert!(
            got.contains("\"bg\":\"rgba(0, 0, 0, 0)\""),
            "{br}: no background was measured: {got}"
        );
    }
);
// Service workers: `sw` unregisters the site's workers.
page_attack_test!(
    injected_frame_text_cannot_unregister_service_workers,
    format!(
        "(function(){{var R={{sw:0}};Object.defineProperty(navigator,'serviceWorker',{{configurable:true,value:{{getRegistrations:function(){{R.sw++;return Promise.resolve([]);}}}}}});\
var t={};document.write('<script data-c=\\''+{}+'\\'>'+t+'<'+'/script>');\
setTimeout(function(){{window.__a=R;}},1800);}})();",
        frame_text_literal(),
        serde_json::to_string(r#"[{"sw":1},"","",""]"#).unwrap()
    ),
    ["csp.test##.ad"],
    STRICT,
    NO_HEAD,
    |br, got| {
        assert!(got.contains("\"sw\":0"), "{br}: service workers were touched: {got}");
    }
);
// A page whose policy is only a `<meta>`: frames are still injected (the hash is added there too).
page_attack_test!(
    a_frame_is_injected_under_a_policy_that_comes_from_a_meta_tag,
    format!(
        "(function(){{{ATTACK_LIB}\
var f=document.createElement('iframe');f.srcdoc='<p id=x>hi</p><div class=ad id=a2>AD</div>';document.body.appendChild(f);\
setTimeout(function(){{fin(function(){{try{{var c=window[0],e=c.document.getElementById('a2');R.hidden=c.getComputedStyle(e).display;R.foo=c.foo===undefined?null:c.foo;}}catch(x){{R.hidden='err:'+x;}}}});}},2500);}})();"
    ),
    FRAME_RULES,
    "",
    |_| "<meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'nonce-page'\">".to_string(),
    |br, got| {
        assert!(
            got.contains("\"hidden\":\"none\"") && got.contains("\"foo\":42"),
            "{br}: the frame was not injected under a meta policy: {got}"
        );
    }
);
// A frame page that replaces the realm's `HTMLIFrameElement` / `Document` globals with fakes (and keeps
// the root's `load` listener from running) must not keep a nested frame from being reached.
page_attack_test!(
    fake_iframe_and_document_globals_in_the_frame_realm_do_not_hide_the_nested_frame,
    format!(
        "(function(){{{ATTACK_LIB}\
var f=document.createElement('iframe');f.srcdoc='<p id=x>hi</p><iframe id=in srcdoc=\"<div class=ad id=a2>AD</div><img src=/slow.png>\"></iframe><img src=\"/slow.png\">';document.body.appendChild(f);\
var iv=setInterval(function(){{var c=window[0];if(!c||!c.document||!c.document.body||String(c.location.href)!=='about:srcdoc')return;clearInterval(iv);\
c.document.addEventListener('load',function(e){{e.stopImmediatePropagation();}},true);\
Object.defineProperty(c,'HTMLIFrameElement',{{configurable:true,value:{{prototype:{{}}}}}});\
Object.defineProperty(c,'Document',{{configurable:true,value:{{prototype:{{}}}}}});\
R.patched=true;void f.contentWindow;\
var iv2=setInterval(function(){{var d=window[0][0];if(!d||!d.document||!d.document.body||String(d.location.href)!=='about:srcdoc')return;clearInterval(iv2);\
R.innerPatched=true;void c.document.getElementById('in').contentWindow;}},2);}},2);\
setTimeout(function(){{fin(function(){{try{{var d=window[0][0],e=d.document.getElementById('a2');R.hidden=d.getComputedStyle(e).display;R.foo=d.foo===undefined?null:d.foo;}}catch(x){{R.hidden='err:'+x;}}}});}},3000);}})();"
    ),
    FRAME_RULES,
    "script-src 'nonce-page'",
    |_| String::new(),
    |br, got| {
        assert!(got.contains("\"innerPatched\":true"), "{br}: {got}");
        assert!(
            got.contains("\"hidden\":\"none\"") && got.contains("\"foo\":42"),
            "{br}: the nested frame was not injected: {got}"
        );
    }
);

// ---- scriptlet ordering -------------------------------------------------------------------------

browser_test!(
    scriptlet_runs_before_first_inline_script,
    [SCRIPTLET],
    |s| {
        s.origin.route("/", MockResponse::html(
        "<!doctype html><html><head><script>window.__early=String(typeof foo==='undefined'?'undef':foo)</script>\
         <title>t</title></head><body><script>window.__late=String(typeof foo==='undefined'?'undef':foo)</script></body></html>"));
        s.goto(&s.url("csp.test", "/")).await;
        assert_eq!(
            s.eval("window.__early").await,
            "42",
            "scriptlet must run before the page's first inline script"
        );
        assert_eq!(s.eval("window.__late").await, "42");
        s.assert_clean().await;
    }
);

// ---- CSP matrix --------------------------------------------------------------------------------

struct Case {
    headers: Vec<&'static str>,
    report_only: Vec<&'static str>,
    meta: Option<&'static str>,
    /// Page script placement: `nonce-N`, `inline`, `external`, or `none`.
    script: &'static str,
    /// Scripts (scriptlet) are expected to work.
    scriptlet: bool,
}

fn csp_page(c: &Case) -> String {
    let probe = "(window.__ran=window.__ran||[]).push('PLACE');\
                 (window.__foo=window.__foo||[]).push(String(typeof foo==='undefined'?'undef':foo));";
    let meta = c
        .meta
        .map(|m| format!("<meta http-equiv=\"Content-Security-Policy\" content=\"{m}\">"))
        .unwrap_or_default();
    let script = match c.script {
        "nonce" => format!(
            "<script nonce=\"N0\">{}</script>",
            probe.replace("PLACE", "inline")
        ),
        "inline" => format!("<script>{}</script>", probe.replace("PLACE", "inline")),
        "external" => "<script src=\"/page.js\"></script>".to_string(),
        "external-nonce" => "<script src=\"/page.js\" nonce=\"N0\"></script>".to_string(),
        _ => String::new(),
    };
    format!("<!doctype html><html><head><title>t</title>{meta}</head><body><div class=\"ad\" id=\"a1\">AD</div><p id=t>text</p>{script}</body></html>")
}

async fn csp_case(s: &Session, c: Case) {
    let mut page = MockResponse::html(csp_page(&c));
    for h in &c.headers {
        page = page.header("content-security-policy", h);
    }
    for h in &c.report_only {
        page = page.header("content-security-policy-report-only", h);
    }
    let js = "(window.__ran=window.__ran||[]).push('external');(window.__foo=window.__foo||[]).push(String(typeof foo==='undefined'?'undef':foo));";
    s.origin.route("/page", page);
    s.origin.route(
        "/page.js",
        MockResponse::ok(js).header("content-type", "application/javascript"),
    );

    // Reference: the same response, no proxy.
    s.goto(&s.direct_url("/page")).await;
    s.wait_for("direct load", "document.readyState==='complete'")
        .await;
    let direct_ran = s.eval("JSON.stringify(window.__ran||null)").await;

    s.goto(&s.url("csp.test", "/page")).await;
    let ran = s.eval("JSON.stringify(window.__ran||null)").await;
    assert_eq!(
        ran, direct_ran,
        "page's own scripts must behave as without the proxy"
    );
    assert_eq!(
        s.display("#a1").await,
        "none",
        "cosmetic rule must still apply"
    );
    if c.scriptlet && c.script != "none" {
        assert_eq!(
            s.eval("JSON.stringify(window.__foo)").await,
            "[\"42\"]",
            "scriptlet must run before page script"
        );
    }
    if c.scriptlet {
        s.wait_for("boot loaded", "performance.getEntriesByType('resource').some(e => e.name.includes('/__adblock__/boot.') && e.responseStatus === 200)").await;
    }
    s.assert_clean().await;
}

macro_rules! csp_test {
    ($name:ident, $case:expr) => {
        browser_test!($name, [COSMETIC, SCRIPTLET], |s| {
            csp_case(&s, $case).await;
        });
    };
}

csp_test!(
    csp_script_src_nonce,
    Case {
        headers: vec!["script-src 'nonce-N0'"],
        report_only: vec![],
        meta: None,
        script: "nonce",
        scriptlet: true
    }
);
csp_test!(
    csp_script_src_self,
    Case {
        headers: vec!["script-src 'self'"],
        report_only: vec![],
        meta: None,
        script: "external",
        scriptlet: true
    }
);
csp_test!(
    csp_script_src_unsafe_inline,
    Case {
        headers: vec!["script-src 'unsafe-inline'"],
        report_only: vec![],
        meta: None,
        script: "inline",
        scriptlet: true
    }
);
csp_test!(
    csp_strict_dynamic_nonce,
    Case {
        headers: vec!["script-src 'strict-dynamic' 'nonce-N0'"],
        report_only: vec![],
        meta: None,
        script: "nonce",
        scriptlet: true
    }
);
csp_test!(
    csp_default_src_none,
    Case {
        headers: vec!["default-src 'none'"],
        report_only: vec![],
        meta: None,
        script: "none",
        scriptlet: true
    }
);
csp_test!(
    csp_two_headers,
    Case {
        headers: vec![
            "script-src 'self' 'nonce-N0'",
            "script-src 'nonce-N0'; style-src 'self'"
        ],
        report_only: vec![],
        meta: None,
        script: "nonce",
        scriptlet: true
    }
);
csp_test!(
    csp_meta_policy,
    Case {
        headers: vec![],
        report_only: vec![],
        meta: Some("script-src 'nonce-N0'; style-src 'self'"),
        script: "nonce",
        scriptlet: true
    }
);
csp_test!(csp_trusted_types, Case { headers: vec!["script-src 'self' 'nonce-N0'; require-trusted-types-for 'script'; trusted-types mypolicy"], report_only: vec![], meta: None, script: "nonce", scriptlet: true });
csp_test!(
    csp_sandbox_css_only,
    Case {
        headers: vec!["sandbox allow-same-origin"],
        report_only: vec![],
        meta: None,
        script: "none",
        scriptlet: false
    }
);
csp_test!(
    csp_report_only_untouched,
    Case {
        headers: vec![],
        report_only: vec!["default-src 'none'; script-src 'nonce-N0'"],
        meta: None,
        script: "nonce",
        scriptlet: true
    }
);

/// The document response the browser got for `url` (as the proxy rewrote it).
fn document(s: &Session, url: &str) -> e2e_browser::ResponseInfo {
    s.responses()
        .into_iter()
        .find(|r| r.url == url)
        .unwrap_or_else(|| panic!("no response for {url}: {:?}", s.responses()))
}

/// `name value` pairs of a CSP header, in order.
fn directives(h: &str) -> Vec<(String, String)> {
    h.split(';')
        .map(|d| d.trim())
        .filter(|d| !d.is_empty())
        .map(|d| match d.split_once(' ') {
            Some((n, v)) => (n.to_string(), v.to_string()),
            None => (d.to_string(), String::new()),
        })
        .collect()
}

fn no_none_mixed(h: &str) {
    for (n, v) in directives(h) {
        let toks: Vec<&str> = v.split(' ').collect();
        assert!(
            !(toks.len() > 1 && toks.contains(&"'none'")),
            "{n} mixes 'none' with other sources in `{h}`"
        );
    }
}

browser_test!(
    csp_default_src_none_is_narrowed_not_edited,
    [COSMETIC, SCRIPTLET],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><div class=ad id=a1>x</div>")
                .header("content-security-policy", "default-src 'none'"),
        );
        let url = s.url("csp.test", "/");
        s.goto(&url).await;
        let h = document(&s, &url)
            .header("content-security-policy")
            .expect("csp header");
        eprintln!("default-src 'none' became: {h}");
        let d = directives(&h);
        assert_eq!(d[0], ("default-src".into(), "'none'".into()), "{h}");
        let get = |n: &str| d.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
        assert!(
            // Our tags' nonce, and the hash of the inline script friendly frames run.
            get("script-src-elem").is_some_and(|v| {
                let t: Vec<&str> = v.split(' ').collect();
                t.len() == 2 && t[0].starts_with("'nonce-") && t[1].starts_with("'sha256-")
            })
        );
        assert!(get("style-src-elem").is_some_and(|v| v.starts_with("'nonce-") && !v.contains(' ')));
        assert!(
            get("connect-src").is_some_and(|v| v.ends_with("/__adblock__/") && !v.contains(' '))
        );
        for other in [
            "script-src",
            "script-src-attr",
            "style-src",
            "style-src-attr",
            "worker-src",
            "img-src",
        ] {
            assert!(
                get(other).is_none(),
                "{other} must keep falling back to default-src: {h}"
            );
        }
        no_none_mixed(&h);
        assert_eq!(s.display("#a1").await, "none");
        s.wait_for("boot loaded", "performance.getEntriesByType('resource').some(e => e.name.includes('/__adblock__/boot.') && e.responseStatus === 200)").await;
        s.assert_clean().await;
        // The page's own resources are still all blocked (this violation is the page's, not ours).
        assert_eq!(
            s.eval("new Promise(r => { const i = new Image(); i.onload = () => r('loaded'); i.onerror = () => r('blocked'); i.src = '/p.png'; })").await,
            "blocked"
        );
        // Workers are still governed by the untouched `default-src 'none'`.
        s.eval("(() => { try { new Worker('/__adblock__/boot.js').onerror = e => e.preventDefault(); } catch (_) {} return 1; })()").await;
        s.wait_for(
            "worker blocked by default-src",
            "window.__viol.some(v => v.eff === 'worker-src' && v.disp === 'enforce')",
        )
        .await;
    }
);

browser_test!(
    csp_report_only_is_adapted_and_report_endpoints_kept,
    [COSMETIC, SCRIPTLET],
    |s| {
        let ro = "default-src 'none'; report-uri /ro-report; report-to grp";
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><div class=ad id=a1>x</div>")
                .header("content-security-policy-report-only", ro),
        );
        let url = s.url("csp.test", "/");
        s.goto(&url).await;
        s.wait_for("boot loaded", "performance.getEntriesByType('resource').some(e => e.name.includes('/__adblock__/boot.') && e.responseStatus === 200)").await;
        let h = document(&s, &url)
            .header("content-security-policy-report-only")
            .expect("report-only header");
        eprintln!("report-only became: {h}");
        assert!(
            h.starts_with(ro),
            "original directives (incl. report endpoints) kept: {h}"
        );
        assert!(
            h.contains("script-src-elem 'nonce-") && h.contains("style-src-elem 'nonce-"),
            "{h}"
        );
        assert!(h.contains("connect-src https://csp.test:"), "{h}");
        no_none_mixed(&h);
        s.assert_clean().await; // no violation events of any disposition
                                // Let a late report flush, then check the site's endpoint heard nothing.
        s.eval("new Promise(r => setTimeout(r, 300))").await;
        assert!(
            s.origin.requests_for("/ro-report").is_empty(),
            "our resources caused violation reports: {:?}",
            s.origin.requests_for("/ro-report")
        );
    }
);

// ---- COEP ------------------------------------------------------------------------------------------

browser_test!(
    coep_require_corp_loads_our_resources,
    [COSMETIC, SCRIPTLET, "##.dyn-ad"],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><div class=ad id=a1>x</div>")
                .header("cross-origin-embedder-policy", "require-corp")
                .header("cross-origin-opener-policy", "same-origin"),
        );
        s.goto(&s.url("csp.test", "/")).await;
        assert_eq!(s.eval("window.crossOriginIsolated").await, true);
        assert_eq!(s.display("#a1").await, "none");
        s.eval("(() => { const d = document.createElement('div'); d.className='dyn-ad'; d.id='d1'; document.body.appendChild(d); return 1; })()").await;
        s.wait_for(
            "dynamic hide under COEP",
            "getComputedStyle(document.getElementById('d1')).display === 'none'",
        )
        .await;
        s.wait_for("scriptlet under COEP", "String(window.foo) === '42'")
            .await;
        s.assert_clean().await;
    }
);

// ---- iframes ---------------------------------------------------------------------------------------

browser_test!(
    iframe_cross_origin_gets_own_cosmetics,
    ["top.test##.ad", "frame.test##.fad"],
    |s| {
        s.origin.route("/top", MockResponse::html(format!(
        "<!doctype html><title>t</title><div class=ad id=a>x</div><script>window.__msgs=[];addEventListener('message',e=>{{if(e.data&&e.data.fad)window.__msgs.push(e.data.fad)}})</script>\
         <iframe src='{}/f'></iframe>", s.base("frame.test"))));
        s.origin.route("/f", MockResponse::html(
        "<!doctype html><title>f</title><div class=fad id=f>x</div><div class=ad id=g>y</div>\
         <script>parent.postMessage({fad:[getComputedStyle(document.getElementById('f')).display,getComputedStyle(document.getElementById('g')).display]},'*')</script>"));
        s.goto(&s.url("top.test", "/top")).await;
        s.wait_for("frame reported", "window.__msgs.length > 0")
            .await;
        assert_eq!(
            s.eval("JSON.stringify(window.__msgs[0])").await,
            "[\"none\",\"block\"]",
            "frame: its own rule hides .fad, top's rule must not apply"
        );
        assert_eq!(s.display("#a").await, "none");
        s.assert_clean().await;
    }
);

browser_test!(iframe_srcdoc_and_about_blank, [COSMETIC], |s| {
    s.origin.route("/", MockResponse::html(
        "<!doctype html><title>t</title><div class=ad id=a1>x</div><iframe id=s srcdoc=\"<p id=x>hi</p>\"></iframe><iframe id=b></iframe>"));
    s.goto(&s.url("csp.test", "/")).await;
    s.wait_for(
        "srcdoc loaded",
        "!!document.getElementById('s').contentDocument.getElementById('x')",
    )
    .await;
    assert_eq!(
        s.eval("document.getElementById('s').contentDocument.getElementById('x').textContent")
            .await,
        "hi"
    );
    assert_eq!(
        s.eval("!!document.getElementById('b').contentDocument")
            .await,
        true
    );
    assert_eq!(s.display("#a1").await, "none");
    s.assert_clean().await;
});

// ---- encodings and compression ---------------------------------------------------------------------

const JP: &str = "日本語のテスト ページ";

async fn compare_with_direct(s: &Session, path: &str) -> (String, String) {
    s.goto(&s.direct_url(path)).await;
    let direct = s
        .eval("document.body.innerText")
        .await
        .as_str()
        .unwrap()
        .to_string();
    s.goto(&s.url("enc.test", path)).await;
    let proxied = s
        .eval("document.body.innerText")
        .await
        .as_str()
        .unwrap()
        .to_string();
    (direct, proxied)
}

browser_test!(encoding_shift_jis, ["enc.test##.ad"], |s| {
    let html = format!("<!doctype html><html><head><meta charset=\"shift_jis\"><title>t</title></head><body><div class=ad>AD</div><p>{JP}</p></body></html>");
    let (bytes, _, _) = encoding_rs::SHIFT_JIS.encode(&html);
    s.origin.route(
        "/sj",
        MockResponse::ok(bytes.into_owned()).header("content-type", "text/html; charset=shift_jis"),
    );
    let (direct, proxied) = compare_with_direct(&s, "/sj").await;
    assert!(direct.contains(JP), "reference load wrong: {direct:?}");
    assert!(proxied.contains(JP), "proxied text {proxied:?}");
    assert_eq!(s.display(".ad").await, "none");
    s.assert_clean().await;
});

browser_test!(encoding_utf16, ["enc.test##.ad"], |s| {
    let html = format!("<!doctype html><html><head><title>t</title></head><body><div class=ad>AD</div><p>{JP}</p></body></html>");
    let mut bytes = vec![0xff, 0xfe];
    for u in html.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    s.origin.route(
        "/u16",
        MockResponse::ok(bytes).header("content-type", "text/html; charset=utf-16"),
    );
    let (direct, proxied) = compare_with_direct(&s, "/u16").await;
    assert!(direct.contains(JP), "reference load wrong: {direct:?}");
    assert!(proxied.contains(JP), "proxied text {proxied:?}");
    assert_eq!(s.display(".ad").await, "none");
    s.assert_clean().await;
});

async fn compressed(s: &Session, coding: Coding) {
    let html = format!("<!doctype html><title>t</title><div class=ad>AD</div><p>{JP}</p>");
    let body = encode(coding, html.as_bytes()).await;
    s.origin.route(
        "/z",
        MockResponse::ok(body)
            .header("content-type", "text/html; charset=utf-8")
            .header("content-encoding", coding.token()),
    );
    s.goto(&s.url("enc.test", "/z")).await;
    assert!(s
        .eval("document.body.innerText")
        .await
        .as_str()
        .unwrap()
        .contains(JP));
    assert_eq!(s.display(".ad").await, "none", "page must be rewritten");
    s.assert_clean().await;
}

browser_test!(compression_zstd, ["enc.test##.ad"], |s| {
    compressed(&s, Coding::Zstd).await;
});
browser_test!(compression_brotli, ["enc.test##.ad"], |s| {
    compressed(&s, Coding::Br).await;
});

// ---- websocket ---------------------------------------------------------------------------------------

browser_test!(websocket_echo_over_wss, [], |s| {
    s.origin
        .route("/", MockResponse::html("<!doctype html><title>t</title>"));
    s.goto(&s.url("ws.test", "/")).await;
    let url = s.ws_url("ws.test", "/ws");
    let js = format!("new Promise((res, rej) => {{ const w = new WebSocket('{url}'); w.onopen = () => w.send('ping-1'); \
        w.onmessage = e => {{ res(e.data); w.close(); }}; w.onerror = () => rej(new Error('ws error')); }})");
    assert_eq!(s.eval(&js).await, "ping-1");
    s.assert_clean().await;
});

// ---- /__adblock__/ abuse ----------------------------------------------------------------------------------

browser_test!(internal_endpoints_not_usable_cross_origin, [], |s| {
    s.origin
        .route("/", MockResponse::html("<!doctype html><title>t</title>"));
    s.goto(&s.url("evil.test", "/")).await;
    let victim = s.base("victim.test");
    let js = format!(
        "(async () => {{ const out = {{}};
          for (const [k, init, p] of [
            ['cc_json', {{method:'POST', headers:{{'content-type':'application/json'}}, body:'{{\"url\":\"https://victim.test/\",\"classes\":[\"a\"],\"ids\":[]}}'}}, '/__adblock__/cc'],
            ['cc_plain', {{method:'POST', headers:{{'content-type':'text/plain'}}, body:'x'}}, '/__adblock__/cc'],
            ['boot_get', {{}}, '/__adblock__/boot.js'],
            ['scriptlet', {{}}, '/__adblock__/s/abc.js']]) {{
            try {{ const r = await fetch('{victim}' + p, init); out[k] = 'readable:' + r.status; }} catch (e) {{ out[k] = 'blocked'; }}
          }}
          return JSON.stringify(out); }})()");
    let v: serde_json::Value = serde_json::from_str(s.eval(&js).await.as_str().unwrap()).unwrap();
    for k in ["cc_json", "cc_plain", "boot_get", "scriptlet"] {
        assert_eq!(v[k], "blocked", "cross-origin page must not read {k}: {v}");
    }
    assert!(s.origin.requests_for("/__adblock__/cc").is_empty());
});

browser_test!(beacon_rejects_bad_token_same_origin, ["##.dyn-ad"], |s| {
    s.origin
        .route("/", MockResponse::html("<!doctype html><title>t</title>"));
    s.goto(&s.url("tok.test", "/")).await;
    let st = s.eval("fetch('/__adblock__/cc', {method:'POST', headers:{'content-type':'application/json','x-adblock-token':'bad'}, body: JSON.stringify({url: location.href, classes:['dyn-ad'], ids:[]})}).then(r => r.status)").await;
    assert!(st.as_i64().unwrap() >= 400, "forged token accepted: {st}");
});

// ---- transparent mode ------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_mode_smoke() {
    let Some(s) = Session::start_mode(EntryMode::Transparent, &[COSMETIC, SCRIPTLET]).await else {
        return;
    };
    s.origin.route("/", MockResponse::html("<!doctype html><title>t</title><div class=ad id=a1>x</div><script>window.__f=String(typeof foo==='undefined'?'undef':foo)</script>"));
    s.goto(&s.url("csp.test", "/")).await;
    assert_eq!(s.display("#a1").await, "none");
    assert_eq!(s.eval("window.__f").await, "42");
    s.assert_clean().await;
    s.finish().await;
}

// ---- extended rules ----------------------------------------------------------------------------------

browser_test!(
    replace_from_trusted_list_changes_the_script_the_page_runs,
    ["||csp.test^$script,replace=/BAD_VALUE/GOOD_VALUE/"],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><script src=\"/app.js\"></script>"),
        );
        s.origin.route(
            "/app.js",
            MockResponse::ok("window.__v = 'BAD_VALUE';")
                .header("content-type", "application/javascript"),
        );
        s.goto(&s.url("csp.test", "/")).await;
        assert_eq!(s.eval("window.__v").await, "GOOD_VALUE");
        s.assert_clean().await;
    }
);

browser_test!(
    replace_from_untrusted_list_is_ignored,
    [
        "!untrusted",
        "/app.js$script,replace=/BAD_VALUE/GOOD_VALUE/"
    ],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><script src=\"/app.js\"></script>"),
        );
        s.origin.route(
            "/app.js",
            MockResponse::ok("window.__v = 'BAD_VALUE';")
                .header("content-type", "application/javascript"),
        );
        s.goto(&s.url("csp.test", "/")).await;
        assert_eq!(s.eval("window.__v").await, "BAD_VALUE");
    }
);

browser_test!(
    html_filter_removes_an_inline_script_before_it_runs,
    ["csp.test##^script:has-text(EVIL_MARKER)"],
    |s| {
        s.origin.route(
        "/",
        MockResponse::html(
            "<!doctype html><title>t</title><script>window.__evil = 1; /* EVIL_MARKER */</script>\
             <script>window.__ok = 1;</script><p id=p>text</p>",
        ),
    );
        s.goto(&s.url("csp.test", "/")).await;
        assert_eq!(
            s.eval("typeof window.__evil").await,
            "undefined",
            "the removed script must never run"
        );
        assert_eq!(s.eval("window.__ok").await, 1);
        assert_eq!(
            s.eval("document.documentElement.outerHTML.includes('EVIL_MARKER')")
                .await,
            false
        );
        assert_eq!(
            s.eval("[...document.scripts].filter(x => !x.src.includes('/__adblock__/') && x.type !== 'application/json').length").await,
            1,
            "only the benign inline script remains"
        );
        s.assert_clean().await;
    }
);

browser_test!(
    hash_percent_injection_from_a_trusted_list_runs,
    ["csp.test#%#window.__inj = 'ran';"],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><p>x</p>"),
        );
        s.goto(&s.url("csp.test", "/")).await;
        s.wait_for("injected script ran", "window.__inj === 'ran'")
            .await;
        s.assert_clean().await;
    }
);

browser_test!(
    hash_percent_injection_from_an_untrusted_list_does_not_run,
    ["!untrusted", "csp.test#%#window.__inj = 'ran';", COSMETIC],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><div class=ad id=a1>x</div>"),
        );
        s.goto(&s.url("csp.test", "/")).await;
        // The cosmetic rule of the same list still applies (so the page was processed), the code did not.
        assert_eq!(s.display("#a1").await, "none");
        s.wait_for("boot loaded", "performance.getEntriesByType('resource').some(e => e.name.includes('/__adblock__/boot.') && e.responseStatus === 200)").await;
        assert_eq!(s.eval("typeof window.__inj").await, "undefined");
        let loads = s.internal_loads().await;
        assert!(
            !loads.iter().any(|(p, _)| p.contains("/__adblock__/s/")),
            "no script bundle may be served for an untrusted `#%#`: {loads:?}"
        );
        s.assert_clean().await;
    }
);

browser_test!(
    unsupported_scriptlet_report_reaches_the_beacon_without_violations,
    [
        "csp.test#%#//scriptlet('no-such-scriptlet-xyz', 'a')",
        COSMETIC
    ],
    |s| {
        // Strict policy: the beacon fetch needs the narrowed connect-src we add.
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><div class=ad id=a1>x</div>")
                .header("content-security-policy", "default-src 'none'"),
        );
        s.goto(&s.url("csp.test", "/")).await;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let seen = s.proxy.ctx.unsupported_scriptlets();
            if seen
                .iter()
                .any(|(n, c)| n == "no-such-scriptlet-xyz" && *c == 1)
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "report never reached the beacon: {seen:?}\n{}",
                s.dump()
            );
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(s.display("#a1").await, "none");
        s.assert_clean().await;
    }
);

browser_test!(
    procedural_css_from_an_ext_rule_hides_the_element,
    ["csp.test#$?#div.card:has-text(Sponsored) { display: none !important }"],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html(
                "<!doctype html><title>t</title><div class=card id=c1>Sponsored offer</div>\
             <div class=card id=c2>Plain card</div>",
            ),
        );
        s.goto(&s.url("csp.test", "/")).await;
        s.wait_for(
            "procedural style applied",
            "getComputedStyle(document.getElementById('c1')).display === 'none'",
        )
        .await;
        assert_eq!(s.display("#c2").await, "block");
        s.assert_clean().await;
    }
);

// ---- the converted uBO library ---------------------------------------------------------------------

/// Uses the repo's bundled uBO snapshot unmodified: `set-constant` depends on `validate-constant.fn`
/// (default parameter `extraArgs = {}`), the shape that broke the old text-scanning converter.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundled_ubo_set_constant_runs() {
    let Some(s) = Session::start_full(EntryMode::Explicit, &[SCRIPTLET], Resources::Bundled).await
    else {
        return;
    };
    run_known("bundled_ubo_set_constant_runs", async move {
        s.origin.route("/", MockResponse::html("<!doctype html><title>t</title><script>window.__f=String(typeof foo==='undefined'?'undef':foo)</script>"));
        s.goto(&s.url("csp.test", "/")).await;
        assert_eq!(s.eval("window.__f").await, "42");
        s.assert_clean().await;
        s.finish().await;
    })
    .await;
}

// ---- AdGuard scriptlets (bundled `ag:` functions) -----------------------------------------------

/// AdGuard's own scriptlet code runs in the page's main world, before the page's first script,
/// through the same injection path as the uBO ones. The rules are in the form the converter writes
/// for `#%#//scriptlet('<name>', ...)`: a mutator (`trusted-json-set`), a network stub
/// (`trusted-prevent-xhr`), an ad-library stub (`googletagservices-gpt`), a constructor guard
/// (`prevent-constructor`), a global setter (`set-popads-dummy`), `noeval`, a DOM remover
/// (`remove-in-shadow-dom`), and a string rewrite whose effect doubles if it ever runs twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adguard_scriptlets_run_in_the_page() {
    let rules = [
        "csp.test##+js(ag:trusted-json-set, JSON.parse, a.b, 5)",
        "csp.test##+js(ag:trusted-prevent-xhr, /stubbed.json, literal body)",
        "csp.test##+js(ag:googletagservices-gpt)",
        "csp.test##+js(ag:prevent-constructor, ResizeObserver)",
        "csp.test##+js(ag:set-popads-dummy)",
        "csp.test##+js(ag:trusted-json-set, JSON.parse, s, replace:/a/aa/)",
        "csp.test##+js(ag:noeval)",
        "csp.test##+js(ag:remove-in-shadow-dom, .ad, #host)",
        // An endorsed name whose argument shape only AdGuard's code reads (`valueWrapper`, with an
        // empty `stack` before it).
        "csp.test##+js(ag:set-constant, __sc, true, , asFunction)",
    ];
    let Some(s) = Session::start_full(EntryMode::Explicit, &rules, Resources::Bundled).await else {
        return;
    };
    run_known("adguard_scriptlets_run_in_the_page", async move {
        s.origin.route(
            "/",
            MockResponse::html(
                "<!doctype html><title>t</title><div id=host></div><script>\
                 var r = window.__r = {};\
                 r.json = JSON.parse('{\"a\":{\"b\":1}}').a.b;\
                 r.gpt = typeof (window.googletag && googletag.pubads);\
                 r.popads = typeof window.PopAds;\
                 r.s = JSON.parse('{\"s\":\"a\"}').s;\
                 r.eval = String(eval('1+1'));\
                 r.sc = typeof window.__sc + ':' + (typeof window.__sc === 'function' && window.__sc());\
                 r.ro = 0;\
                 new ResizeObserver(function(){ r.ro++ }).observe(document.body);\
                 var sh = document.getElementById('host').attachShadow({mode:'open'});\
                 sh.innerHTML = '<p class=ad>x</p><p class=keep>y</p>';\
                 var x = new XMLHttpRequest(); x.open('GET', '/stubbed.json');\
                 x.onloadend = function(){ r.xhr = x.responseText; };\
                 x.send();\
                 </script>",
            ),
        );
        s.origin
            .route("/stubbed.json", MockResponse::html("real body"));
        s.goto(&s.url("csp.test", "/")).await;
        s.wait_for(
            "xhr stub and shadow removal",
            "window.__r && window.__r.xhr !== undefined && \
             !document.getElementById('host').shadowRoot.querySelector('.ad')",
        )
        .await;
        // A real ResizeObserver reports the body at once; give it two frames to be sure.
        s.eval("new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
            .await;
        let r = s.eval("JSON.stringify(window.__r)").await;
        let r: serde_json::Value = serde_json::from_str(r.as_str().unwrap()).unwrap();
        assert_eq!(r["json"], 5, "{r}");
        assert_eq!(r["gpt"], "function", "{r}");
        assert_eq!(r["ro"], 0, "the constructor's callback must never run: {r}");
        assert_eq!(r["popads"], "object", "{r}");
        assert_eq!(r["eval"], "undefined", "{r}");
        assert_eq!(r["xhr"], "literal body", "{r}");
        assert_eq!(r["s"], "aa", "{r}");
        assert_eq!(r["sc"], "function:true", "{r}");
        // Running the whole scriptlet bundle again must not wrap `JSON.parse` a second time: the
        // functions guard themselves with `uniqueId + name + args` on `Window.prototype`.
        // The bundle's own tag is gone; a second copy goes in a tag with the same `data-r`.
        let again = s
            .eval(&format!(
                "(async () => {{ const u = performance.getEntriesByType('resource').map(e => e.name)\
                 .find(n => n.includes('__adblock__/s/')); const t = await fetch(u).then(r => r.text());\
                 const sc = document.createElement('script'); sc.setAttribute('data-r', {RT_NAME});\
                 sc.textContent = t; document.head.appendChild(sc);\
                 return JSON.parse('{{\"s\":\"a\"}}').s }})()"
            ))
            .await;
        assert_eq!(again, "aa", "the once-per-document guard");
        // The guard leaves its keys on `Window.prototype.toString`; none may name the product,
        // here or anywhere on `window`. They carry the document's random name.
        let own = s
            .eval(
                "JSON.stringify([].concat(\
                 Object.getOwnPropertyNames(Window.prototype.toString),\
                 Object.getOwnPropertySymbols(Window.prototype.toString).map(String),\
                 Object.getOwnPropertyNames(window),\
                 Object.getOwnPropertyNames(Window.prototype)))",
            )
            .await;
        let own: Vec<String> = serde_json::from_str(own.as_str().unwrap()).unwrap();
        let argus: Vec<&String> = own
            .iter()
            .filter(|n| n.to_lowercase().contains("argus"))
            .collect();
        assert!(argus.is_empty(), "page-visible Argus marker: {argus:?}");
        let keys = s
            .eval(&format!(
                "Object.getOwnPropertyNames(Window.prototype.toString).filter(n => n.startsWith({RT_NAME})).length"
            ))
            .await;
        assert!(keys.as_u64().unwrap() >= 8, "the guard ran: {keys}");
        assert_eq!(
            s.eval("document.getElementById('host').shadowRoot.querySelectorAll('.keep').length")
                .await,
            1
        );
        s.assert_clean().await;
        s.finish().await;
    })
    .await;
}

// uBO runs its text `$redirect` resources as scriptlets too: `+js(nofab)` defines the FuckAdBlock
// stubs before the page's own scripts look for them (the same script `$redirect=nofab.js` serves).
// This guards that the library the page runs from holds uBO's redirect resources next to its
// scriptlets (the harness installs engine rules without the compile gate, so it does not test the
// trust or scriptlet gate; the two tests below do, through the extended-rule path).
dual_test!(
    a_text_redirect_resource_runs_as_a_scriptlet,
    Resources::Bundled,
    ["csp.test##+js(nofab)"],
    |s, br| {
        s.origin.route(
            "/",
            MockResponse::html(
                "<!doctype html><title>t</title><script>\
                 window.__r = [typeof window.FuckAdBlock, typeof window.fuckAdBlock,\
                   typeof window.BlockAdBlock,\
                   window.fuckAdBlock && typeof window.fuckAdBlock.onNotDetected].join();\
                 </script>",
            ),
        );
        s.goto(&s.url("csp.test", "/")).await;
        s.wait_for("the page's probe", "window.__r !== undefined")
            .await;
        assert_eq!(
            s.eval("window.__r").await,
            "function,object,function,function",
            "{br}"
        );
    }
);

// HTML filters that need the parsed document (the riteaid.com shape: out of `<body>`, up to
// `<html>`, into the head's scripts) and AdGuard's `[$url=]`: what the page itself sees. The
// removed script never runs; the scriptlet runs only on the URL its prefix names.
dual_test!(
    parsed_document_html_filter_and_url_scoped_scriptlet_in_the_page,
    [
        "csp.test##^html > body:not(.keep):upward(1) > head > script:has-text(adscript_marker)",
        "csp.test##^script:is([src$=\"/nope.js\"], [data-ad]):upward(1) > script:has-text(second_marker)",
        // The harness origin has a port: `^` stands for the `:` after the host.
        "[$url=||csp.test^*/gated/*]#%#//scriptlet('set-constant', 'urlmark', '1')"
    ],
    |s, br| {
        let page = "<!doctype html><html><head><title>t</title>\
             <script>window.adscript_marker = 1;</script>\
             <script data-ad>window.first_marker = 1;</script>\
             <script>window.second_marker = 1;</script>\
             <script>window.kept_marker = 1;</script></head><body><p id=p>x</p></body></html>";
        s.origin.route("/", MockResponse::html(page));
        s.origin.route("/gated/x", MockResponse::html(page));
        s.goto(&s.url("csp.test", "/")).await;
        let seen = s
            .eval("[typeof adscript_marker, typeof first_marker, typeof second_marker, typeof kept_marker, typeof urlmark].join()")
            .await;
        assert_eq!(
            // `adscript` (ancestor guard) and `second` (found from the `data-ad` script, via its
            // parent) are removed; `first` only locates the second and stays.
            seen, "undefined,number,undefined,number,undefined",
            "{br}: filtered scripts never run, the scriptlet is not on this URL"
        );
        s.goto(&s.url("csp.test", "/gated/x")).await;
        let seen = s.eval("typeof urlmark").await;
        assert_eq!(seen, "number", "{br}: [$url=] scriptlet on its own URL");
    }
);

// A page with both a `$csp` rule and a `##^` rule that needs the parsed document: the document is
// filtered AND carries the rule's policy (its own inline script is stopped), while Argus's own
// scriptlet and style still run under that policy.
dual_test!(
    csp_rule_and_parsed_document_html_filter_on_one_page,
    [
        "csp.test##+js(set-constant, foo, 42)",
        "csp.test##.ad",
        "csp.test##^html > body:not(.keep):upward(1) > head > script:has-text(adscript_marker)",
        "/both^$csp=script-src 'none',domain=csp.test"
    ],
    |s, br| {
        s.origin.route(
            "/both",
            MockResponse::html(
                "<!doctype html><html><head><title>t</title>\
                 <script>window.adscript_marker = 1;</script></head>\
                 <body><div class=\"ad\" id=a1>AD</div><script>window.__page='ran'</script></body></html>",
            ),
        );
        s.goto(&s.url("csp.test", "/both")).await;
        let w = "(window.wrappedJSObject || window)";
        assert_eq!(
            s.eval_any(&format!("String({w}.foo)")).await,
            "42",
            "{br}: Argus's scriptlet runs under the adapted policy"
        );
        assert_eq!(
            s.eval_any(&format!("String({w}.__page)")).await,
            "undefined",
            "{br}: the policy stops the page's own inline script"
        );
        assert_eq!(
            s.eval_any(
                "String([...document.scripts].filter(x => x.textContent.includes('adscript_marker')).length)"
            )
            .await,
            "0",
            "{br}: the parsed-document filter removed the head script"
        );
        assert_eq!(
            s.eval_any("window.getComputedStyle(document.querySelector('#a1')).display")
                .await,
            "none",
            "{br}: cosmetic rule applies"
        );
    }
);

// `google-ima-dai` is a redirect resource uBO marks `requiresTrust`. A generic `##+js()` reaches the
// page through the extended-rule index, which applies the same scriptlet policy as the compiler
// with the trust of the rule's own list.
const IMA_PROBE: &str = "<!doctype html><title>t</title><script>\
    window.__r = typeof (window.google && window.google.ima);</script>";

dual_test!(
    a_requires_trust_scriptlet_does_not_run_from_an_untrusted_list,
    Resources::Bundled,
    ["!untrusted", "##+js(google-ima-dai)"],
    |s, br| {
        s.origin.route("/", MockResponse::html(IMA_PROBE));
        s.goto(&s.url("csp.test", "/")).await;
        s.wait_for("the page's probe", "window.__r !== undefined")
            .await;
        assert_eq!(s.eval("window.__r").await, "undefined", "{br}");
    }
);

dual_test!(
    a_requires_trust_scriptlet_runs_from_a_trusted_list,
    Resources::Bundled,
    ["##+js(google-ima-dai)"],
    |s, br| {
        s.origin.route("/", MockResponse::html(IMA_PROBE));
        s.goto(&s.url("csp.test", "/")).await;
        s.wait_for("the page's probe", "window.__r !== undefined")
            .await;
        assert_eq!(s.eval("window.__r").await, "object", "{br}");
    }
);

// A friendly frame whose markup is already there when the boot reaches it can hold a named element
// that shadows `document.currentScript`; none of the injected code may read the property that way.
const CLOBBER_FRAME: &str = "<!doctype html><title>t</title><iframe id=f srcdoc=\"<img name=currentScript data-r=evil>\"></iframe>";

// The extended-rule runtime still runs in the frame: a scriptlet AdGuard alone has (`ag:` function
// resource, so the bundled library is loaded) sets a global in it.
dual_test!(
    a_named_element_cannot_stand_in_for_the_current_script_in_a_frame,
    Resources::Bundled,
    ["csp.test#%#//scriptlet('set-popads-dummy')"],
    |s, br| {
        s.origin.route("/", MockResponse::html(CLOBBER_FRAME));
        s.goto(&s.url("csp.test", "/")).await;
        s.wait_for(
            "the frame's scriptlet",
            "(() => { const w = document.getElementById('f').contentWindow; return w && typeof w.PopAds === 'object'; })()",
        )
        .await;
        assert_eq!(
            s.eval("!!document.getElementById('f').contentDocument.querySelector('img[name=currentScript]')")
                .await,
            true,
            "{br}: the clobbering element is still there"
        );
    }
);

// AdGuard's once-per-window guard in the same frame keys on the frame's own runtime name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adguard_guard_in_a_clobbered_frame_uses_the_frames_name() {
    let rules = ["csp.test##+js(ag:trusted-json-set, JSON.parse, s, replace:/a/aa/)"];
    let Some(s) = Session::start_full(EntryMode::Explicit, &rules, Resources::Bundled).await else {
        return;
    };
    run_known("adguard_guard_in_a_clobbered_frame", async move {
        s.origin.route("/", MockResponse::html(CLOBBER_FRAME));
        s.goto(&s.url("csp.test", "/")).await;
        s.wait_for(
            "the frame's guard",
            "(() => { const w = document.getElementById('f').contentWindow; return w && w.Window.prototype.toString && Object.getOwnPropertyNames(w.Window.prototype.toString).length > 2; })()",
        )
        .await;
        let r = s
            .eval(
                "(() => { const w = document.getElementById('f').contentWindow;
                  const keys = Object.getOwnPropertyNames(w.Window.prototype.toString);
                  const rt = Object.getOwnPropertyNames(w).find(n => { const d = Object.getOwnPropertyDescriptor(w, n);
                    return d && !d.enumerable && 'value' in d && d.value && typeof d.value === 'object' && typeof d.value.run === 'function'; });
                  return JSON.stringify({ own: keys.filter(k => rt && k.startsWith(rt)).length,
                    evil: keys.filter(k => k.startsWith('evil')).length, s: w.JSON.parse('{\\\"s\\\":\\\"a\\\"}').s }); })()",
            )
            .await;
        let r: serde_json::Value = serde_json::from_str(r.as_str().unwrap()).unwrap();
        assert!(r["own"].as_u64().unwrap() >= 1, "{r}");
        assert_eq!(r["evil"], 0, "the guard key is the frame's own: {r}");
        assert_eq!(r["s"], "aa", "the scriptlet took effect once: {r}");
        s.finish().await;
    })
    .await;
}

// ---- Adblock Plus snippets ----------------------------------------------------------------------------

/// One `#$#` rule with two snippets (`;` between them, one with a quoted argument): each becomes its
/// own scriptlet call and runs in the page before the page's own scripts. A third snippet nothing
/// implements is handed off and does nothing, without disturbing the other two.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abp_snippets_run_in_the_page() {
    let rules = [
        "csp.test#$#abort-on-property-read abpA; json-prune 'pruned.k'; hide-if-contains x",
        "csp.test#$#override-property-read abpB false",
        "csp.test##+js(set-constant, abpC, true)",
    ];
    let Some(s) = Session::start_full(EntryMode::Explicit, &rules, Resources::Bundled).await else {
        return;
    };
    run_known("abp_snippets_run_in_the_page", async move {
        s.origin.route(
            "/",
            MockResponse::html(
                "<!doctype html><title>t</title><script>\
                 var r = window.__r = {};\
                 try { window.abpA; r.a = 'read'; } catch (e) { r.a = 'threw'; }\
                 r.json = JSON.stringify(JSON.parse('{\"pruned\":{\"k\":1,\"j\":2}}'));\
                 r.b = String(window.abpB); r.c = String(window.abpC);\
                 </script>",
            ),
        );
        s.goto(&s.url("csp.test", "/")).await;
        s.wait_for(
            "page script ran",
            "window.__r && window.__r.b !== undefined",
        )
        .await;
        let r = s.eval("JSON.stringify(window.__r)").await;
        let r: serde_json::Value = serde_json::from_str(r.as_str().unwrap()).unwrap();
        assert_eq!(r["a"], "threw", "abort-on-property-read: {r}");
        assert_eq!(r["json"], "{\"pruned\":{\"j\":2}}", "json-prune: {r}");
        assert_eq!(r["b"], "false", "override-property-read: {r}");
        s.assert_clean().await;
        s.finish().await;
    })
    .await;
}

// AdGuard's CSS injection under a media query (`#$#@media (q) { sel { style } }`): the style
// applies only while the query matches. Two same-origin frames of different widths stand in for
// two viewport sizes; each rule applies in one of them only.
browser_test!(
    css_injection_applies_only_when_the_media_query_matches,
    [
        "csp.test#$#@media (min-width: 700px) { #wide { display: none !important; } }",
        "csp.test#$#@media (max-width: 500px) { #narrow { margin-top: 33px !important; } }",
        "csp.test#$#@media (min-width: 700px) { #both { opacity: 0.5 !important; } }",
    ],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html(
                "<!doctype html><title>t</title>\
                 <iframe id=n width=400 height=100 src='/f'></iframe>\
                 <iframe id=w width=900 height=100 src='/f'></iframe>",
            ),
        );
        s.origin.route(
            "/f",
            MockResponse::html(
                "<!doctype html><title>f</title><div id=wide>a</div><div id=narrow>b</div>\
                 <div id=both>c</div>",
            ),
        );
        s.goto(&s.url("csp.test", "/")).await;
        let probe = "(() => { const r = {}; for (const id of ['n', 'w']) { \
             const d = document.getElementById(id).contentDocument; \
             if (!d || !d.getElementById('both')) return null; \
             const c = x => getComputedStyle(d.getElementById(x)); \
             r[id] = [c('wide').display, c('narrow').marginTop, c('both').opacity]; } \
             return JSON.stringify(r); })()";
        s.wait_for(
            "the wide frame's style applied",
            &format!("(() => {{ const p = {probe}; return p !== null && JSON.parse(p).w[0] === 'none'; }})()"),
        )
        .await;
        let r = s.eval(probe).await;
        let r: serde_json::Value = serde_json::from_str(r.as_str().unwrap()).unwrap();
        // narrow frame: min-width rules do not apply, the max-width rule does.
        assert_eq!(r["n"], serde_json::json!(["block", "33px", "1"]), "{r}");
        // wide frame: the min-width rules apply, the max-width one does not.
        assert_eq!(r["w"], serde_json::json!(["none", "0px", "0.5"]), "{r}");
        s.assert_clean().await;
    }
);

// A media-wrapped CSS injection is a site-specific rule: it also reaches an open shadow root, and
// there too only while its query matches.
browser_test!(
    css_injection_under_a_media_query_applies_inside_an_open_shadow_root,
    [
        "csp.test#$#@media (min-width: 1px) { .m-yes { display: none !important; } }",
        "csp.test#$#@media (max-width: 1px) { .m-no { display: none !important; } }",
    ],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html(
                "<!doctype html><title>t</title><div id=host></div><p class=m-yes id=pd>x</p>\
                 <script>const r = document.getElementById('host').attachShadow({mode:'open'});\
                 r.innerHTML = '<p class=m-yes id=a>a</p><p class=m-no id=b>b</p>';</script>",
            ),
        );
        s.goto(&s.url("csp.test", "/")).await;
        let probe = "(() => { const r = document.getElementById('host').shadowRoot; \
             return JSON.stringify([getComputedStyle(r.getElementById('a')).display, \
             getComputedStyle(r.getElementById('b')).display, \
             getComputedStyle(document.getElementById('pd')).display]); })()";
        s.wait_for(
            "the matching media rule applied in the shadow root",
            &format!("JSON.parse({probe})[0] === 'none'"),
        )
        .await;
        let r = s.eval(probe).await;
        let r: serde_json::Value = serde_json::from_str(r.as_str().unwrap()).unwrap();
        assert_eq!(r, serde_json::json!(["none", "block", "none"]), "{r}");
        s.assert_clean().await;
    }
);

// ---- hostile lists ---------------------------------------------------------------------------------------

// An untrusted list cannot loosen the site's own Permissions-Policy (`camera=*` after the site's
// `camera=()` would override it); it can still tighten.
browser_test!(
    untrusted_permissions_rule_cannot_loosen_the_policy,
    [
        "!untrusted",
        "||pp.test^$permissions=camera=*",
        "||pp.test^$permissions=geolocation=()"
    ],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><p>x</p>")
                .header("permissions-policy", "camera=(), microphone=self"),
        );
        s.goto(&s.url("pp.test", "/")).await;
        let doc = s
            .responses()
            .into_iter()
            .find(|r| r.url.ends_with("/") && r.url.contains("pp.test"))
            .expect("document response");
        let lines = doc.header("permissions-policy").expect("header");
        assert!(!lines.contains("camera=*"), "{lines}");
        let allows = |f: &str| format!("document.featurePolicy.allowsFeature('{f}')");
        assert_eq!(
            s.eval(&allows("camera")).await,
            false,
            "camera stayed restricted"
        );
        assert_eq!(
            s.eval(&allows("geolocation")).await,
            false,
            "tightening applied"
        );
        assert_eq!(
            s.eval("navigator.permissions.query({name:'camera'}).then(p => p.state)")
                .await,
            "denied"
        );
        s.assert_clean().await;
    }
);

// An untrusted style injection with `url()` loads nothing; a plain declaration still applies.
browser_test!(
    untrusted_style_rule_with_url_makes_no_request,
    [
        "!untrusted",
        "sty.test#$?#body { background: url(https://sty.test/leak-ext.png) }",
        "sty.test##body:style(background: url(https://sty.test/leak-engine.png))",
        "sty.test##body:style(background-image: image-set('https://sty.test/leak-set.png' 1x))",
        "sty.test##html:style(outline: 4px solid rgb(1, 2, 3))"
    ],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><p>x</p>"),
        );
        for leak in ["/leak-ext.png", "/leak-engine.png", "/leak-set.png"] {
            s.origin.route(leak, MockResponse::ok("x"));
        }
        s.goto(&s.url("sty.test", "/")).await;
        // The safe declaration shows the style channel works at all.
        s.wait_for(
            "safe style applied",
            "getComputedStyle(document.documentElement).outlineWidth === '4px'",
        )
        .await;
        assert!(s
            .eval("document.body.style.cssText + document.documentElement.style.cssText")
            .await
            .as_str()
            .is_some_and(|c| !c.contains("url(") && !c.contains("image-set")));
        for leak in ["/leak-ext.png", "/leak-engine.png", "/leak-set.png"] {
            assert!(
                s.origin.requests_for(leak).is_empty(),
                "{leak} was requested"
            );
        }
        s.assert_clean().await;
    }
);

// A page's beacon token only works for its own host's cosmetic lookups.
browser_test!(
    beacon_refuses_cross_host_probe_in_browser,
    ["##.dyn-ad", "victim.test##.secret"],
    |s| {
        s.origin.route(
            "/",
            MockResponse::html("<!doctype html><title>t</title><p class=dyn-ad>x</p>"),
        );
        s.goto(&s.url("evil.test", "/")).await;
        // The page's config (and its token) is gone from the document once boot has read it: the
        // token a page would hold is the one the proxy issues for its host.
        let token = s.proxy.ctx.internal().token_for("evil.test");
        let js = "(async () => {
            const t = __TOKEN__;
            const ask = async (u, cls) => (await fetch('/__adblock__/cc', {method:'POST',
              headers:{'content-type':'application/json','x-adblock-token':t},
              body: JSON.stringify({url:u, classes:[cls], ids:[]})})).status;
            return JSON.stringify({own: await ask(location.href, 'dyn-ad'),
              other: await ask('https://victim.test/', 'secret')});
        })()"
            .replace("__TOKEN__", &format!("{token:?}"));
        let v: serde_json::Value =
            serde_json::from_str(s.eval(&js).await.as_str().unwrap()).unwrap();
        assert_eq!(v["own"], 200, "{v}");
        assert_eq!(v["other"], 403, "{v}");
    }
);
