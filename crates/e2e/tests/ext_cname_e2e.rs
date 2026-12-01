//! CNAME uncloaking with extended `$cname` rules, through the real proxy and a stub name server:
//! `metrics.site.example` is an alias of `tracker.example`. Covers the normal request path
//! (`cname_blocked`) and the CONNECT-tunnel path (`host_cname_blocked`, fail-safe only), and that
//! judging the canonical name costs no lookup of its own.

use e2e::{
    AliasDns, EntryMode, HttpVersion, MockResponse, TestClient, TestEnv, TestOrigin, TestProxy,
};
use filter_engine::EventAction;
use std::sync::Arc;

const CLOAKED: &str = "metrics.site.example";
const TRACKER: &str = "tracker.example";

async fn env(rules: &[&str]) -> (TestEnv, Arc<AliasDns>) {
    let origin = TestOrigin::start().await;
    let dns = AliasDns::new(&origin, &[(CLOAKED, TRACKER)]);
    let proxy = TestProxy::start_resolving(EntryMode::Explicit, &origin, rules, &[], dns.cached())
        .await
        .expect("start proxy");
    origin.route("/t.js", MockResponse::ok("real();"));
    (
        TestEnv {
            origin,
            proxy,
            mode: EntryMode::Explicit,
        },
        dns,
    )
}

/// A script request to `host` made by a page on another host (a request to the page's own host is
/// never uncloaked).
async fn fetch(env: &TestEnv, host: &str) -> Result<reqwest::Response, reqwest::Error> {
    env.client_with(HttpVersion::Http1)
        .request(reqwest::Method::GET, &env.origin.https_url(host, "/t.js"))
        .header("sec-fetch-dest", "script")
        .header("referer", "https://page.example/")
        .send()
        .await
}

fn blocked(r: &Result<reqwest::Response, reqwest::Error>) -> bool {
    e2e::was_blocked(r)
}

#[tokio::test]
async fn a_cname_rule_blocks_the_request_by_its_canonical_name() {
    let (env, dns) = env(&["||tracker.example^$cname"]).await;
    let r = fetch(&env, CLOAKED).await;
    assert!(blocked(&r), "{r:?}");
    assert!(env.origin.requests_for("/t.js").is_empty());
    let events = env.proxy.engine.recent_requests(20);
    let ev = events
        .iter()
        .find(|e| e.action == EventAction::Blocked && e.url.contains(CLOAKED))
        .unwrap_or_else(|| panic!("no block event in {events:?}"));
    assert_eq!(ev.rule.as_deref(), Some("cname:tracker.example"), "{ev:?}");
    // An alias-free host on the same domain is untouched.
    let ok = fetch(&env, "plain.site.example").await.unwrap();
    assert_eq!(ok.text().await.unwrap(), "real();");
    // The canonical name came from the answer the dial uses: one lookup per name, none for the
    // canonical name itself.
    assert_eq!(dns.lookups_for(CLOAKED), 1);
    assert_eq!(dns.lookups_for(TRACKER), 0);
}

#[tokio::test]
async fn an_engine_rule_blocks_the_canonical_name_too() {
    let (env, _) = env(&["||tracker.example^"]).await;
    assert!(blocked(&fetch(&env, CLOAKED).await));
    assert!(env.origin.requests_for("/t.js").is_empty());
}

#[tokio::test]
async fn a_cname_exception_exempts_the_request_even_from_an_engine_block() {
    let (env, dns) = env(&["||tracker.example^", "@@||tracker.example^$cname"]).await;
    for _ in 0..3 {
        let r = fetch(&env, CLOAKED).await.unwrap();
        assert_eq!(r.text().await.unwrap(), "real();");
    }
    assert_eq!(env.origin.requests_for("/t.js").len(), 3);
    // Judging the canonical name and dialling the host share one cached answer.
    assert_eq!(dns.lookups_for(CLOAKED), 1);
    assert_eq!(dns.lookups_total(), 1, "no lookup beyond the host's own");
}

#[tokio::test]
async fn a_cname_exception_for_another_name_does_not_exempt() {
    let (env, _) = env(&["||tracker.example^", "@@||other.example^$cname"]).await;
    assert!(blocked(&fetch(&env, CLOAKED).await));
}

// ---- the CONNECT tunnel (fail-safe: nothing is decrypted, only names are visible) -------------

fn failsafe(env: &TestEnv) {
    env.proxy
        .ctx
        .bypass()
        .update(|s| {
            s.ensure_first_party();
            Ok(())
        })
        .unwrap();
    assert!(env.proxy.ctx.bypass().failsafe_active());
}

async fn tunnel(env: &TestEnv, host: &str) -> Result<reqwest::Response, reqwest::Error> {
    // Trusts only the origin's CA: succeeds only when the proxy did not intercept.
    TestClient::trusting(
        &env.proxy,
        HttpVersion::Http1,
        &[env.origin.ca_pem().as_bytes()],
    )
    .request(reqwest::Method::GET, &env.origin.https_url(host, "/t.js"))
    .send()
    .await
}

#[tokio::test]
async fn a_cname_rule_refuses_a_tunnel_to_the_cloaked_host() {
    let (env, dns) = env(&["||tracker.example^$cname"]).await;
    failsafe(&env);
    assert!(tunnel(&env, CLOAKED).await.is_err());
    assert!(env.origin.requests_for("/t.js").is_empty());
    let events = env.proxy.engine.recent_requests(20);
    assert!(
        events.iter().any(|e| e.action == EventAction::Blocked
            && e.url.contains(CLOAKED)
            && e.rule.as_deref() == Some("cname:tracker.example")),
        "{events:?}"
    );
    // A host with no alias is tunnelled.
    assert_eq!(
        tunnel(&env, "plain.site.example")
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "real();"
    );
    assert_eq!(dns.lookups_for(CLOAKED), 1);
    assert_eq!(dns.lookups_for(TRACKER), 0);
}

#[tokio::test]
async fn a_cname_exception_lets_the_tunnel_through_despite_an_engine_rule() {
    let (env, dns) = env(&["||tracker.example^", "@@||tracker.example^$cname"]).await;
    failsafe(&env);
    let r = tunnel(&env, CLOAKED).await.unwrap();
    assert_eq!(r.text().await.unwrap(), "real();");
    assert_eq!(dns.lookups_total(), 1, "no lookup beyond the host's own");
}

#[tokio::test]
async fn an_engine_rule_alone_refuses_the_tunnel_by_canonical_name() {
    let (env, _) = env(&["||tracker.example^"]).await;
    failsafe(&env);
    assert!(tunnel(&env, CLOAKED).await.is_err());
}

/// The CONNECT-time CNAME check also asks the profile's own rules (its overlay engine), not just
/// the lists': an own `||tracker.example^` refuses the tunnel for that device only.
#[tokio::test]
async fn a_profiles_own_engine_rule_refuses_the_tunnel_by_canonical_name() {
    let (env, _) = env(&[]).await;
    failsafe(&env);
    let h = env.proxy.profiles();
    let p = h.profile("own", "||tracker.example^\n");
    h.device("own-dev", p, &["127.0.0.41"]);
    h.sync().await;
    let as_device = TestClient::trusting_with_opts(
        &env.proxy,
        HttpVersion::Http1,
        &[env.origin.ca_pem().as_bytes()],
        &e2e::ClientOpts::source("127.0.0.41"),
    );
    let url = env.origin.https_url(CLOAKED, "/t.js");
    assert!(as_device
        .request(reqwest::Method::GET, &url)
        .send()
        .await
        .is_err());
    assert!(env.origin.requests_for("/t.js").is_empty());
    // The default profile has no such rule: its tunnel goes through.
    assert_eq!(
        tunnel(&env, CLOAKED).await.unwrap().text().await.unwrap(),
        "real();"
    );
}
