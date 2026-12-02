//! DNS rules (`$dnsrewrite`, `$dnstype`, `$client`) through the real proxy. Names resolve, by
//! default, to a loopback address nothing listens on, so a request only reaches the origin when a
//! rule rewrote where its name goes.

use std::net::IpAddr;
use std::sync::Arc;

use e2e::{EntryMode, HttpVersion, MockResponse, TestClient, TestEnv, TestOrigin, TestProxy};
use filter_engine::{build_set, ListFormat, ListInput};
use proxy_core::dns::{BackendResult, CachedResolver, DnsFailure, FailKind, Resolver};

/// `real.test` is the origin; every other name is a loopback address nobody listens on.
struct Dead;

impl Resolver for Dead {
    fn lookup(
        &self,
        name: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = BackendResult> + Send>> {
        let ip: IpAddr = if name == "real.test" {
            "127.0.0.1".parse().unwrap()
        } else {
            "127.0.0.2".parse().unwrap()
        };
        Box::pin(async move {
            if ip.is_loopback() {
                Ok((vec![ip], std::time::Duration::from_secs(60)))
            } else {
                Err(DnsFailure::new(FailKind::NotFound, "unreachable"))
            }
        })
    }
}

async fn env() -> TestEnv {
    let origin = TestOrigin::start().await;
    let dns = Arc::new(CachedResolver::new(Arc::new(Dead), Default::default()));
    let proxy = TestProxy::start_resolving(EntryMode::Explicit, &origin, &[], &[], dns)
        .await
        .expect("start proxy");
    origin.route("/p", MockResponse::ok("origin-body"));
    TestEnv {
        origin,
        proxy,
        mode: EntryMode::Explicit,
    }
}

fn install(env: &TestEnv, lines: &str) {
    build_set(&[ListInput {
        id: "dns".into(),
        content: lines.into(),
        format: ListFormat::AdguardHome,
        ..Default::default()
    }])
    .install_into(&env.proxy.engine);
}

async fn get(env: &TestEnv, host: &str) -> Result<reqwest::Response, reqwest::Error> {
    env.client_with(HttpVersion::Http1)
        .request(reqwest::Method::GET, &env.origin.https_url(host, "/p"))
        .send()
        .await
}

async fn ok_body(env: &TestEnv, host: &str) -> Option<String> {
    match get(env, host).await {
        Ok(r) if r.status() == 200 => r.text().await.ok(),
        _ => None,
    }
}

#[tokio::test]
async fn dnsrewrite_a_connects_there() {
    let env = env().await;
    assert_eq!(ok_body(&env, "rw.test").await, None, "the dead address");
    install(&env, "||rw.test^$dnsrewrite=127.0.0.1\n");
    assert_eq!(
        ok_body(&env, "rw.test").await.as_deref(),
        Some("origin-body")
    );
    assert_eq!(
        ok_body(&env, "sub.rw.test").await.as_deref(),
        Some("origin-body")
    );
    assert_eq!(
        ok_body(&env, "other.test").await,
        None,
        "no rule: still dead"
    );
}

#[tokio::test]
async fn dnsrewrite_multiple_a_combine() {
    let env = env().await;
    // The first address refuses the connection; the second is the origin.
    install(
        &env,
        "||two.test^$dnsrewrite=127.0.0.2\n||two.test^$dnsrewrite=127.0.0.1\n",
    );
    assert_eq!(
        ok_body(&env, "two.test").await.as_deref(),
        Some("origin-body")
    );
}

#[tokio::test]
async fn dnsrewrite_cname_resolves_target() {
    let env = env().await;
    install(&env, "||alias.test^$dnsrewrite=real.test\n");
    assert_eq!(
        ok_body(&env, "alias.test").await.as_deref(),
        Some("origin-body")
    );
}

#[tokio::test]
async fn dnsrewrite_nxdomain_fails() {
    let env = env().await;
    install(
        &env,
        "||nx.test^$dnsrewrite=NXDOMAIN\n||ok.test^$dnsrewrite=127.0.0.1\n",
    );
    let r = get(&env, "nx.test").await;
    assert!(
        r.as_ref().map_or(true, |r| r.status() != 200),
        "the name does not resolve: {r:?}"
    );
    assert!(env.origin.requests_for("/p").is_empty());
    assert!(ok_body(&env, "ok.test").await.is_some());
}

#[tokio::test]
async fn dnsrewrite_exception_cancels() {
    let env = env().await;
    install(
        &env,
        "||rw.test^$dnsrewrite=127.0.0.1\n@@||rw.test^$dnsrewrite\n",
    );
    assert_eq!(
        ok_body(&env, "rw.test").await,
        None,
        "back to the dead address"
    );
}

#[tokio::test]
async fn dnsrewrite_beats_block() {
    let env = env().await;
    install(
        &env,
        "||rw.test^$client=127.0.0.1\n||rw.test^$dnsrewrite=127.0.0.1\n",
    );
    // The device is the loopback client: its block would apply, but the rewrite outranks it.
    assert_eq!(
        ok_body(&env, "rw.test").await.as_deref(),
        Some("origin-body")
    );
}

#[tokio::test]
async fn client_scoped_block_applies_to_that_client_only() {
    let env = env().await;
    install(
        &env,
        "||scoped.test^$client=127.0.0.1\n||other.test^$client=10.9.9.9\n",
    );
    env.origin.route("/p", MockResponse::ok("origin-body"));
    let blocked = get(&env, "scoped.test").await;
    assert!(e2e::was_blocked(&blocked), "{blocked:?}");
    // A client rule for another address does not apply: the (dead) address is dialled.
    let r = get(&env, "other.test").await;
    assert!(!e2e::was_blocked(&r) || r.is_err(), "{r:?}");
}

#[tokio::test]
async fn tunnel_uses_rewritten_addr() {
    let origin = TestOrigin::start().await;
    let dns = Arc::new(CachedResolver::new(Arc::new(Dead), Default::default()));
    let proxy = TestProxy::start_resolving(
        EntryMode::Explicit,
        &origin,
        &[],
        &["pinned.test", "tun.test"],
        dns,
    )
    .await
    .expect("start proxy");
    origin.route("/p", MockResponse::ok("origin-direct"));
    let env = TestEnv {
        origin,
        proxy,
        mode: EntryMode::Explicit,
    };
    let direct = TestClient::trusting(
        &env.proxy,
        HttpVersion::Http1,
        &[env.origin.ca_pem().as_bytes()],
    );
    let url = |h: &str| env.origin.https_url(h, "/p");
    // The name resolves to the dead address: the tunnel cannot connect.
    assert!(direct.try_get(&url("tun.test")).await.is_err());
    install(&env, "||tun.test^$dnsrewrite=127.0.0.1\n");
    let r = direct
        .try_get(&url("tun.test"))
        .await
        .expect("tunnel to the rewritten address");
    assert_eq!(r.text().await.unwrap(), "origin-direct");
    // A rewrite that fails the lookup ends the tunnel.
    install(&env, "||pinned.test^$dnsrewrite=NXDOMAIN\n");
    assert!(direct.try_get(&url("pinned.test")).await.is_err());
}

/// Install a DNS list and a network list (whose plain `@@||host^` is an engine exception).
fn install_both(env: &TestEnv, dns: &str, net: &str) {
    let input = |id: &str, content: &str, format| ListInput {
        id: id.into(),
        content: content.into(),
        format,
        ..Default::default()
    };
    build_set(&[
        input("dns", dns, ListFormat::AdguardHome),
        input("net", net, ListFormat::Auto),
    ])
    .install_into(&env.proxy.engine);
}

#[tokio::test]
async fn a_plain_engine_exception_cancels_a_dns_block_but_not_an_important_one() {
    let env = env().await;
    install_both(&env, "||real.test^$dnstype=A|AAAA\n", "@@||real.test^\n");
    assert_eq!(
        ok_body(&env, "real.test").await.as_deref(),
        Some("origin-body"),
        "the exception cancels the block"
    );
    install_both(&env, "||real.test^$dnstype=A|AAAA\n", "");
    assert_eq!(ok_body(&env, "real.test").await, None, "blocked without it");
    install_both(
        &env,
        "||real.test^$dnstype=A|AAAA,important\n",
        "@@||real.test^\n",
    );
    assert_eq!(
        ok_body(&env, "real.test").await,
        None,
        "`$important` is not cancelled"
    );
}
