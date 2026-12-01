//! Plain HTTP and `$network`: the host is resolved once for the request. The same address is
//! judged against the rules and dialled (no second lookup, nothing for the name to change in
//! between).

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use filter_engine::SharedEngine;
use proxy_core::config::ProxyConfig;
use proxy_core::dns::{BackendResult, CachedResolver, DnsCacheConfig, DnsHandle, Resolver};
use proxy_core::upstream::UpstreamOptions;
use proxy_core::{ProxyContext, ProxyServer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Every name resolves to loopback; counts the backend lookups (the cache is off: TTL zero).
struct Loopback(AtomicU64);

impl Resolver for Loopback {
    fn lookup(&self, _name: &str) -> Pin<Box<dyn Future<Output = BackendResult> + Send>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok((vec!["127.0.0.1".parse().unwrap()], Duration::ZERO)) })
    }
}

async fn origin() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\norigin",
                    )
                    .await;
            });
        }
    });
    port
}

#[tokio::test]
async fn a_plain_request_is_resolved_once_and_dialled_where_it_was_judged() {
    let origin_port = origin().await;
    let mut config = ProxyConfig::default();
    config.proxy.host = "127.0.0.1".into();
    config.proxy.block_private_destinations = false;
    config.mitm.enabled = false;
    let backend = Arc::new(Loopback(AtomicU64::new(0)));
    let dns = Arc::new(CachedResolver::new(
        backend.clone(),
        DnsCacheConfig {
            capacity: 16,
            min_ttl: Duration::ZERO,
            max_ttl: Duration::ZERO,
            negative_ttl: Duration::ZERO,
            optimistic: false,
        },
    ));
    let mut opts = UpstreamOptions::from_config(&config);
    opts.dns = Some(dns.clone());
    opts.policy = Arc::new(
        proxy_core::policy::DestPolicy::new(false, &["127.0.0.0/8".to_string()])
            .unwrap()
            .with_resolver(Arc::new(DnsHandle(dns.clone()))),
    );
    let engine = Arc::new(SharedEngine::new());
    let input = [filter_engine::ListInput {
        id: "\0custom".into(),
        content: "||plain.test^\n@@127.0.0.1$network\n".into(),
        format: filter_engine::ListFormat::Abp,
        allowlist: false,
        trusted: true,
        includes: Default::default(),
        source_url: None,
    }];
    let built = filter_engine::build_set(&input);
    let mut ext = built.ext;
    ext.iter_mut().for_each(|e| e.trusted = true);
    let index = Arc::new(ext_rules::ExtIndex::build(&ext));
    let live = filter_engine::build_engine(&built.blob, &engine.resources());
    engine.install_set_full(
        Arc::new(built.blob),
        Arc::new(built.specific),
        live,
        Some(index),
        Arc::new(ext),
        Arc::new(built.ip),
        Arc::new(built.domains),
        Arc::new(built.origins),
    );
    let ctx = Arc::new(ProxyContext::with_upstream(engine, &opts, true).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = ProxyServer::new(config, ctx).unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(1);
    tokio::spawn(async move {
        let _ = server.serve(listener, tx).await;
    });

    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{port}")).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let r = client
        .get(format!("http://plain.test:{origin_port}/p"))
        .send()
        .await
        .expect("the exception forwards the request unfiltered");
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "origin");
    assert_eq!(backend.0.load(Ordering::SeqCst), 1, "one resolution");
}
