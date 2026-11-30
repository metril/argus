//! Who pays for a request: valid credentials charge the principal, everything else the address.
//! These drive the router directly with a peer address (the in-process test server has none, and
//! so is never limited by address).

mod common;

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Request, StatusCode},
};
use common::TestContext;
use std::net::SocketAddr;
use tower::ServiceExt;

struct Resp {
    status: StatusCode,
    retry_after: Option<String>,
}

async fn send(
    ctx: &TestContext,
    ip: &str,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
) -> Resp {
    let mut b = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        b = b.header(*k, v);
    }
    let mut req = b.body(Body::empty()).unwrap();
    let peer: SocketAddr = format!("{ip}:4000").parse().unwrap();
    req.extensions_mut().insert(ConnectInfo(peer));
    let resp = ctx.router.clone().oneshot(req).await.unwrap();
    Resp {
        status: resp.status(),
        retry_after: resp
            .headers()
            .get(header::RETRY_AFTER)
            .map(|v| v.to_str().unwrap().to_string()),
    }
}

fn bearer(s: &str) -> [(&'static str, String); 1] {
    [("authorization", format!("Bearer {s}"))]
}

async fn ctx(ip_rpm: u64, user_rpm: u64) -> TestContext {
    TestContext::with_config(|c| {
        c.rate_limit.ip_requests_per_minute = ip_rpm;
        c.rate_limit.user_requests_per_minute = user_rpm;
    })
    .await
    .unwrap()
}

const LISTS: &str = "/api/v1/lists";

#[tokio::test]
async fn valid_token_is_not_charged_to_the_address() {
    let ctx = ctx(3, 1000).await;
    let admin = ctx.admin().await;
    let secret = ctx.token(&admin, &["lists:read"]).await;
    for _ in 0..20 {
        let r = send(&ctx, "10.0.0.1", "GET", LISTS, &bearer(&secret)).await;
        assert_eq!(r.status, StatusCode::OK);
    }
    // The address bucket is untouched: unauthenticated requests still have all 3.
    for _ in 0..3 {
        let r = send(&ctx, "10.0.0.1", "GET", "/api/v1/health", &[]).await;
        assert_eq!(r.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn valid_session_cookie_is_not_charged_to_the_address() {
    let ctx = ctx(3, 1000).await;
    let admin = ctx.admin().await;
    let cookie = [("cookie", format!("access_token={}", admin.access))];
    for _ in 0..20 {
        let r = send(&ctx, "10.0.0.2", "GET", LISTS, &cookie).await;
        assert_eq!(r.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn invalid_credentials_are_charged_to_the_address_and_limited() {
    let ctx = ctx(3, 1000).await;
    for junk in [
        bearer("argus_junk"),
        // A junk session cookie.
        [("authorization", String::new())],
    ] {
        let ip = if junk[0].1.is_empty() {
            "10.0.0.4"
        } else {
            "10.0.0.3"
        };
        let h: Vec<(&str, String)> = if junk[0].1.is_empty() {
            vec![("cookie", "access_token=not.a.jwt".to_string())]
        } else {
            junk.to_vec()
        };
        let mut codes = vec![];
        for _ in 0..6 {
            codes.push(send(&ctx, ip, "GET", LISTS, &h).await.status);
        }
        assert_eq!(codes[..3], [StatusCode::UNAUTHORIZED; 3], "{codes:?}");
        assert_eq!(codes[3..], [StatusCode::TOO_MANY_REQUESTS; 3], "{codes:?}");
    }
}

#[tokio::test]
async fn junk_credentials_on_unmatched_and_public_paths_are_limited_too() {
    let ctx = ctx(3, 1000).await;
    for path in ["/api/v1/no-such-route", "/api/v1/health"] {
        let ip = if path.ends_with("health") {
            "10.0.1.1"
        } else {
            "10.0.1.2"
        };
        let mut limited = 0;
        for _ in 0..8 {
            if send(&ctx, ip, "GET", path, &bearer("junk")).await.status
                == StatusCode::TOO_MANY_REQUESTS
            {
                limited += 1;
            }
        }
        assert_eq!(limited, 5, "{path}");
    }
}

#[tokio::test]
async fn unauthenticated_requests_are_limited_per_address() {
    let ctx = ctx(3, 1000).await;
    for _ in 0..3 {
        let r = send(&ctx, "10.0.0.5", "GET", "/api/v1/health", &[]).await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let r = send(&ctx, "10.0.0.5", "GET", "/api/v1/health", &[]).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // Another address has its own bucket.
    let r = send(&ctx, "10.0.0.6", "GET", "/api/v1/health", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn a_valid_client_keeps_working_while_its_address_is_exhausted() {
    let ctx = ctx(3, 1000).await;
    let admin = ctx.admin().await;
    let secret = ctx.token(&admin, &["lists:read"]).await;
    for _ in 0..6 {
        send(&ctx, "10.0.0.7", "GET", LISTS, &bearer("junk")).await;
    }
    assert_eq!(
        send(&ctx, "10.0.0.7", "GET", LISTS, &bearer("junk"))
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        send(&ctx, "10.0.0.7", "GET", LISTS, &bearer(&secret))
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn two_principals_on_one_address_are_independent() {
    let ctx = ctx(1000, 3).await;
    let admin = ctx.admin().await;
    let a = ctx.token(&admin, &["lists:read"]).await;
    let b = ctx.token(&admin, &["lists:read"]).await;
    let mut a_codes = vec![];
    for _ in 0..6 {
        a_codes.push(
            send(&ctx, "10.0.0.8", "GET", LISTS, &bearer(&a))
                .await
                .status,
        );
    }
    assert_eq!(
        a_codes.iter().filter(|c| **c == StatusCode::OK).count(),
        3,
        "{a_codes:?}"
    );
    for _ in 0..3 {
        let r = send(&ctx, "10.0.0.8", "GET", LISTS, &bearer(&b)).await;
        assert_eq!(r.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn every_429_carries_retry_after() {
    let ctx = ctx(1, 1).await;
    let admin = ctx.admin().await;
    let secret = ctx.token(&admin, &["lists:read"]).await;
    send(&ctx, "10.0.0.9", "GET", "/api/v1/health", &[]).await;
    let by_ip = send(&ctx, "10.0.0.9", "GET", "/api/v1/health", &[]).await;
    assert_eq!(by_ip.status, StatusCode::TOO_MANY_REQUESTS);
    let secs: u64 = by_ip.retry_after.expect("Retry-After").parse().unwrap();
    assert!((1..=120).contains(&secs));
    send(&ctx, "10.0.0.10", "GET", LISTS, &bearer(&secret)).await;
    let by_principal = send(&ctx, "10.0.0.10", "GET", LISTS, &bearer(&secret)).await;
    assert_eq!(by_principal.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(by_principal.retry_after.unwrap().parse::<u64>().unwrap() >= 1);
}

#[tokio::test]
async fn login_stays_brute_force_limited_whatever_credentials_ride_along() {
    let ctx = TestContext::with_config(|c| {
        c.network.auth_requests_per_minute = 2;
    })
    .await
    .unwrap();
    let admin = ctx.admin().await;
    let secret = ctx.token(&admin, &["lists:read"]).await;
    let mut codes = vec![];
    for i in 0..5 {
        // Alternate a valid bearer header and none: neither skips the credential bucket.
        let h = if i % 2 == 0 {
            bearer(&secret).to_vec()
        } else {
            vec![]
        };
        codes.push(
            send(&ctx, "10.0.0.11", "POST", "/api/v1/auth/login", &h)
                .await
                .status,
        );
    }
    assert_eq!(
        codes
            .iter()
            .filter(|c| **c == StatusCode::TOO_MANY_REQUESTS)
            .count(),
        3,
        "{codes:?}"
    );
}

#[tokio::test]
async fn static_web_ui_files_do_not_use_the_address_bucket() {
    let dist = tempfile::TempDir::new().unwrap();
    std::fs::write(dist.path().join("index.html"), "<html>APP SHELL</html>").unwrap();
    std::fs::write(dist.path().join("app.js"), "x").unwrap();
    let p = dist.path().to_path_buf();
    let ctx = TestContext::with_config(move |c| {
        c.webui.enabled = true;
        c.webui.dist_path = p;
        c.rate_limit.ip_requests_per_minute = 3;
    })
    .await
    .unwrap();
    for _ in 0..30 {
        for path in ["/app.js", "/", "/logs"] {
            let r = send(&ctx, "10.0.0.12", "GET", path, &[]).await;
            assert_eq!(r.status, StatusCode::OK, "{path}");
        }
    }
    // The API behind the same address is still limited.
    let mut limited = false;
    for _ in 0..5 {
        limited |= send(&ctx, "10.0.0.12", "GET", "/api/v1/health", &[])
            .await
            .status
            == StatusCode::TOO_MANY_REQUESTS;
    }
    assert!(limited);
}
