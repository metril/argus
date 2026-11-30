//! Rate limiting.
//!
//! Buckets: a global one, a per-IP one, a much stricter per-IP one for credential endpoints, and
//! a per-principal one (user, or API token) that the authorizer charges once the caller is known.
//!
//! Who pays for a request:
//! - valid credentials: the principal's bucket only, so several signed-in clients behind one
//!   address (the extension, web UI tabs) do not starve each other;
//! - no credentials, or credentials that fail: the address's bucket;
//! - static web UI files (any `GET`/`HEAD` outside `/api/`): only the global bucket, since a page
//!   load fetches dozens of them and they carry no secrets and do no work.
//!
//! A request that carries credentials on an API path cannot be classified here, so its address
//! charge is deferred to the authorizer ([`DeferredIp`]); anything that never reaches it (an
//! unmatched path, a route with no declaration) is charged after the handler ran.

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, Method},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use super::request_id::ClientInfo;
use crate::auth::middleware::ACCESS_TOKEN_COOKIE;
use crate::error::ApiError;
use crate::state::{AppState, RetryAfter};

fn is_credential_endpoint(path: &str) -> bool {
    matches!(
        path.rsplit_once("/auth/"),
        Some((_, "login" | "register" | "refresh" | "extension-token"))
    )
}

/// An address charge the authorizer settles: nothing if the credentials turn out valid, one hit
/// on the address's bucket otherwise.
#[derive(Clone)]
pub struct DeferredIp {
    ip: IpAddr,
    settled: Arc<AtomicBool>,
}

/// Does the request present credentials (a bearer header or the session cookie)?
fn carries_credentials(h: &HeaderMap) -> bool {
    if h.contains_key(header::AUTHORIZATION) {
        return true;
    }
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .any(|c| {
            c.trim()
                .split_once('=')
                .is_some_and(|(k, v)| k == ACCESS_TOKEN_COOKIE && !v.is_empty())
        })
}

fn throttled(message: &str, r: RetryAfter) -> ApiError {
    ApiError::RateLimited {
        message: message.into(),
        retry_after: r.0,
    }
}

fn charge(state: &AppState, d: &DeferredIp) -> Result<(), ApiError> {
    if d.settled.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    state.rate_limiters.check_ip(d.ip).map_err(|r| {
        tracing::warn!("Rate limit exceeded for {}", d.ip);
        throttled("Too many requests, slow down", r)
    })
}

/// Charge the deferred address hit now (public route, or failed authentication). A no-op when
/// nothing was deferred.
pub fn charge_deferred_ip(state: &AppState, req: &Request) -> Result<(), ApiError> {
    match req.extensions().get::<DeferredIp>() {
        Some(d) => charge(state, d),
        None => Ok(()),
    }
}

/// The credentials were valid: the address pays nothing for this request.
pub fn settle_deferred_ip(req: &Request) {
    if let Some(d) = req.extensions().get::<DeferredIp>() {
        d.settled.store(true, Ordering::Release);
    }
}

pub async fn rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    if let Err(r) = state.rate_limiters.check_global() {
        return throttled("Server is under heavy load, try again later", r).into_response();
    }
    let Some(ip) = req.extensions().get::<ClientInfo>().and_then(|c| c.ip) else {
        return next.run(req).await;
    };
    let path = req.uri().path();
    let is_api = path.starts_with("/api/");
    let read = matches!(*req.method(), Method::GET | Method::HEAD);
    if !is_api && read {
        return next.run(req).await;
    }
    if req.method() == Method::POST && is_credential_endpoint(path) {
        if let Err(r) = state.rate_limiters.check_auth(ip) {
            tracing::warn!("Rate limit exceeded for {ip}");
            return throttled("Too many requests, slow down", r).into_response();
        }
    }
    if !(is_api && carries_credentials(req.headers())) {
        return match state.rate_limiters.check_ip(ip) {
            Ok(()) => next.run(req).await,
            Err(r) => {
                tracing::warn!("Rate limit exceeded for {ip}");
                throttled("Too many requests, slow down", r).into_response()
            }
        };
    }
    let deferred = DeferredIp {
        ip,
        settled: Arc::new(AtomicBool::new(false)),
    };
    req.extensions_mut().insert(deferred.clone());
    let resp = next.run(req).await;
    // Never reached the authorizer: unauthenticated as far as the address bucket is concerned.
    match charge(&state, &deferred) {
        Ok(()) => resp,
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::RateLimiters;

    #[test]
    fn credentials_are_the_bearer_header_or_the_session_cookie() {
        let mut h = HeaderMap::new();
        assert!(!carries_credentials(&h));
        h.insert(header::COOKIE, "a=b; csrf_token=x".parse().unwrap());
        assert!(!carries_credentials(&h));
        h.insert(
            header::COOKIE,
            format!("a=b; {ACCESS_TOKEN_COOKIE}=jwt").parse().unwrap(),
        );
        assert!(carries_credentials(&h));
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, "Bearer x".parse().unwrap());
        assert!(carries_credentials(&h));
    }

    #[test]
    fn credential_endpoints_are_stricter() {
        assert!(is_credential_endpoint("/api/v1/auth/login"));
        assert!(is_credential_endpoint("/api/v1/auth/extension-token"));
        assert!(!is_credential_endpoint("/api/v1/auth/me"));
        let l = RateLimiters::new(1000, 1000, 1000, 2);
        let ip = "127.0.0.1".parse().unwrap();
        assert!(l.check_auth(ip).is_ok() && l.check_auth(ip).is_ok());
        assert!(l.check_auth(ip).is_err());
        assert!(l.check_ip(ip).is_ok());
    }

    #[test]
    fn principal_buckets_are_independent() {
        let l = RateLimiters::new(1000, 1000, 1, 10);
        assert!(l.check_principal("token:a").is_ok());
        let wait = l.check_principal("token:a").unwrap_err();
        assert!(wait.0 >= 1);
        assert!(l.check_principal("token:b").is_ok());
    }
}
