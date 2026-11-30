//! After a `429` the server says when to come back (`Retry-After`, seconds) and which bucket
//! refused (`X-RateLimit-Scope`): until then the client sends nothing, so the pollers and retries
//! do not keep hammering a limited account. Only a signed-in client's own limit (`principal`), the
//! server-wide one (`global`) or an unnamed one holds it: an address or login-attempt limit
//! (`ip`, `auth`) says nothing about the session's own requests, which are not charged to them.

const DEFAULT_S: u64 = 30;
const MAX_S: u64 = 300;

/// Whole seconds from a `Retry-After` value; `None` for a missing, date or nonsense value.
pub fn parse_retry_after(v: Option<&str>) -> Option<u64> {
    v?.trim().parse().ok()
}

/// Sign-in, sign-out and refresh are never held: they are how a client gets out of trouble.
pub fn is_exempt(path: &str) -> bool {
    path.starts_with("/auth/")
}

#[derive(Debug, Default)]
pub struct Backoff {
    until_ms: f64,
}

impl Backoff {
    pub const fn new() -> Self {
        Self { until_ms: 0.0 }
    }

    /// A `429` from the bucket named `scope` arrived: pause for `retry_after_s` (default 30 s, at
    /// least 1 s, at most 5 min), unless that bucket does not govern signed-in requests.
    pub fn hit(&mut self, scope: Option<&str>, retry_after_s: Option<u64>, now_ms: f64) {
        if matches!(scope.map(str::trim), Some("ip" | "auth")) {
            return;
        }
        let s = retry_after_s.unwrap_or(DEFAULT_S).clamp(1, MAX_S);
        self.until_ms = self.until_ms.max(now_ms + s as f64 * 1000.0);
    }

    /// Whole seconds still to wait (0: free to send).
    pub fn wait_secs(&self, now_ms: f64) -> u64 {
        if now_ms < self.until_ms {
            ((self.until_ms - now_ms) / 1000.0).ceil() as u64
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_is_whole_seconds_only() {
        assert_eq!(parse_retry_after(Some(" 7 ")), Some(7));
        assert_eq!(parse_retry_after(None), None);
        assert_eq!(
            parse_retry_after(Some("Wed, 21 Oct 2026 07:28:00 GMT")),
            None
        );
    }

    #[test]
    fn waits_out_the_server_hint_within_bounds() {
        let mut b = Backoff::new();
        assert_eq!(b.wait_secs(0.0), 0);
        b.hit(Some("principal"), Some(10), 1000.0);
        assert_eq!(b.wait_secs(1000.0), 10);
        assert_eq!(b.wait_secs(6000.0), 5);
        assert_eq!(b.wait_secs(11_000.0), 0);
        b.hit(None, None, 0.0);
        assert_eq!(b.wait_secs(0.0), 30);
        b.hit(Some("global"), Some(99_999), 0.0);
        assert_eq!(b.wait_secs(0.0), 300);
        let mut z = Backoff::new();
        z.hit(None, Some(0), 0.0);
        assert_eq!(z.wait_secs(0.0), 1);
    }

    #[test]
    fn auth_calls_are_never_held() {
        for p in ["/auth/login", "/auth/logout", "/auth/refresh", "/auth/me"] {
            assert!(is_exempt(p), "{p}");
        }
        assert!(!is_exempt("/stats/filter"));
    }

    #[test]
    fn an_address_or_login_limit_does_not_hold_a_signed_in_client() {
        let mut b = Backoff::new();
        b.hit(Some("ip"), Some(60), 0.0);
        b.hit(Some("auth"), Some(60), 0.0);
        assert_eq!(b.wait_secs(0.0), 0);
        b.hit(Some("principal"), Some(7), 0.0);
        assert_eq!(b.wait_secs(0.0), 7);
    }
}
