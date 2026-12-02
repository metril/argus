//! DNS rules (AdGuard Home's `$dnsrewrite`, `$dnstype`, `$client`, `$ctag`, a hostlike
//! `$denyallow`) as they apply to a request: what the name of its host resolves to, or whether it
//! resolves at all, for the device that makes it. The rules and their semantics are
//! `filter_engine::dnsrules`; this module decides what the proxy does with a verdict.
//!
//! A profile's own rules are asked first and, when they say anything about the host, are the
//! answer (they override the lists); otherwise the lists' rules are.

use std::net::IpAddr;
use std::sync::Arc;

use filter_engine::dnsrules::{DnsClient, DnsRules, DnsVerdict, Rcode};

use crate::dns::CachedResolver;
use crate::request_ctx::{Profile, RequestCtx};

/// What the proxy does for a host's DNS verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsEffect {
    /// No rule says anything: the host resolves as always.
    None,
    /// The name does not resolve: the request is blocked like a rule's block.
    Block { rule: String },
    /// The name fails with `rcode`: the request fails like a failed lookup.
    Fail { rcode: Rcode, rule: String },
    /// The request connects to exactly these addresses (a rewrite, or a family filter applied to
    /// what the name resolves to).
    Dial { addrs: Vec<IpAddr>, rule: String },
}

impl DnsEffect {
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

/// The DNS rule tables of `profile` that have rules: the own overlay's and the lists'.
fn tables(profile: &Profile) -> (Option<Arc<DnsRules>>, Option<Arc<DnsRules>>) {
    let pick = |e: &filter_engine::SharedEngine| {
        e.with_generation(|g| (!g.dns().is_empty()).then(|| g.dns().clone()))
    };
    (
        profile
            .overlay
            .as_ref()
            .filter(|o| o.is_enabled())
            .and_then(|o| pick(o)),
        pick(&profile.engine),
    )
}

/// The lower-case host without a trailing dot, or `None` for an IP literal (which no name
/// resolves to).
fn name_of(host: &str) -> Option<String> {
    let h = host.trim_end_matches('.');
    if h.is_empty() || h.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(h.to_ascii_lowercase())
}

fn verdict_for(
    (own, lists): &(Option<Arc<DnsRules>>, Option<Arc<DnsRules>>),
    rctx: &RequestCtx,
    name: &str,
) -> DnsVerdict {
    let peer = crate::profiles::normalize_ip(rctx.client_addr.ip());
    let mut ips = vec![peer];
    let (cname, tags): (Option<&str>, &[String]) = match &rctx.dns_ident {
        Some(d) => {
            ips.extend(d.addrs.iter().copied().filter(|a| *a != peer));
            (Some(d.name.as_str()), d.tags.as_slice())
        }
        None => (None, &[]),
    };
    let client = DnsClient {
        name: cname,
        ips: &ips,
        tags,
    };
    if let Some(o) = own {
        let v = o.decide(name, &client);
        if v.is_match() {
            return v;
        }
    }
    lists
        .as_ref()
        .map_or(DnsVerdict::NoMatch, |l| l.decide(name, &client))
}

/// [`verdict_for`], with the network engine's exception taken into account: a plain `@@||host^`
/// of the engine cancels a DNS block or family filter, unless that rule is `$important` (AdGuard
/// Home's semantics). A rewrite is never cancelled by it.
fn judged(
    t: &(Option<Arc<DnsRules>>, Option<Arc<DnsRules>>),
    rctx: &RequestCtx,
    name: &str,
    excepted: &(dyn Fn() -> bool + Sync),
) -> DnsVerdict {
    match verdict_for(t, rctx, name) {
        // Asked only when a cancellable rule applies (the engine lookup is not free).
        DnsVerdict::Block {
            important: false, ..
        }
        | DnsVerdict::TypeFilter {
            important: false, ..
        } if excepted() => DnsVerdict::NoMatch,
        v => v,
    }
}

/// The rule that blocks `host` for the device of `rctx`, when one does (no resolution needed: a
/// rewrite or a family filter is [`effect`]'s). Costs two length tests for a profile with no DNS
/// rules.
pub fn block_rule(
    profile: &Profile,
    rctx: &RequestCtx,
    host: &str,
    excepted: &(dyn Fn() -> bool + Sync),
) -> Option<String> {
    let t = tables(profile);
    if t.0.is_none() && t.1.is_none() {
        return None;
    }
    let name = name_of(host)?;
    match judged(&t, rctx, &name, excepted) {
        DnsVerdict::Block { rule, .. } => Some(rule),
        _ => None,
    }
}

/// The name a CNAME rewrite makes of `host` for the device of `rctx` (CNAME uncloaking judges it
/// in place of the name's real canonical name), when a rule rewrites it.
pub fn rewritten_name(profile: &Profile, rctx: &RequestCtx, host: &str) -> Option<String> {
    let t = tables(profile);
    if t.0.is_none() && t.1.is_none() {
        return None;
    }
    let name = name_of(host)?;
    match verdict_for(&t, rctx, &name) {
        DnsVerdict::Rewrite {
            cname: Some(c),
            rcode: Rcode::NoError,
            ..
        } if c != name => Some(c),
        _ => None,
    }
}

/// What to do for a request to `host` (a name) made by the device of `rctx`. Resolves through
/// `dns` when a rule needs the name resolved (a CNAME rewrite, a family filter).
pub async fn effect(
    profile: &Profile,
    rctx: &RequestCtx,
    host: &str,
    dns: Option<&CachedResolver>,
    excepted: &(dyn Fn() -> bool + Sync),
) -> DnsEffect {
    let t = tables(profile);
    if t.0.is_none() && t.1.is_none() {
        return DnsEffect::None;
    }
    let Some(name) = name_of(host) else {
        return DnsEffect::None;
    };
    match judged(&t, rctx, &name, excepted) {
        DnsVerdict::NoMatch | DnsVerdict::Allow { .. } => DnsEffect::None,
        DnsVerdict::Block { rule, .. } => DnsEffect::Block { rule },
        DnsVerdict::TypeFilter {
            drop_a,
            drop_aaaa,
            rule,
            ..
        } => {
            let all = match lookup(dns, &name).await {
                Ok(a) => a,
                // The ordinary connection reports the failure itself.
                Err(_) => return DnsEffect::None,
            };
            let addrs: Vec<IpAddr> = all
                .into_iter()
                .filter(|a| !(a.is_ipv4() && drop_a || a.is_ipv6() && drop_aaaa))
                .collect();
            if addrs.is_empty() {
                // Only the dropped family exists: the name has no address of the other.
                return DnsEffect::Fail {
                    rcode: Rcode::NoError,
                    rule,
                };
            }
            DnsEffect::Dial { addrs, rule }
        }
        DnsVerdict::Rewrite {
            addrs,
            cname,
            rcode,
            rules,
        } => {
            let rule = rules.first().cloned().unwrap_or_default();
            if rcode != Rcode::NoError {
                return DnsEffect::Fail { rcode, rule };
            }
            if let Some(target) = cname {
                // One hop: the target's own rules are not asked again, so rewrites cannot loop.
                if target == name {
                    return DnsEffect::Fail {
                        rcode: Rcode::ServFail,
                        rule,
                    };
                }
                return match lookup(dns, &target).await {
                    Ok(a) if !a.is_empty() => DnsEffect::Dial { addrs: a, rule },
                    _ => DnsEffect::Fail {
                        rcode: Rcode::ServFail,
                        rule,
                    },
                };
            }
            if addrs.is_empty() {
                // `NOERROR` with no record: the name exists and has no address.
                return DnsEffect::Fail { rcode, rule };
            }
            DnsEffect::Dial { addrs, rule }
        }
    }
}

async fn lookup(dns: Option<&CachedResolver>, name: &str) -> Result<Vec<IpAddr>, String> {
    match dns {
        Some(r) => r.resolve(name).await.map(|a| a.to_vec()),
        None => tokio::net::lookup_host((name, 0))
            .await
            .map(|it| it.map(|a| a.ip()).collect())
            .map_err(|e| e.to_string()),
    }
}

/// The addresses of `addrs` the destination policy allows (the rewritten address is judged like
/// a resolved one); `Err` is the refusal of the first, when none is allowed.
pub fn vet(
    policy: &common::net_policy::NetPolicy,
    addrs: &[IpAddr],
    port: u16,
) -> Result<Vec<IpAddr>, common::net_policy::Refusal> {
    let strict = policy.is_own_port(port);
    let mut ok = Vec::with_capacity(addrs.len());
    let mut first = None;
    for ip in addrs {
        let v = if strict {
            policy.check_ip_strict(*ip)
        } else {
            policy.check_ip(*ip)
        };
        match v {
            Ok(()) => ok.push(*ip),
            Err(r) => {
                first.get_or_insert(r);
            }
        }
    }
    match (ok.is_empty(), first) {
        (true, Some(r)) => Err(r),
        _ => Ok(ok),
    }
}

/// A human sentence for a failed name, for the error page and the log.
pub fn fail_text(rcode: Rcode, host: &str, rule: &str) -> String {
    match rcode {
        Rcode::NoError => format!("DNS: {host} has no address (rule {rule})"),
        r => format!("DNS: {host} answered {} (rule {rule})", r.as_str()),
    }
}
