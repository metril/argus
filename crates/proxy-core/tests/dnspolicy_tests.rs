//! What the proxy does with DNS rules: the effect for a host, as the device that asks, from the
//! lists' rules and the profile's own (which override them).

use std::net::IpAddr;
use std::sync::Arc;

use filter_engine::{build_set, ListFormat, ListInput, SharedEngine};
use proxy_core::dns::{BackendResult, CachedResolver, Resolver};
use proxy_core::dnspolicy::{block_rule, effect, rewritten_name, DnsEffect};
use proxy_core::profiles::DnsIdentity;
use proxy_core::request_ctx::{Profile, RequestCtx};

/// Every name resolves to the addresses it is given for it, else to nothing known.
struct Stub(Vec<(&'static str, Vec<IpAddr>)>);

impl Resolver for Stub {
    fn lookup(
        &self,
        name: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = BackendResult> + Send>> {
        let found = self
            .0
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, a)| a.clone());
        Box::pin(async move {
            match found {
                Some(a) => Ok((a, std::time::Duration::from_secs(60))),
                None => Err(proxy_core::dns::DnsFailure::new(
                    proxy_core::dns::FailKind::NotFound,
                    "no such name",
                )),
            }
        })
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn resolver() -> CachedResolver {
    CachedResolver::new(
        Arc::new(Stub(vec![
            ("dual.test", vec![ip("2001:db8::1"), ip("192.0.2.1")]),
            ("target.test", vec![ip("192.0.2.7")]),
        ])),
        Default::default(),
    )
}

fn engine_with(lines: &str) -> Arc<SharedEngine> {
    let e = Arc::new(SharedEngine::new());
    build_set(&[ListInput {
        id: "dns".into(),
        content: lines.into(),
        format: ListFormat::AdguardHome,
        ..Default::default()
    }])
    .install_into(&e);
    e
}

fn profile(lists: &str, own: Option<&str>) -> Profile {
    let p = Profile::new(7, 0, engine_with(lists));
    match own {
        Some(rules) => p.with_overlay(filter_engine::overlay_from_rules(rules).unwrap()),
        None => p,
    }
}

fn ctx(p: &Profile) -> RequestCtx {
    RequestCtx::anonymous(Arc::new(arc_swap::ArcSwap::from_pointee(p.clone())))
}

fn device(c: &mut RequestCtx, name: &str, tags: &[&str], addrs: &[&str]) {
    c.dns_ident = Some(Arc::new(DnsIdentity {
        name: name.into(),
        addrs: addrs.iter().map(|a| ip(a)).collect(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
    }));
}

async fn effect_of(p: &Profile, c: &RequestCtx, host: &str) -> DnsEffect {
    effect(p, c, host, Some(&resolver()), &|| false).await
}

#[tokio::test]
async fn dnsrewrite_a_dials_the_rewritten_address() {
    let p = profile("||rw.test^$dnsrewrite=198.51.100.9\n", None);
    let c = ctx(&p);
    match effect_of(&p, &c, "sub.rw.test").await {
        DnsEffect::Dial { addrs, .. } => assert_eq!(addrs, vec![ip("198.51.100.9")]),
        e => panic!("{e:?}"),
    }
    assert_eq!(effect_of(&p, &c, "other.test").await, DnsEffect::None);
}

#[tokio::test]
async fn dnsrewrite_cname_resolves_the_target_once() {
    let p = profile(
        "||alias.test^$dnsrewrite=target.test\n||loop.test^$dnsrewrite=loop.test\n",
        None,
    );
    let c = ctx(&p);
    match effect_of(&p, &c, "alias.test").await {
        DnsEffect::Dial { addrs, .. } => assert_eq!(addrs, vec![ip("192.0.2.7")]),
        e => panic!("{e:?}"),
    }
    assert_eq!(
        rewritten_name(&p, &c, "alias.test").as_deref(),
        Some("target.test")
    );
    // A CNAME to itself is a failing lookup, not a loop.
    assert!(matches!(
        effect_of(&p, &c, "loop.test").await,
        DnsEffect::Fail { .. }
    ));
}

#[tokio::test]
async fn dnsrewrite_nxdomain_and_refused_fail_the_lookup() {
    let p = profile(
        "||nx.test^$dnsrewrite=NXDOMAIN\n||ref.test^$dnsrewrite=REFUSED;;\n",
        None,
    );
    let c = ctx(&p);
    for (host, want) in [
        ("nx.test", filter_engine::dnsrules::Rcode::NxDomain),
        ("ref.test", filter_engine::dnsrules::Rcode::Refused),
    ] {
        match effect_of(&p, &c, host).await {
            DnsEffect::Fail { rcode, .. } => assert_eq!(rcode, want),
            e => panic!("{host}: {e:?}"),
        }
    }
}

#[tokio::test]
async fn dnstype_aaaa_leaves_only_v4_addresses() {
    let p = profile("||dual.test^$dnstype=AAAA\n", None);
    let c = ctx(&p);
    match effect_of(&p, &c, "dual.test").await {
        DnsEffect::Dial { addrs, .. } => assert_eq!(addrs, vec![ip("192.0.2.1")]),
        e => panic!("{e:?}"),
    }
}

#[tokio::test]
async fn dnstype_both_families_blocks_the_name() {
    let p = profile("||dual.test^$dnstype=A|AAAA\n", None);
    let c = ctx(&p);
    assert!(block_rule(&p, &c, "dual.test", &|| false).is_some());
    assert!(matches!(
        effect_of(&p, &c, "dual.test").await,
        DnsEffect::Block { .. }
    ));
}

#[tokio::test]
async fn client_and_ctag_scope_the_rules_to_the_device() {
    let p = profile(
        "||named.test^$client='Frank\\'s laptop'\n||net.test^$client=10.1.0.0/16\n||tag.test^$ctag=device_phone|~os_android\n",
        None,
    );
    let anon = ctx(&p);
    for h in ["named.test", "net.test", "tag.test"] {
        assert!(
            block_rule(&p, &anon, h, &|| false).is_none(),
            "{h}: an unknown client"
        );
    }
    let mut franks = ctx(&p);
    device(&mut franks, "Frank's laptop", &[], &[]);
    assert!(block_rule(&p, &franks, "named.test", &|| false).is_some());
    assert!(block_rule(&p, &franks, "net.test", &|| false).is_none());
    // The device's own addresses count as the client's, next to the peer address.
    let mut lan = ctx(&p);
    device(&mut lan, "x", &[], &["10.1.2.3"]);
    assert!(block_rule(&p, &lan, "net.test", &|| false).is_some());
    let mut phone = ctx(&p);
    device(&mut phone, "p", &["device_phone"], &[]);
    assert!(block_rule(&p, &phone, "tag.test", &|| false).is_some());
    let mut droid = ctx(&p);
    device(&mut droid, "p", &["device_phone", "os_android"], &[]);
    assert!(block_rule(&p, &droid, "tag.test", &|| false).is_none());
}

#[tokio::test]
async fn own_rules_dns_override_lists() {
    // The lists rewrite the name; the profile's own rules say what it is instead.
    let p = profile(
        "||x.test^$dnsrewrite=192.0.2.1\n||y.test^$dnsrewrite=192.0.2.2\n",
        Some("||x.test^$dnsrewrite=203.0.113.5\n@@||y.test^$dnsrewrite\n"),
    );
    let c = ctx(&p);
    match effect_of(&p, &c, "x.test").await {
        DnsEffect::Dial { addrs, .. } => assert_eq!(addrs, vec![ip("203.0.113.5")]),
        e => panic!("{e:?}"),
    }
    // The own exception cancels the lists' rewrite.
    assert_eq!(effect_of(&p, &c, "y.test").await, DnsEffect::None);
    // A host only the lists know is theirs.
    let p2 = profile(
        "||z.test^$dnsrewrite=192.0.2.3\n",
        Some("||x.test^$dnsrewrite=203.0.113.5\n"),
    );
    assert!(matches!(
        effect_of(&p2, &ctx(&p2), "z.test").await,
        DnsEffect::Dial { .. }
    ));
}

#[tokio::test]
async fn a_profile_without_dns_rules_costs_nothing() {
    let p = profile("||plain.test^\n", None);
    let c = ctx(&p);
    assert_eq!(effect_of(&p, &c, "plain.test").await, DnsEffect::None);
    assert!(block_rule(&p, &c, "plain.test", &|| false).is_none());
    // An IP literal is never a name.
    let p = profile("*$denyallow=allowed.test\n", None);
    assert_eq!(effect_of(&p, &ctx(&p), "192.0.2.1").await, DnsEffect::None);
}

#[tokio::test]
async fn an_engine_exception_cancels_a_plain_dns_block_but_not_an_important_one() {
    let p = profile(
        "||plain.test^$dnstype=A|AAAA\n||tf.test^$dnstype=AAAA\n||imp.test^$dnstype=A|AAAA,important\n||rw.test^$dnsrewrite=198.51.100.9\n",
        None,
    );
    let c = ctx(&p);
    let eff = |h: &'static str, exc: bool| {
        let (p, c) = (p.clone(), &c);
        async move { effect(&p, c, h, Some(&resolver()), &|| exc).await }
    };
    assert!(block_rule(&p, &c, "plain.test", &|| false).is_some());
    assert!(block_rule(&p, &c, "plain.test", &|| true).is_none());
    assert_eq!(eff("plain.test", true).await, DnsEffect::None);
    assert_eq!(eff("tf.test", true).await, DnsEffect::None);
    assert!(matches!(
        eff("plain.test", false).await,
        DnsEffect::Block { .. }
    ));
    // `$important` survives the exception.
    assert!(block_rule(&p, &c, "imp.test", &|| true).is_some());
    assert!(matches!(
        eff("imp.test", true).await,
        DnsEffect::Block { .. }
    ));
    // A rewrite is cancelled by an `@@...$dnsrewrite` exception only.
    assert!(matches!(eff("rw.test", true).await, DnsEffect::Dial { .. }));
}
