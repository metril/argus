//! DNS rules (`$dnsrewrite`, `$dnstype`, `$client`, `$ctag`) in the extended-rule index: enforced
//! by the proxy's DNS table, not by the index, and reported as such.

use ext_rules::*;

fn state(raw: &str) -> RuleState {
    let mut r = ExtRule::new(ExtKind::Dns, raw);
    r.list = "dns".into();
    ExtIndex::build(&[r]).state_of(0).cloned().expect("state")
}

#[test]
fn dnstype_mx_not_applicable() {
    for raw in [
        "||x.test^$dnstype=MX",
        "||x.test^$dnstype=TXT|SRV",
        "||x.test^$dnsrewrite=NOERROR;MX;10 mail.x.test",
        "||x.test^$dnsrewrite=NOERROR;TXT;hello",
    ] {
        match state(raw) {
            RuleState::NotApplicable(why) => assert!(why.contains("DNS server"), "{raw}: {why}"),
            s => panic!("{raw}: {s:?}"),
        }
    }
}

#[test]
fn enforced_dns_rules_and_malformed_ones() {
    for raw in [
        "||x.test^$dnsrewrite=1.2.3.4",
        "||x.test^$dnsrewrite=NXDOMAIN",
        "||x.test^$dnstype=A|AAAA,client=10.0.0.0/8",
        "@@||x.test^$dnsrewrite",
        "||x.test^$ctag=device_tv|~os_android",
        "*$denyallow=a.test|b.test",
    ] {
        assert!(
            matches!(state(raw), RuleState::Active),
            "{raw}: {:?}",
            state(raw)
        );
    }
    for raw in [
        "||x.test^$dnsrewrite",
        "||x.test^$ctag=nope",
        "||x.test^$client='open",
    ] {
        assert!(
            matches!(state(raw), RuleState::Invalid(_)),
            "{raw}: {:?}",
            state(raw)
        );
    }
}
