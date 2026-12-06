#![forbid(unsafe_code)]

use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives, servers};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Rdata, Type};
use pharos_server::{Action, Handler, Protocol};
use stats_alloc::INSTRUMENTED_SYSTEM;

#[tokio::test]
async fn file_queries_do_not_allocate() {
    if crate::run_isolated("file_allocations::file_queries_do_not_allocate") {
        return;
    }
    file_queries_do_not_allocate_body().await;
}

async fn file_queries_do_not_allocate_body() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let text = format!("example.org:0 {{\n file {path} {{\n reload 0\n }}\n}}");
    let blocks = parse("Corefile", &text).unwrap();
    let (mut servers, _) = servers(configure::<Chain>(&blocks, directives()).unwrap()).unwrap();
    let (_, server) = servers.drain().next().unwrap();
    // RFC 1035 §4.1.2: A Question carries QNAME, QTYPE, and QCLASS.
    let queries = [
        "www.example.org.",
        "alias.example.org.",
        "foo.old.example.org.",
        "foo.wild.example.org.",
        "foo.child.example.org.",
        "absent.example.org.",
    ]
    .iter()
    .map(|name| {
        let name: Name = name.parse().unwrap();
        let mut query = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut query, 512, 1, 0x0100).unwrap();
        builder
            .question(
                NameRef::parse(name.as_wire(), 0).unwrap(),
                Type::A,
                Class::IN,
            )
            .unwrap();
        let _ = builder.finish();
        query
    })
    .collect::<Vec<_>>();
    let client = "127.0.0.1:1001".parse().unwrap();
    let mut response = Vec::with_capacity(65535);
    for query in &queries {
        assert_eq!(
            server
                .handle(query, client, Protocol::Udp, &mut response)
                .await,
            Action::Respond
        );
    }
    let before = INSTRUMENTED_SYSTEM.stats();
    for _ in 0..100 {
        for query in &queries {
            assert_eq!(
                server
                    .handle(query, client, Protocol::Udp, &mut response)
                    .await,
                Action::Respond
            );
        }
    }
    let after = INSTRUMENTED_SYSTEM.stats();
    assert_eq!(after.allocations - before.allocations, 0);
    assert_eq!(after.reallocations - before.reallocations, 0);
}

#[tokio::test]
async fn svcb_target_processing_does_not_allocate_after_warmup() {
    if crate::run_isolated(
        "file_allocations::svcb_target_processing_does_not_allocate_after_warmup",
    ) {
        return;
    }
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/svcb-additional.zone"
    );
    let text = format!("example.org:0 {{\n file {path} {{\n reload 0\n }}\n}}");
    let blocks = parse("Corefile", &text).unwrap();
    let (mut servers, _) = servers(configure::<Chain>(&blocks, directives()).unwrap()).unwrap();
    let (_, server) = servers.drain().next().unwrap();
    let name: Name = "svc.example.org.".parse().unwrap();
    let mut query = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut query, 512, 1, 0x0100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::SVCB,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let client = "127.0.0.1:1001".parse().unwrap();
    let mut response = Vec::with_capacity(65535);
    assert_eq!(
        server
            .handle(&query, client, Protocol::Udp, &mut response)
            .await,
        Action::Respond
    );
    let message = Message::parse(&response).unwrap();
    // RFC 9460 §4.1: SVCB replies SHOULD include in-zone TargetName records in Additional.
    assert!(message.additionals().any(|rr| rr.rtype == Type::SVCB));
    assert!(message.additionals().any(|rr| rr.rtype == Type::A));

    let before = INSTRUMENTED_SYSTEM.stats();
    for _ in 0..100 {
        assert_eq!(
            server
                .handle(&query, client, Protocol::Udp, &mut response)
                .await,
            Action::Respond
        );
    }
    let after = INSTRUMENTED_SYSTEM.stats();
    assert_eq!(after.allocations - before.allocations, 0);
    assert_eq!(after.reallocations - before.reallocations, 0);
}

#[tokio::test]
async fn dname_self_lookup_allocates_and_resolves_target() {
    if crate::run_isolated("file_allocations::dname_self_lookup_allocates_and_resolves_target") {
        return;
    }
    dname_self_lookup().await;
}

// RFC 6672 §3.2: Substitute the DNAME owner suffix and continue resolution at the resulting name.
async fn dname_self_lookup() {
    let original = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let external = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/external.zone"
    );
    let text = format!(
        ".:0 {{\n file {original} example.org {{\n reload 0\n }}\n file {external} external.test {{\n reload 0\n }}\n}}"
    );
    let blocks = parse("Corefile", &text).unwrap();
    let (mut servers, _) = servers(configure::<Chain>(&blocks, directives()).unwrap()).unwrap();
    let (_, server) = servers.drain().next().unwrap();
    let name: Name = "leaf.outside-dname.example.org.".parse().unwrap();
    let mut query = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut query, 512, 1, 0x0100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let client = "127.0.0.1:1001".parse().unwrap();
    let mut response = Vec::with_capacity(65535);
    assert_eq!(
        server
            .handle(&query, client, Protocol::Udp, &mut response)
            .await,
        Action::Respond
    );
    let before = INSTRUMENTED_SYSTEM.stats();
    assert_eq!(
        server
            .handle(&query, client, Protocol::Udp, &mut response)
            .await,
        Action::Respond
    );
    let after = INSTRUMENTED_SYSTEM.stats();
    assert!(after.allocations > before.allocations);
    let response = Message::parse(&response).unwrap();
    assert!(response.answers().any(|record| matches!(record.data(), Ok(Rdata::A(address)) if address == std::net::Ipv4Addr::new(192, 0, 2, 88))));
}

#[tokio::test]
async fn in_zone_cname_ns_and_apex_soa_self_lookups_allocate() {
    if crate::run_isolated("file_allocations::in_zone_cname_ns_and_apex_soa_self_lookups_allocate")
    {
        return;
    }
    in_zone_cname_self_lookups().await;
}

// RFC 1034 §3.6.2: A non-CNAME query follows the CNAME alias to its canonical target.
async fn in_zone_cname_self_lookups() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/in-zone-self-lookup.zone"
    );
    let config = format!("example.org:0 {{\n file {path} {{\n reload 0\n }}\n}}");
    let blocks = parse("Corefile", &config).unwrap();
    let (mut servers, _) = servers(configure::<Chain>(&blocks, directives()).unwrap()).unwrap();
    let (_, server) = servers.drain().next().unwrap();
    let client = "127.0.0.1:1001".parse().unwrap();
    let mut response = Vec::with_capacity(65535);
    // RFC 1034 §4.3.2: Add the matching CNAME to Answer, then restart lookup at its target.
    for (name, kind) in [
        ("alias-ns.example.org.", Type::NS),
        ("alias-soa.example.org.", Type::SOA),
    ] {
        let name: Name = name.parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x0100).unwrap();
        builder
            .question(NameRef::parse(name.as_wire(), 0).unwrap(), kind, Class::IN)
            .unwrap();
        let _ = builder.finish();
        assert_eq!(
            server
                .handle(&wire, client, Protocol::Udp, &mut response)
                .await,
            Action::Respond
        );
        let before = INSTRUMENTED_SYSTEM.stats();
        assert_eq!(
            server
                .handle(&wire, client, Protocol::Udp, &mut response)
                .await,
            Action::Respond
        );
        let after = INSTRUMENTED_SYSTEM.stats();
        assert!(after.allocations > before.allocations, "{name} {kind:?}");
        let message = Message::parse(&response).unwrap();
        assert_eq!(message.rcode(), pharos_proto::Rcode::NOERROR);
        assert_eq!(message.answers().next().unwrap().rtype, Type::CNAME);
        if kind == Type::NS {
            assert_eq!(message.authorities().next().unwrap().rtype, Type::SOA);
        } else {
            assert_eq!(message.answers().nth(1).unwrap().rtype, Type::SOA);
        }
    }
}

#[cfg(feature = "plugin-metadata")]
#[tokio::test]
async fn signed_wildcard_and_denial_queries_do_not_allocate() {
    if crate::run_isolated("file_allocations::signed_wildcard_and_denial_queries_do_not_allocate") {
        return;
    }
    signed_queries().await;
}

#[cfg(feature = "plugin-metadata")]
async fn signed_queries() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/dnssex-signed.zone"
    );
    let text = format!("dnssex.nl:0 {{\n metadata\n file {path} {{\n reload 0\n }}\n}}");
    let blocks = parse("Corefile", &text).unwrap();
    let (mut servers, _) = servers(configure::<Chain>(&blocks, directives()).unwrap()).unwrap();
    let (_, server) = servers.drain().next().unwrap();
    let mut queries = Vec::new();
    for (name, kind) in [
        ("wild.dnssex.nl.", Type::TXT),
        ("wild.dnssex.nl.", Type::SRV),
        ("a.dnssex.nl.", Type::A),
    ] {
        let name: Name = name.parse().unwrap();
        let mut query = Vec::with_capacity(1232);
        let mut builder = MessageBuilder::new(&mut query, 1232, 1, 0x0100).unwrap();
        builder
            .question(NameRef::parse(name.as_wire(), 0).unwrap(), kind, Class::IN)
            .unwrap();
        builder
            .record(
                pharos_proto::Section::Additional,
                NameRef::parse(&[0], 0).unwrap(),
                Type::OPT,
                Class(1232),
                0x8000,
                &[],
            )
            .unwrap();
        let _ = builder.finish();
        queries.push(query);
    }
    let client = "127.0.0.1:1001".parse().unwrap();
    let mut response = Vec::with_capacity(65535);
    for query in &queries {
        assert_eq!(
            server
                .handle(query, client, Protocol::Udp, &mut response)
                .await,
            Action::Respond
        );
    }
    let before = INSTRUMENTED_SYSTEM.stats();
    for _ in 0..100 {
        for query in &queries {
            assert_eq!(
                server
                    .handle(query, client, Protocol::Udp, &mut response)
                    .await,
                Action::Respond
            );
        }
    }
    let after = INSTRUMENTED_SYSTEM.stats();
    assert_eq!(after.allocations - before.allocations, 0);
    assert_eq!(after.reallocations - before.reallocations, 0);
}
