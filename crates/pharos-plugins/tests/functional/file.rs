#![forbid(unsafe_code)]

use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives, servers};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Rcode, Rdata, Type};
use pharos_server::{Action, Context, Handler, Metadata, Outcome, Phase, Protocol, Transport};

async fn handle_query(text: &str, name: &str) -> (Action, Vec<u8>) {
    let blocks = configure::<Chain>(&parse("Corefile", text).unwrap(), directives()).unwrap();
    let (mut listeners, _) = servers(blocks).unwrap();
    let (_, server) = listeners.drain().next().unwrap();
    let name: Name = name.parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x0100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(65535);
    let action = server
        .handle(
            &wire,
            "127.0.0.1:1234".parse().unwrap(),
            Protocol::Udp,
            &mut response,
        )
        .await;
    (action, response)
}

#[tokio::test]
async fn serves_zone_and_negative_answers() {
    let zonefile = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let corefile = format!("example.org:53 {{\n file {zonefile}\n}}");
    let blocks = parse("Corefile", &corefile).unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    let domain: Name = "example.org.".parse().unwrap();
    for (name, kind, rcode, answers, authorities) in [
        ("www.example.org.", Type::A, Rcode::NOERROR, 1, 1),
        ("www.example.org.", Type::AAAA, Rcode::NOERROR, 0, 1),
        ("missing.example.org.", Type::A, Rcode::NXDOMAIN, 0, 1),
    ] {
        let name: Name = name.parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x0100).unwrap();
        builder
            .question(NameRef::parse(name.as_wire(), 0).unwrap(), kind, Class::IN)
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        let mut slots = [None; 8];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:1234".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &domain,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
        let response = Message::parse(&response).unwrap();
        assert!(response.aa());
        assert_eq!(response.rcode(), rcode);
        assert_eq!(response.answer_count(), answers);
        assert_eq!(response.authority_count(), authorities);
    }
}

#[tokio::test]
async fn special_use_names_are_negative_unless_an_explicit_zone_matches() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let unconfigured = format!(".:0 {{\n file {fixture} example.org.\n}}");
    let (action, wire) = handle_query(&unconfigured, "service.test.").await;
    assert_eq!(action, Action::Respond);
    let response = Message::parse(&wire).unwrap();
    assert!(!response.aa());
    assert_eq!(response.rcode(), Rcode::NXDOMAIN);
    let soa = response
        .authorities()
        .find(|record| record.rtype == Type::SOA)
        .unwrap();
    assert_eq!(soa.name.to_string(), "test.");
    assert_eq!(soa.ttl, 604_800);
    assert_eq!(soa.rdata.len(), 47);
    let mname = NameRef::parse(soa.rdata, 0).unwrap();
    assert_eq!(mname.to_string(), "localhost.");
    let rname = NameRef::parse(soa.rdata, mname.wire_len()).unwrap();
    assert_eq!(rname.to_string(), "nobody.invalid.");
    assert!(matches!(
        soa.data().unwrap(),
        Rdata::Soa {
            minimum: 604_800,
            ..
        }
    ));

    let path = std::env::temp_dir().join(format!("pharos-special-{}.zone", std::process::id()));
    std::fs::write(
        &path,
        "@ 60 IN SOA ns.test. nobody.invalid. 1 2 3 4 5\n@ 60 IN NS ns.test.\nwww 60 IN A 192.0.2.9\n",
    )
    .unwrap();
    let configured = format!(".:0 {{\n cache\n file {} test.\n}}", path.display());
    let (action, wire) = handle_query(&configured, "www.test.").await;
    assert_eq!(action, Action::Respond);
    let response = Message::parse(&wire).unwrap();
    assert_eq!(response.rcode(), Rcode::NOERROR);
    assert_eq!(response.answers().next().unwrap().rdata, [192, 0, 2, 9]);

    std::fs::write(
        &path,
        "@ 60 IN SOA ns.invalid. nobody.invalid. 1 2 3 4 5\n@ 60 IN NS ns.invalid.\nwww 60 IN A 192.0.2.11\n",
    )
    .unwrap();
    let configured = format!(".:0 {{\n cache\n file {} invalid.\n}}", path.display());
    let (action, wire) = handle_query(&configured, "www.invalid.").await;
    assert_eq!(action, Action::Respond);
    let response = Message::parse(&wire).unwrap();
    assert_eq!(response.rcode(), Rcode::NOERROR);
    assert_eq!(response.answers().next().unwrap().rdata, [192, 0, 2, 11]);

    std::fs::write(
        &path,
        "@ 60 IN SOA ns.10.in-addr.arpa. nobody.invalid. 1 2 3 4 5\n@ 60 IN NS ns.10.in-addr.arpa.\n1 60 IN A 192.0.2.10\n",
    )
    .unwrap();
    let configured = format!(
        ".:0 {{\n local\n cache\n file {} 10.in-addr.arpa.\n}}",
        path.display()
    );
    let (action, wire) = handle_query(&configured, "1.10.in-addr.arpa.").await;
    std::fs::remove_file(path).unwrap();
    assert_eq!(action, Action::Respond);
    assert_eq!(
        Message::parse(&wire)
            .unwrap()
            .answers()
            .next()
            .unwrap()
            .rdata,
        [192, 0, 2, 10]
    );
}

#[tokio::test]
async fn cache_special_fallback_returns_nxdomain_after_plugins_pass() {
    let (action, wire) = handle_query(".:0 {\n local\n cache\n}", "service.test.").await;
    assert_eq!(action, Action::Respond);
    let response = Message::parse(&wire).unwrap();
    assert!(!response.aa());
    assert_eq!(response.flags() & 0x0080, 0);
    assert_eq!(response.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        response
            .authorities()
            .find(|record| record.rtype == Type::SOA)
            .unwrap()
            .name
            .to_string(),
        "test."
    );
}

#[tokio::test]
async fn serves_aliases_wildcards_and_referrals() {
    let zonefile = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let corefile = format!("example.org:53 {{\n file {zonefile}\n}}");
    let blocks = parse("Corefile", &corefile).unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    let domain: Name = "example.org.".parse().unwrap();
    for (name, aa, answers, authority, additional) in [
        ("alias.example.org.", true, 2, 1, 0),
        ("foo.wild.example.org.", true, 1, 1, 0),
        ("foo.child.example.org.", false, 0, 1, 1),
        ("empty.example.org.", true, 0, 1, 0),
    ] {
        let name: Name = name.parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x0100).unwrap();
        builder
            .question(
                NameRef::parse(name.as_wire(), 0).unwrap(),
                Type::A,
                Class::IN,
            )
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        let mut slots = [None; 8];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:1234".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &domain,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.rcode(), Rcode::NOERROR, "{name}");
        assert_eq!(response.aa(), aa, "{name}");
        assert_eq!(response.answer_count(), answers, "{name}");
        assert_eq!(response.authority_count(), authority, "{name}");
        assert_eq!(response.additional_count(), additional, "{name}");
    }
}

// RFC 6672 §3.2: DNAME restarts ANY through its target; CNAME ANY stops at the owner.
#[tokio::test]
async fn any_cname_stops_but_dname_any_restarts() {
    use pharos_server::{Action, Handler, ListenerKey, Router, Server};
    use std::sync::Arc;

    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    async fn query(server: &Arc<Server<Chain>>, name: &str) -> Vec<Type> {
        let name: Name = name.parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 7, 0x0100).unwrap();
        builder
            .question(
                NameRef::parse(name.as_wire(), 0).unwrap(),
                Type::ANY,
                Class::IN,
            )
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(4096);
        assert_eq!(
            Handler::handle_shared(
                server,
                &wire,
                "127.0.0.1:1234".parse().unwrap(),
                Protocol::Udp,
                &mut response,
            )
            .await,
            Action::Respond
        );
        Message::parse(&response)
            .unwrap()
            .answers()
            .map(|rr| rr.rtype)
            .collect()
    }

    let path = std::env::temp_dir().join(format!("pharos-any-alias-{}.zone", std::process::id()));
    let _cleanup = Cleanup(path.clone());
    std::fs::write(
        &path,
        concat!(
            "@ 60 IN SOA ns.example.org. hostmaster.example.org. 1 2 3 4 5\n",
            "@ 60 IN NS ns.example.org.\n",
            "alias 60 IN CNAME middle.example.org.\n",
            "middle 60 IN CNAME target.example.org.\n",
            "target 60 IN A 192.0.2.1\n",
            "d 60 IN DNAME target.example.org.\n",
            "x.target 60 IN CNAME leaf.target.example.org.\n",
            "leaf.target 60 IN A 192.0.2.2\n",
        ),
    )
    .unwrap();
    let corefile = format!("example.org:53 {{\n file {}\n}}", path.display());
    let chain = configure::<Chain>(&parse("Corefile", &corefile).unwrap(), directives())
        .unwrap()
        .remove(0)
        .config;
    let key = ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let mut router = Router::default();
    router.add(key, "example.org.".parse().unwrap(), Some(chain), vec![]);
    let server = Arc::new(Server::new(router, key));

    assert_eq!(query(&server, "alias.example.org.").await, [Type::CNAME]);
    assert_eq!(
        query(&server, "x.d.example.org.").await,
        [Type::DNAME, Type::CNAME, Type::CNAME]
    );
}

#[tokio::test]
async fn reload_replaces_only_changed_serial() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/file-reload-test.zone");
    let original = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    ))
    .unwrap();
    std::fs::write(&path, &original).unwrap();
    let corefile = format!(
        "example.org:53 {{\n file {} {{\n reload 10ms\n }}\n}}",
        path.display()
    );
    let blocks = parse("Corefile", &corefile).unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    let chain = &configured[0].config;
    chain.lifecycle.run(Phase::Startup).await.unwrap();
    std::fs::write(
        &path,
        original
            .replace(" 1 7200", " 2 7200")
            .replace("192.0.2.1", "192.0.2.9"),
    )
    .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let name: Name = "www.example.org.".parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x0100).unwrap();
        builder
            .question(
                NameRef::parse(name.as_wire(), 0).unwrap(),
                Type::A,
                Class::IN,
            )
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        let mut slots = [None; 8];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:1234".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &name,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        assert_eq!(chain.serve(&mut cx).await, Outcome::Response);
        let response = Message::parse(&response).unwrap();
        if response.answers().next().unwrap().rdata == [192, 0, 2, 9] {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "Zone did not reload");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    chain.lifecycle.run(Phase::Shutdown).await.unwrap();
    std::fs::remove_file(path).unwrap();
}

#[cfg(feature = "plugin-transfer")]
#[test]
fn axfr_and_current_or_newer_ixfr_have_soa_framing() {
    use pharos_plugins::transfer::{TransferRequest, Transferer};
    let zonefile = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let corefile = format!("example.org:53 {{\n file {zonefile}\n}}");
    let blocks = parse("Corefile", &corefile).unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    let plugin = configured[0].config.file.as_ref().unwrap();
    let apex: Name = "example.org.".parse().unwrap();
    for (kind, serial, expected, authoritative) in [
        (Type::AXFR, 0, 2, true),
        (Type::IXFR, 1, 1, false),
        (Type::IXFR, 2, 1, false),
        (Type::IXFR, u32::MAX, 2, true),
    ] {
        let mut stream = plugin
            .transfer(TransferRequest {
                zone: NameRef::parse(apex.as_wire(), 0).unwrap(),
                serial,
                id: 1,
                flags: 0,
                protocol: Protocol::Tcp,
                qtype: kind,
                qclass: Class::IN,
            })
            .unwrap()
            .unwrap();
        let mut wire = Vec::with_capacity(65535);
        let mut types = Vec::new();
        while stream.next(&mut wire).unwrap() {
            let message = Message::parse(&wire).unwrap();
            assert_eq!(message.aa(), authoritative);
            types.extend(message.answers().map(|record| record.rtype));
        }
        assert_eq!(types.first(), Some(&Type::SOA));
        assert_eq!(types.last(), Some(&Type::SOA));
        assert_eq!(
            types.iter().filter(|kind| **kind == Type::SOA).count(),
            expected
        );
    }
}

#[cfg(feature = "plugin-transfer")]
#[test]
fn large_zone_transfer_streams_without_losing_records() {
    use pharos_plugins::transfer::{TransferRequest, Transferer};
    use std::fmt::Write;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/file-large-transfer.zone");
    let mut text = String::from(
        "@ 3600 IN SOA ns.example.org. hostmaster.example.org. 1 2 3 4 5\n@ 3600 IN NS ns.example.org.\n",
    );
    for index in 0..900 {
        writeln!(text, "n{index} 60 IN TXT \"{}\"", "x".repeat(100)).unwrap();
    }
    std::fs::write(&path, text).unwrap();
    let corefile = format!("example.org:53 {{\n file {}\n}}", path.display());
    let configured =
        configure::<Chain>(&parse("Corefile", &corefile).unwrap(), directives()).unwrap();
    let apex: Name = "example.org.".parse().unwrap();
    let mut stream = configured[0]
        .config
        .file
        .as_ref()
        .unwrap()
        .transfer(TransferRequest {
            zone: NameRef::parse(apex.as_wire(), 0).unwrap(),
            serial: 0,
            id: 1,
            flags: 0,
            protocol: Protocol::Tcp,
            qtype: Type::AXFR,
            qclass: Class::IN,
        })
        .unwrap()
        .unwrap();
    let mut wire = Vec::with_capacity(65535);
    let mut count = 0;
    let mut messages = 0;
    let mut first = None;
    let mut last = None;
    while stream.next(&mut wire).unwrap() {
        messages += 1;
        for rr in Message::parse(&wire).unwrap().answers() {
            first.get_or_insert(rr.rtype);
            last = Some(rr.rtype);
            count += 1;
        }
    }
    assert!(messages > 1);
    assert_eq!(first, Some(Type::SOA));
    assert_eq!(last, Some(Type::SOA));
    assert_eq!(count, 903);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn dnssec_ok_serves_rrsigs_and_nsec_denial() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/signed.zone"
    );
    let corefile = format!("example.org:53 {{\n file {path}\n}}");
    let blocks = parse("Corefile", &corefile).unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    for (name, kind, expected_answer, expected_authority) in [
        (
            "www.example.org.",
            Type::A,
            vec![Type::A, Type::RRSIG],
            vec![Type::NS, Type::RRSIG],
        ),
        (
            "www.example.org.",
            Type::AAAA,
            vec![],
            vec![Type::SOA, Type::RRSIG, Type::NSEC, Type::RRSIG],
        ),
        (
            "missing.example.org.",
            Type::A,
            vec![],
            vec![Type::SOA, Type::RRSIG, Type::NSEC, Type::RRSIG],
        ),
    ] {
        let name: Name = name.parse().unwrap();
        let mut wire = Vec::with_capacity(1232);
        let mut builder = MessageBuilder::new(&mut wire, 1232, 1, 0x0100).unwrap();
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
        let mut response = Vec::with_capacity(1232);
        let mut slots = [None; 8];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:1234".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &name,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 1232,
        };
        assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
        let response = Message::parse(&response).unwrap();
        assert_eq!(
            response.answers().map(|rr| rr.rtype).collect::<Vec<_>>(),
            expected_answer
        );
        assert_eq!(
            response
                .authorities()
                .map(|rr| rr.rtype)
                .collect::<Vec<_>>(),
            expected_authority
        );
    }
}

#[tokio::test]
async fn external_alias_preserves_target_rcode_and_truncation() {
    let wire = external_alias_test(Some(Rcode::SERVFAIL)).await;
    let response = Message::parse(&wire).unwrap();
    assert_eq!(response.rcode(), Rcode::SERVFAIL);
    assert!(response.tc());
    assert_eq!(response.answer_count(), 1);
}

// RFC 2308 §2.2: a CNAME into a Referral keeps the delegation and claims no NODATA.
#[tokio::test]
async fn external_alias_to_a_referral_keeps_the_delegation() {
    let wire = external_alias_test(None).await;
    let response = Message::parse(&wire).unwrap();
    assert_eq!(response.rcode(), Rcode::NOERROR);
    assert_eq!(response.answer_count(), 1);
    let authority: Vec<_> = response
        .authorities()
        .map(|rr| (rr.name.to_string(), rr.rtype))
        .collect();
    assert_eq!(authority, [("outside.test.".to_owned(), Type::NS)]);
    let additional: Vec<_> = response
        .additionals()
        .map(|rr| (rr.name.to_string(), rr.rtype))
        .collect();
    assert_eq!(additional, [("ns.outside.test.".to_owned(), Type::A)]);
}

#[tokio::test]
async fn overlong_dname_with_self_lookup_returns_one_dname() {
    use pharos_server::{Action, Handler, ListenerKey, Router, Server};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    struct CountSelfLookup {
        chain: Chain,
        calls: Arc<AtomicUsize>,
    }
    impl pharos_server::Chain for CountSelfLookup {
        async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
            if cx.self_lookup_depth() != 0 {
                self.calls.fetch_add(1, Ordering::Relaxed);
            }
            pharos_server::Chain::serve(&self.chain, cx).await
        }
        fn is_empty(&self) -> bool {
            false
        }
    }

    let path = std::env::temp_dir().join(format!("pharos-yxdomain-{}.zone", std::process::id()));
    let _cleanup = Cleanup(path.clone());
    let long_label = "a".repeat(63);
    let target = format!("{}.{}.", "t".repeat(63), "u".repeat(30));
    let zone = format!(
        "@ 60 IN SOA ns.example.org. hostmaster.example.org. 1 2 3 4 5\n@ 60 IN NS ns.example.org.\nd.example.org. 60 IN DNAME {target}\n"
    );
    std::fs::write(&path, zone).unwrap();
    let corefile = format!("example.org:53 {{\n file {}\n}}", path.display());
    let chain = configure::<Chain>(&parse("Corefile", &corefile).unwrap(), directives())
        .unwrap()
        .remove(0)
        .config;
    let key = ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let mut router = Router::default();
    router.add(
        key,
        "example.org.".parse().unwrap(),
        Some(CountSelfLookup {
            chain,
            calls: Arc::clone(&calls),
        }),
        vec![],
    );
    let server = Arc::new(Server::new(router, key));
    let query_name: Name = format!("{long_label}.{long_label}.{long_label}.d.example.org.")
        .parse()
        .unwrap();
    let mut query = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut query, 512, 1, 0).unwrap();
    builder
        .question(
            NameRef::parse(query_name.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(65535);
    assert_eq!(
        Handler::handle_shared(
            &server,
            &query,
            "127.0.0.1:1234".parse().unwrap(),
            Protocol::Udp,
            &mut response,
        )
        .await,
        Action::Respond
    );
    let response = Message::parse(&response).unwrap();
    assert_eq!(response.rcode(), Rcode::YXDOMAIN);
    assert_eq!(
        response
            .answers()
            .filter(|rr| rr.rtype == Type::DNAME)
            .count(),
        1
    );
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[cfg(feature = "plugin-transfer")]
#[tokio::test]
async fn axfr_class_mismatch_returns_notauth_on_wire() {
    use pharos_plugins::servers;
    use pharos_server::{Action, Handler};

    let zonefile = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/coredns-miek.zone"
    );
    let corefile = format!(
        "miek.nl:53 {{\n chaos v1 author\n file {zonefile}\n transfer miek.nl {{\n to *\n }}\n}}"
    );
    let (servers, _) =
        servers(configure::<Chain>(&parse("Corefile", &corefile).unwrap(), directives()).unwrap())
            .unwrap();
    let server = servers.values().next().unwrap();
    assert!(server.allow_non_in);
    let apex: Name = "miek.nl.".parse().unwrap();
    let mut query = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut query, 512, 1, 0).unwrap();
    builder
        .question(
            NameRef::parse(apex.as_wire(), 0).unwrap(),
            Type::AXFR,
            Class::CH,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(512);
    assert_eq!(
        server
            .handle(
                &query,
                "127.0.0.1:1234".parse().unwrap(),
                Protocol::Tcp,
                &mut response,
            )
            .await,
        Action::Respond
    );
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::NOTAUTH);
}

/// Resolves `external.example.org.` with its CNAME target answered by a stub Server Block: a
/// truncated reply with `target`'s RCODE, or a Referral for `None`.
async fn external_alias_test(target: Option<Rcode>) -> Vec<u8> {
    use pharos_proto::Section;
    use pharos_server::{Action, Handler, ListenerKey, Router, Server};
    use std::sync::Arc;
    enum Route {
        File(Box<Chain>),
        Target(Rcode),
        Referral,
    }
    impl pharos_server::Chain for Route {
        async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
            match self {
                Self::File(chain) => chain.serve(cx).await,
                Self::Target(rcode) => {
                    let question = cx.query.questions().next().unwrap();
                    let flags = 0x8200 | (rcode.0 & 15);
                    let mut builder =
                        MessageBuilder::new(cx.response, 512, cx.query.id(), flags).unwrap();
                    builder
                        .question(question.name, question.qtype, question.qclass)
                        .unwrap();
                    // RFC 6891 §6.1.3: the OPT TTL holds the upper bits of an extended RCODE.
                    if rcode.0 > 15 {
                        builder
                            .record(
                                Section::Additional,
                                NameRef::parse(&[0], 0).unwrap(),
                                Type::OPT,
                                Class(1232),
                                u32::from(rcode.0 >> 4) << 24,
                                &[],
                            )
                            .unwrap();
                    }
                    let _ = builder.finish();
                    Outcome::Response
                }
                Self::Referral => {
                    let question = cx.query.questions().next().unwrap();
                    let mut builder =
                        MessageBuilder::new(cx.response, 512, cx.query.id(), 0x8000).unwrap();
                    builder
                        .question(question.name, question.qtype, question.qclass)
                        .unwrap();
                    let server: Name = "ns.outside.test.".parse().unwrap();
                    let server = NameRef::parse(server.as_wire(), 0).unwrap();
                    builder
                        .record_with(
                            Section::Authority,
                            question.name,
                            Type::NS,
                            Class::IN,
                            60,
                            |writer| writer.write_name(server),
                        )
                        .unwrap();
                    builder
                        .record(
                            Section::Additional,
                            server,
                            Type::A,
                            Class::IN,
                            60,
                            &[192, 0, 2, 1],
                        )
                        .unwrap();
                    let _ = builder.finish();
                    Outcome::Response
                }
            }
        }
        fn is_empty(&self) -> bool {
            false
        }
    }
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let config = format!("example.org:53 {{\n file {path}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &config).unwrap(), directives())
        .unwrap()
        .remove(0)
        .config;
    let key = ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let mut router = Router::default();
    router.add(
        key,
        "example.org.".parse().unwrap(),
        Some(Route::File(Box::new(chain))),
        vec![],
    );
    router.add(
        key,
        "outside.test.".parse().unwrap(),
        Some(target.map_or(Route::Referral, Route::Target)),
        vec![],
    );
    let server = Arc::new(Server::new(router, key));
    let name: Name = "external.example.org.".parse().unwrap();
    let mut query = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut query, 512, 1, 0x0100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    // An extended RCODE needs a Query with OPT to travel back.
    if target.is_some_and(|rcode| rcode.0 > 15) {
        builder
            .record(
                pharos_proto::Section::Additional,
                NameRef::parse(&[0], 0).unwrap(),
                Type::OPT,
                Class(1232),
                0,
                &[],
            )
            .unwrap();
    }
    let _ = builder.finish();
    let mut wire = Vec::with_capacity(65535);
    assert_eq!(
        Handler::handle_shared(
            &server,
            &query,
            "127.0.0.1:1234".parse().unwrap(),
            Protocol::Udp,
            &mut wire
        )
        .await,
        Action::Respond
    );
    wire
}

// Derived from CoreDNS plugin/file/nsec3_test.go.
#[test]
fn nsec3_and_nsec3param_fail_the_entire_zone_load() {
    for filename in ["nsec3.zone", "nsec3param.zone"] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/file")
            .join(filename);
        let error =
            pharos_plugins::file::Zone::load("example.org.".parse().unwrap(), &path).unwrap_err();
        assert!(error.contains("NSEC3 zone is not supported"), "{error}");
    }
}

#[tokio::test]
async fn apex_ns_mx_and_srv_include_addresses() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let corefile = format!("example.org:53 {{\n file {path}\n}}");
    let configured =
        configure::<Chain>(&parse("Corefile", &corefile).unwrap(), directives()).unwrap();
    for (name, kind, authority) in [
        ("example.org.", Type::NS, 0),
        ("example.org.", Type::MX, 1),
        ("_sip._tcp.example.org.", Type::SRV, 1),
    ] {
        let name: Name = name.parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x0100).unwrap();
        builder
            .question(NameRef::parse(name.as_wire(), 0).unwrap(), kind, Class::IN)
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        let mut slots = [None; 8];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:1234".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &name,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.authority_count(), authority);
        assert_eq!(response.additional_count(), 1);
        assert_eq!(response.additionals().next().unwrap().rtype, Type::A);
    }
}

#[cfg(feature = "plugin-transfer")]
#[tokio::test]
async fn notifies_on_startup_and_reload() {
    use pharos_plugins::servers;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/file-notify-test.zone");
    let original = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    ))
    .unwrap();
    std::fs::write(&path, &original).unwrap();
    let config = format!(
        "example.org:0 {{\n file {} {{\n reload 10ms\n }}\n transfer {{\n to {address}\n }}\n}}",
        path.display()
    );
    let (_, lifecycle) =
        servers(configure::<Chain>(&parse("Corefile", &config).unwrap(), directives()).unwrap())
            .unwrap();
    lifecycle.run(Phase::Startup).await.unwrap();
    for stage in 0..4 {
        if stage == 1 {
            std::fs::write(&path, original.replace(" 1 7200", " 2 7200")).unwrap();
        }
        if stage == 2 {
            lifecycle.run(Phase::Restart).await.unwrap();
            lifecycle.run(Phase::RestartFailed).await.unwrap();
        }
        if stage == 3 {
            std::fs::write(&path, original.replace(" 1 7200", " 3 7200")).unwrap();
        }
        let mut wire = [0; 512];
        let (len, peer) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            socket.recv_from(&mut wire),
        )
        .await
        .unwrap()
        .unwrap();
        let notify = Message::parse(&wire[..len]).unwrap();
        assert_eq!(notify.opcode(), pharos_proto::Opcode::NOTIFY);
        assert_eq!(
            notify.questions().next().unwrap().name.to_string(),
            "example.org."
        );
        wire[2] |= 0x80;
        socket.send_to(&wire[..len], peer).await.unwrap();
    }
    lifecycle.run(Phase::Shutdown).await.unwrap();
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn dname_synthesizes_alias_and_follows_target() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let corefile = format!("example.org:53 {{\n file {path}\n}}");
    let configured =
        configure::<Chain>(&parse("Corefile", &corefile).unwrap(), directives()).unwrap();
    let name: Name = "foo.old.example.org.".parse().unwrap();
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
    let mut wire = Vec::with_capacity(512);
    let mut slots = [None; 8];
    let mut cx = Context {
        query: Message::parse(&query).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &name,
        metadata: Metadata::new(&mut slots),
        response: &mut wire,
        max_response_size: 512,
    };
    assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
    let response = Message::parse(&wire).unwrap();
    assert_eq!(response.rcode(), Rcode::NOERROR);
    assert_eq!(
        response.answers().map(|rr| rr.rtype).collect::<Vec<_>>(),
        vec![Type::DNAME, Type::CNAME, Type::A]
    );
}

#[tokio::test]
async fn alias_target_below_cut_returns_partial_answer_and_referral() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let corefile = format!("example.org:53 {{\n file {path}\n}}");
    let configured =
        configure::<Chain>(&parse("Corefile", &corefile).unwrap(), directives()).unwrap();
    let name: Name = "aliaschild.example.org.".parse().unwrap();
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
    let mut wire = Vec::with_capacity(512);
    let mut slots = [None; 8];
    let mut cx = Context {
        query: Message::parse(&query).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &name,
        metadata: Metadata::new(&mut slots),
        response: &mut wire,
        max_response_size: 512,
    };
    assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
    let response = Message::parse(&wire).unwrap();
    assert!(response.aa());
    assert_eq!(
        response.answers().map(|rr| rr.rtype).collect::<Vec<_>>(),
        vec![Type::CNAME]
    );
    assert_eq!(
        response.authorities().next().unwrap().name.to_string(),
        "child.example.org."
    );
    assert_eq!(response.additionals().next().unwrap().rtype, Type::A);
}

#[cfg(feature = "plugin-whoami")]
#[tokio::test]
async fn fallthrough_includes_empty_nonterminals_but_not_nodata() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let config = format!("example.org:53 {{\n file {path} {{\n fallthrough\n }}\n whoami\n}}");
    let configured =
        configure::<Chain>(&parse("Corefile", &config).unwrap(), directives()).unwrap();
    for (name, additional) in [("empty.example.org.", 2), ("www.example.org.", 0)] {
        let name: Name = name.parse().unwrap();
        let mut query = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut query, 512, 1, 0x0100).unwrap();
        builder
            .question(
                NameRef::parse(name.as_wire(), 0).unwrap(),
                Type::AAAA,
                Class::IN,
            )
            .unwrap();
        let _ = builder.finish();
        let mut wire = Vec::with_capacity(512);
        let mut slots = [None; 8];
        let mut cx = Context {
            query: Message::parse(&query).unwrap(),
            client: "127.0.0.1:1234".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &name,
            metadata: Metadata::new(&mut slots),
            response: &mut wire,
            max_response_size: 512,
        };
        assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
        assert_eq!(
            Message::parse(&wire).unwrap().additional_count(),
            additional
        );
    }
}

#[tokio::test]
async fn primary_drops_unsolicited_notify() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let config = format!("example.org:53 {{\n file {path}\n}}");
    let configured =
        configure::<Chain>(&parse("Corefile", &config).unwrap(), directives()).unwrap();
    let name: Name = "example.org.".parse().unwrap();
    let mut query = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut query, 512, 1, 4 << 11).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::SOA,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut wire = Vec::with_capacity(512);
    let mut slots = [None; 8];
    let mut cx = Context {
        query: Message::parse(&query).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &name,
        metadata: Metadata::new(&mut slots),
        response: &mut wire,
        max_response_size: 512,
    };
    assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Drop);
}

#[cfg(feature = "plugin-metadata")]
#[tokio::test]
async fn wildcard_publishes_metadata() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let config = format!("example.org:53 {{\n metadata\n file {path}\n}}");
    let configured =
        configure::<Chain>(&parse("Corefile", &config).unwrap(), directives()).unwrap();
    let name: Name = "foo.WILD.example.org.".parse().unwrap();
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
    let mut wire = Vec::with_capacity(512);
    let mut slots = [None; 8];
    let mut cx = Context {
        query: Message::parse(&query).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &name,
        metadata: Metadata::new(&mut slots),
        response: &mut wire,
        max_response_size: 512,
    };
    assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
    assert_eq!(
        cx.metadata.get("zone/wildcard"),
        Some("*.wild.example.org.")
    );
}

#[tokio::test]
async fn signed_referral_includes_ds_and_signed_sibling_glue() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/signed.zone"
    );
    let corefile = format!("example.org:53 {{\n file {path}\n}}");
    let configured =
        configure::<Chain>(&parse("Corefile", &corefile).unwrap(), directives()).unwrap();
    let name: Name = "www.child.example.org.".parse().unwrap();
    let mut query = Vec::with_capacity(1232);
    let mut builder = MessageBuilder::new(&mut query, 1232, 1, 0x0100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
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
    let mut wire = Vec::with_capacity(1232);
    let mut slots = [None; 8];
    let mut cx = Context {
        query: Message::parse(&query).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &name,
        metadata: Metadata::new(&mut slots),
        response: &mut wire,
        max_response_size: 1232,
    };
    assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
    let response = Message::parse(&wire).unwrap();
    assert!(!response.aa());
    assert_eq!(
        response
            .authorities()
            .map(|rr| rr.rtype)
            .collect::<Vec<_>>(),
        vec![Type::NS, Type::NS, Type::DS, Type::RRSIG]
    );
    let extra = response.additionals().collect::<Vec<_>>();
    assert_eq!(
        extra.iter().map(|rr| rr.rtype).collect::<Vec<_>>(),
        vec![Type::A, Type::RRSIG, Type::A]
    );
    assert_eq!(extra[0].name.to_string(), "ns.child.example.org.");
    assert_eq!(extra[1].name.to_string(), "ns.child.example.org.");
    assert_eq!(extra[2].name.to_string(), "ns.example.org.");
}

#[cfg(feature = "plugin-transfer")]
#[tokio::test]
async fn duplicate_zone_entries_notify_each_configured_name() {
    use pharos_plugins::servers;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let config = format!(
        ".:0 {{\n file {path} example.org\n file {path} example.org\n transfer example.org {{\n to {address}\n }}\n}}"
    );
    let (_, lifecycle) =
        servers(configure::<Chain>(&parse("Corefile", &config).unwrap(), directives()).unwrap())
            .unwrap();
    lifecycle.run(Phase::Startup).await.unwrap();
    for _ in 0..2 {
        let mut wire = [0; 512];
        let (len, peer) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            socket.recv_from(&mut wire),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            Message::parse(&wire[..len]).unwrap().opcode(),
            pharos_proto::Opcode::NOTIFY
        );
        wire[2] |= 0x80;
        socket.send_to(&wire[..len], peer).await.unwrap();
    }
    lifecycle.run(Phase::Shutdown).await.unwrap();
}

// RFC 6604 §3: the chain takes the RCODE of its last query cycle. A REFUSED Self Lookup is no
// cycle: this server does not serve the target (RFC 1034 §4.3.2).
#[tokio::test]
async fn external_alias_takes_the_rcode_of_the_target() {
    for (target, expected) in [
        (Rcode::NXDOMAIN, Rcode::NXDOMAIN),
        (Rcode::YXDOMAIN, Rcode::YXDOMAIN),
        (Rcode::NOTIMP, Rcode::NOTIMP),
        (Rcode::FORMERR, Rcode::FORMERR),
        (Rcode::REFUSED, Rcode::NOERROR),
        // RFC 6891 §6.1.3: an extended RCODE belongs to the lookup, not to this Response.
        (Rcode(23), Rcode::SERVFAIL),
    ] {
        let wire = external_alias_test(Some(target)).await;
        let response = Message::parse(&wire).unwrap();
        assert_eq!(response.rcode(), expected, "{target:?}");
        assert_eq!(response.flags() & 0x00f0, 0, "{target:?}");
        assert_eq!(response.answer_count(), 1, "{target:?}");
    }
}

/// A stored-signed Zone: SOA TTL 3600 and MINIMUM 120, NSEC records stored with TTL 3600.
/// Canonical order: apex, alias, child, dangling, far, ns, *.wild, www.
const SIGNED_ZONE: &str = "$TTL 3600
@ IN SOA ns.example.org. hostmaster.example.org. 1 7200 900 1209600 120
@ IN NS ns.example.org.
@ IN NSEC alias.example.org. NS SOA RRSIG NSEC
alias IN CNAME www.example.org.
alias IN NSEC child.example.org. CNAME RRSIG NSEC
child IN NS ns.child.example.org.
child IN NSEC dangling.example.org. NS RRSIG NSEC
ns.child IN A 192.0.2.3
dangling IN CNAME missing.example.org.
dangling IN NSEC far.example.org. CNAME RRSIG NSEC
far IN CNAME missing.other.test.
far IN NSEC ns.example.org. CNAME RRSIG NSEC
ns IN A 192.0.2.1
ns IN NSEC *.wild.example.org. A RRSIG NSEC
*.wild IN A 192.0.2.4
*.wild IN NSEC www.example.org. A RRSIG NSEC
www IN A 192.0.2.2
www IN NSEC example.org. A RRSIG NSEC
www IN RRSIG NSEC 13 3 3600 20370101000000 20200101000000 12345 example.org. AAAA
";

const OTHER_ZONE: &str = "$TTL 3600
@ IN SOA ns.other.test. hostmaster.other.test. 1 7200 900 1209600 60
@ IN NS ns.other.test.
@ IN NSEC ns.other.test. NS SOA RRSIG NSEC
ns IN A 192.0.2.1
ns IN NSEC other.test. A RRSIG NSEC
";

/// Serves each `(apex, zone text)` with `file` and returns the Response to a DO Query.
async fn ask_zones(zones: &[(&str, &str)], name: &str, kind: Type) -> Vec<u8> {
    static FILES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let mut corefile = String::new();
    let mut paths = Vec::new();
    for (apex, text) in zones {
        let path = std::env::temp_dir().join(format!(
            "pharos-proof-{}-{}.zone",
            std::process::id(),
            FILES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::write(&path, text).unwrap();
        corefile.push_str(&format!("{apex}:53 {{\n file {}\n}}\n", path.display()));
        paths.push(path);
    }
    let blocks = configure::<Chain>(&parse("Corefile", &corefile).unwrap(), directives()).unwrap();
    for path in paths {
        std::fs::remove_file(path).unwrap();
    }
    let (mut listeners, _) = servers(blocks).unwrap();
    let (_, server) = listeners.drain().next().unwrap();
    let name: Name = name.parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0).unwrap();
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
    let mut response = Vec::with_capacity(65535);
    let action = server
        .handle(
            &wire,
            "127.0.0.1:1234".parse().unwrap(),
            Protocol::Udp,
            &mut response,
        )
        .await;
    assert_eq!(action, Action::Respond);
    response
}

async fn ask_signed(name: &str, kind: Type) -> Vec<u8> {
    ask_zones(
        &[("example.org", SIGNED_ZONE), ("other.test", OTHER_ZONE)],
        name,
        kind,
    )
    .await
}

/// Owner and type of every Authority record.
fn authority(response: &Message<'_>) -> Vec<(String, Type)> {
    response
        .authorities()
        .map(|rr| (rr.name.to_string(), rr.rtype))
        .collect()
}

fn expected(records: &[(&str, Type)]) -> Vec<(String, Type)> {
    records
        .iter()
        .map(|(owner, kind)| ((*owner).to_owned(), *kind))
        .collect()
}

// RFC 9077 §3.2: a stored NSEC is returned with min(SOA TTL, SOA.MINIMUM); RFC 4034 §3.1.4: the
// signature keeps its Original TTL, so it still verifies.
#[tokio::test]
async fn stored_nsec_is_returned_with_the_negative_ttl() {
    for (kind, proof_in_answer) in [(Type::AAAA, false), (Type::NSEC, true)] {
        let wire = ask_signed("www.example.org.", kind).await;
        let response = Message::parse(&wire).unwrap();
        let proof: Vec<_> = if proof_in_answer {
            response.answers().collect()
        } else {
            response
                .authorities()
                .filter(|rr| rr.rtype != Type::SOA)
                .collect()
        };
        assert_eq!(
            proof
                .iter()
                .map(|rr| (rr.rtype, rr.ttl))
                .collect::<Vec<_>>(),
            [(Type::NSEC, 120), (Type::RRSIG, 120)],
            "{kind}"
        );
        assert_eq!(proof[1].rdata[4..8], 3600_u32.to_be_bytes(), "{kind}");
    }
}

// RFC 4035 §3.1.3.5: an NSEC whose next name stops before the missing name proves nothing.
#[tokio::test]
async fn nsec_that_does_not_cover_the_name_is_not_sent() {
    let zone = "$TTL 60
@ IN SOA ns.example.org. hostmaster.example.org. 1 2 3 4 5
@ IN NS ns.example.org.
@ IN NSEC a.example.org. NS SOA NSEC
a IN A 192.0.2.1
a IN NSEC a\\000.example.org. A NSEC
";
    let wire = ask_zones(&[("example.org", zone)], "b.example.org.", Type::A).await;
    let response = Message::parse(&wire).unwrap();
    assert_eq!(response.rcode(), Rcode::NXDOMAIN);
    // The apex NSEC still denies `*.example.org.`.
    assert_eq!(
        authority(&response),
        expected(&[("example.org.", Type::SOA), ("example.org.", Type::NSEC)])
    );
}

// RFC 4035 §2.3: glue has no NSEC, so the delegation's NSEC covers the names sorting after it.
#[tokio::test]
async fn name_after_glue_is_denied_by_the_delegation_nsec() {
    let wire = ask_signed("d.example.org.", Type::A).await;
    let response = Message::parse(&wire).unwrap();
    assert_eq!(
        authority(&response),
        expected(&[
            ("example.org.", Type::SOA),
            ("child.example.org.", Type::NSEC),
            ("example.org.", Type::NSEC),
        ])
    );
}

// RFC 4035 §3.1.3.3: a wildcard answer denies a closer match, also with the wildcard's own NSEC.
#[tokio::test]
async fn wildcard_answer_proves_there_is_no_closer_name() {
    let wire = ask_signed("x.wild.example.org.", Type::A).await;
    let response = Message::parse(&wire).unwrap();
    assert_eq!(response.answer_count(), 1);
    assert_eq!(
        authority(&response),
        expected(&[
            ("example.org.", Type::NS),
            ("*.wild.example.org.", Type::NSEC),
        ])
    );
}

// RFC 2308 §2.2, RFC 4035 §3.1.3.1: NODATA after a CNAME carries the SOA and the target's NSEC.
#[tokio::test]
async fn alias_to_a_name_without_the_type_carries_nodata_proof() {
    let wire = ask_signed("alias.example.org.", Type::AAAA).await;
    let response = Message::parse(&wire).unwrap();
    assert_eq!(response.rcode(), Rcode::NOERROR);
    assert_eq!(response.answer_count(), 1);
    assert_eq!(
        authority(&response),
        expected(&[
            ("example.org.", Type::SOA),
            ("www.example.org.", Type::NSEC),
            ("www.example.org.", Type::RRSIG),
        ])
    );
}

// RFC 2308 §2.1, RFC 6604 §3: an NXDOMAIN chain carries the SOA and proof of its last name.
#[tokio::test]
async fn alias_to_a_missing_name_carries_the_proof_of_the_target() {
    for (name, denial) in [
        (
            "dangling.example.org.",
            vec![
                ("example.org.", Type::SOA),
                ("far.example.org.", Type::NSEC),
                ("example.org.", Type::NSEC),
            ],
        ),
        // The target is in another Zone, whose one NSEC covers the name and the wildcard.
        (
            "far.example.org.",
            vec![("other.test.", Type::SOA), ("other.test.", Type::NSEC)],
        ),
    ] {
        let wire = ask_signed(name, Type::A).await;
        let response = Message::parse(&wire).unwrap();
        assert_eq!(response.rcode(), Rcode::NXDOMAIN, "{name}");
        assert_eq!(authority(&response), expected(&denial), "{name}");
    }
}

// RFC 4035 §3.1.3.4: one NSEC that proves both denials is sent once.
#[tokio::test]
async fn wildcard_alias_to_a_missing_name_sends_a_shared_nsec_once() {
    // `wm` sorts between `*.wild` and `www`, like every name the wildcard stands for.
    let zone = SIGNED_ZONE.replace("*.wild IN A 192.0.2.4", "*.wild IN CNAME wm.example.org.");
    let wire = ask_zones(&[("example.org", &zone)], "x.wild.example.org.", Type::A).await;
    let response = Message::parse(&wire).unwrap();
    assert_eq!(response.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        authority(&response),
        expected(&[
            ("example.org.", Type::SOA),
            ("*.wild.example.org.", Type::NSEC),
            ("example.org.", Type::NSEC),
        ])
    );
}

// RFC 6672 §2.2, RFC 6604 §3: a chased DNAME that overflows makes the whole chain YXDOMAIN.
#[tokio::test]
async fn alias_into_an_overflowing_dname_is_yxdomain() {
    let label = "a".repeat(63);
    let long = "t".repeat(63);
    let zone = format!(
        "@ 60 IN SOA ns.example.org. hostmaster.example.org. 1 2 3 4 5\n@ 60 IN NS ns.example.org.\nalias 60 IN CNAME {label}.{label}.{label}.d\nd 60 IN DNAME {long}.{long}.\n"
    );
    let wire = ask_zones(&[("example.org", &zone)], "alias.example.org.", Type::A).await;
    let response = Message::parse(&wire).unwrap();
    assert_eq!(response.rcode(), Rcode::YXDOMAIN);
    assert_eq!(
        response.answers().map(|rr| rr.rtype).collect::<Vec<_>>(),
        [Type::CNAME, Type::DNAME]
    );
}

// RFC 4035 §3.1.3.3: a wildcard answer reached through a CNAME keeps its closer-name proof.
#[tokio::test]
async fn alias_to_a_wildcard_name_keeps_the_proof_of_the_expansion() {
    let zone = "$TTL 60
@ IN SOA ns.example.org. hostmaster.example.org. 1 2 3 4 5
@ IN NS ns.example.org.
@ IN NSEC a.example.org. NS SOA NSEC
a IN CNAME x.wild.example.org.
a IN NSEC *.wild.example.org. CNAME NSEC
*.wild IN A 192.0.2.4
*.wild IN NSEC example.org. A NSEC
";
    let wire = ask_zones(&[("example.org", zone)], "a.example.org.", Type::A).await;
    let response = Message::parse(&wire).unwrap();
    assert_eq!(response.answer_count(), 2);
    assert_eq!(
        authority(&response),
        expected(&[
            ("example.org.", Type::NS),
            ("*.wild.example.org.", Type::NSEC),
        ])
    );
}
