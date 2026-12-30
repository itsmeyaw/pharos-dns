#![forbid(unsafe_code)]
#![cfg(feature = "plugin-transfer")]

use pharos_corefile::{configure, parse};
use pharos_plugins::{
    Chain, directives,
    transfer::{TransferRequest, Transferer},
};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Rcode, Section, Type};
use pharos_server::{Context, Metadata, Next, Outcome, Protocol, Stream, Transport};

struct Provider;
impl Transferer for Provider {
    fn transfer(&self, _: TransferRequest<'_>) -> Result<Option<Stream>, pharos_server::Error> {
        Ok(Some(Stream::new(|_| Ok(false))))
    }
}

struct DropNext;
impl Next for DropNext {
    async fn run(self, _: &mut Context<'_, '_>) -> Outcome {
        Outcome::Drop
    }
}

// Derived from CoreDNS v1.15.0 plugin/transfer/transfer_test.go.
#[tokio::test]
async fn transfer_acl_and_zone_selection() {
    let config = ".:53 {\n transfer example.org {\n to 127.0.0.1\n }\n}";
    let blocks = parse("Corefile", config).unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let transfer = chain.transfer.as_ref().unwrap();
    let root: Name = ".".parse().unwrap();
    for (name, kind, client, protocol, expected) in [
        ("example.org.", Type::AXFR, "127.0.0.1:42", Protocol::Tcp, 0),
        (
            "example.org.",
            Type::AXFR,
            "[::ffff:127.0.0.1]:42",
            Protocol::Tcp,
            0,
        ),
        ("example.org.", Type::AXFR, "127.0.0.2:42", Protocol::Tcp, 1),
        (
            "elsewhere.org.",
            Type::AXFR,
            "127.0.0.1:42",
            Protocol::Tcp,
            2,
        ),
        ("example.org.", Type::A, "127.0.0.1:42", Protocol::Tcp, 2),
        ("example.org.", Type::AXFR, "127.0.0.1:42", Protocol::Udp, 1),
    ] {
        let name: Name = name.parse().unwrap();
        let mut wire = Vec::new();
        let mut builder = MessageBuilder::new(&mut wire, 512, 3, 0).unwrap();
        builder
            .question(NameRef::parse(name.as_wire(), 0).unwrap(), kind, Class::IN)
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        let mut slots = [None; 8];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: client.parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol,
            domain: &root,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        let outcome = transfer
            .serve_with(&mut cx, DropNext, Some(&Provider))
            .await;
        match expected {
            0 => assert!(matches!(outcome, Outcome::Stream(_))),
            1 => assert_eq!(outcome, Outcome::Unanswered(Rcode::REFUSED)),
            _ => assert_eq!(outcome, Outcome::Drop),
        }
    }
}

#[tokio::test]
async fn notify_uses_to_addresses_and_source() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let config =
        format!(".:53 {{\n transfer example.org {{\n to * {address}\n source 127.0.0.1\n }}\n}}");
    let blocks = parse("Corefile", &config).unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let responder = tokio::spawn(async move {
        let mut wire = [0; 512];
        let (len, peer) = socket.recv_from(&mut wire).await.unwrap();
        let message = Message::parse(&wire[..len]).unwrap();
        assert_eq!(message.opcode(), pharos_proto::Opcode::NOTIFY);
        assert_eq!(
            message.questions().next().unwrap().name.to_string(),
            "example.org."
        );
        assert_eq!(peer.ip().to_string(), "127.0.0.1");
        wire[2] |= 0x80;
        socket.send_to(&wire[..len], peer).await.unwrap();
    });
    chain
        .transfer
        .unwrap()
        .notify(&"example.org.".parse().unwrap())
        .await
        .unwrap();
    responder.await.unwrap();
}

// RFC 5952 §4: Accept all legitimate IPv6 address representations.
#[tokio::test]
async fn acl_matches_equivalent_ipv6_text() {
    let blocks = parse("Corefile", ". {\n transfer {\n to 2001:0db8::1\n }\n}").unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let wire = [0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 252, 0, 1];
    let domain: Name = ".".parse().unwrap();
    let mut response = Vec::new();
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "[2001:db8::1]:42".parse().unwrap(),
        local: "[::1]:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Tcp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    assert!(matches!(
        chain
            .transfer
            .unwrap()
            .serve_with(&mut cx, DropNext, Some(&Provider))
            .await,
        Outcome::Stream(_)
    ));
}

#[tokio::test]
async fn transfer_acl_accepts_cidr_ranges() {
    let blocks = parse("Corefile", ". {\n transfer {\n to 192.0.2.0/24\n }\n}").unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let name: Name = ".".parse().unwrap();
    let mut wire = Vec::new();
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::AXFR,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(512);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "192.0.2.42:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Tcp,
        domain: &name,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    for (client, allowed) in [("192.0.2.42:1234", true), ("192.0.3.42:1234", false)] {
        cx.client = client.parse().unwrap();
        let outcome = chain
            .transfer
            .as_ref()
            .unwrap()
            .serve_with(&mut cx, DropNext, Some(&Provider))
            .await;
        assert_eq!(matches!(outcome, Outcome::Stream(_)), allowed);
    }
}

// Derived from CoreDNS v1.15.0 plugin/transfer/notify_test.go, TestNotifyMultipleFailures.
#[tokio::test]
async fn notify_reports_each_secondary_failure() {
    let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first_addr = first.local_addr().unwrap();
    let second_addr = second.local_addr().unwrap();
    let respond = |socket: tokio::net::UdpSocket, rcode: u8| {
        tokio::spawn(async move {
            let mut wire = [0; 512];
            for _ in 0..3 {
                let (len, peer) = socket.recv_from(&mut wire).await.unwrap();
                wire[2] |= 0x80;
                wire[3] = rcode;
                socket.send_to(&wire[..len], peer).await.unwrap();
            }
        })
    };
    let first_task = respond(first, 2);
    let second_task = respond(second, 5);
    let config = format!(".:53 {{\n transfer {{\n to {first_addr} {second_addr}\n }}\n}}");
    let blocks = parse("Corefile", &config).unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let error = chain
        .transfer
        .unwrap()
        .notify(&"example.org.".parse().unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains(&first_addr.to_string()), "{error}");
    assert!(error.contains(&second_addr.to_string()), "{error}");
    assert!(error.contains("SERVFAIL"), "{error}");
    assert!(error.contains("REFUSED"), "{error}");
    first_task.await.unwrap();
    second_task.await.unwrap();
}

#[tokio::test]
async fn notify_succeeds_when_every_address_succeeds_despite_cidr_acl() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let responder = tokio::spawn(async move {
        let mut wire = [0; 512];
        let (len, peer) = socket.recv_from(&mut wire).await.unwrap();
        wire[2] |= 0x80;
        socket.send_to(&wire[..len], peer).await.unwrap();
    });
    let config = format!(".:53 {{\n transfer {{\n to 192.0.2.0/24 {address}\n }}\n}}");
    let blocks = parse("Corefile", &config).unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    chain
        .transfer
        .unwrap()
        .notify(&"example.org.".parse().unwrap())
        .await
        .unwrap();
    responder.await.unwrap();
}

#[tokio::test]
async fn transfer_cidr_acl_matches_ipv4_mapped_ipv6_clients() {
    let config = ".:53 {\n transfer example.org {\n to 127.0.0.0/8\n }\n}";
    let blocks = parse("Corefile", config).unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let transfer = chain.transfer.as_ref().unwrap();
    let root: Name = ".".parse().unwrap();
    let apex: Name = "example.org.".parse().unwrap();
    for (client, allowed) in [
        ("[::ffff:127.9.9.9]:42", true),
        ("[::ffff:128.0.0.1]:42", false),
        ("127.9.9.9:42", true),
    ] {
        let mut wire = Vec::new();
        let mut builder = MessageBuilder::new(&mut wire, 512, 3, 0).unwrap();
        builder
            .question(
                NameRef::parse(apex.as_wire(), 0).unwrap(),
                Type::AXFR,
                Class::IN,
            )
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        let mut slots = [None; 8];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: client.parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Tcp,
            domain: &root,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        let outcome = transfer
            .serve_with(&mut cx, DropNext, Some(&Provider))
            .await;
        if allowed {
            assert!(matches!(outcome, Outcome::Stream(_)), "{client}");
        } else {
            assert_eq!(outcome, Outcome::Unanswered(Rcode::REFUSED), "{client}");
        }
    }
}

#[tokio::test]
async fn ixfr_passes_requested_serial_and_rejects_missing_soa() {
    struct SerialProvider(std::sync::atomic::AtomicU32);
    impl Transferer for SerialProvider {
        fn transfer(
            &self,
            request: TransferRequest<'_>,
        ) -> Result<Option<Stream>, pharos_server::Error> {
            self.0
                .store(request.serial, std::sync::atomic::Ordering::Relaxed);
            Ok(Some(Stream::new(|_| Ok(false))))
        }
    }
    let blocks = parse("Corefile", ". {\n transfer {\n to *\n }\n}").unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let provider = SerialProvider(std::sync::atomic::AtomicU32::new(0));
    let zone: Name = "example.org.".parse().unwrap();
    let name = NameRef::parse(zone.as_wire(), 0).unwrap();
    for include_soa in [false, true] {
        let mut wire = Vec::new();
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0).unwrap();
        builder.question(name, Type::IXFR, Class::IN).unwrap();
        if include_soa {
            builder
                .record_with(Section::Authority, name, Type::SOA, Class::IN, 0, |w| {
                    w.write_name(name)?;
                    w.write_name(name)?;
                    for field in [12345_u32, 7200, 1800, 86400, 300] {
                        w.write_bytes(&field.to_be_bytes())?;
                    }
                    Ok(())
                })
                .unwrap();
        }
        let _ = builder.finish();
        let mut response = Vec::new();
        let mut slots = [];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:42".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Tcp,
            domain: &zone,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        let result = chain
            .transfer
            .as_ref()
            .unwrap()
            .serve_with(&mut cx, DropNext, Some(&provider))
            .await;
        if include_soa {
            assert!(matches!(result, Outcome::Stream(_)));
            assert_eq!(provider.0.load(std::sync::atomic::Ordering::Relaxed), 12345);
        } else {
            assert_eq!(result, Outcome::Unanswered(Rcode::SERVFAIL));
        }
    }
}

// Derived from CoreDNS v1.15.0 plugin/transfer/select_test.go, TestZoneSelection.
#[tokio::test]
async fn most_specific_zone_controls_acl() {
    let config = ". {\n transfer example.org {\n to 192.0.2.1\n }\n transfer sub.example.org {\n to *\n }\n}";
    let blocks = parse("Corefile", config).unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let name: Name = "sub.example.org.".parse().unwrap();
    let mut wire = Vec::new();
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::AXFR,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::new();
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:42".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Tcp,
        domain: &name,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    assert!(matches!(
        chain
            .transfer
            .unwrap()
            .serve_with(&mut cx, DropNext, Some(&Provider))
            .await,
        Outcome::Stream(_)
    ));
}

// Derived from CoreDNS v1.15.0 plugin/transfer/transfer.go, longestMatch keeps the first Zone.
#[tokio::test]
async fn first_duplicate_zone_controls_acl() {
    let config =
        ". {\n transfer example.org {\n to 192.0.2.1\n }\n transfer example.org {\n to *\n }\n}";
    let blocks = parse("Corefile", config).unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let name: Name = "example.org.".parse().unwrap();
    let mut wire = Vec::new();
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::AXFR,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::new();
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:42".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Tcp,
        domain: &name,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(
        chain
            .transfer
            .unwrap()
            .serve_with(&mut cx, DropNext, Some(&Provider))
            .await,
        Outcome::Unanswered(Rcode::REFUSED)
    );
}

// RFC 5936 §2.1.1: AXFR is a standard QUERY with RCODE 0 and empty Answer and Authority sections.
#[tokio::test]
async fn axfr_query_header_is_validated() {
    let blocks = parse("Corefile", ". {\n transfer {\n to *\n }\n}").unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let transfer = chain.transfer.as_ref().unwrap();
    let root: Name = ".".parse().unwrap();
    let name = NameRef::parse(root.as_wire(), 0).unwrap();
    // (flags, extended RCODE, Answer records, Authority records, expected RCODE; None passes to Next)
    for (flags, extended, answers, authorities, expected) in [
        (0x2000, 0, 0, 0, None),
        (0x2800, 0, 0, 0, None),
        (0, 0, 1, 0, Some(Rcode::FORMERR)),
        (0, 0, 0, 1, Some(Rcode::FORMERR)),
        (1, 0, 0, 0, Some(Rcode::FORMERR)),
        // RFC 6891 §6.1.3: OPT supplies the upper eight RCODE bits.
        (0, 1, 0, 0, Some(Rcode::FORMERR)),
    ] {
        let mut wire = Vec::new();
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, flags).unwrap();
        builder.question(name, Type::AXFR, Class::IN).unwrap();
        for (section, count) in [
            (Section::Answer, answers),
            (Section::Authority, authorities),
        ] {
            for _ in 0..count {
                builder
                    .record(section, name, Type::A, Class::IN, 0, &[192, 0, 2, 1])
                    .unwrap();
            }
        }
        let _ = builder.finish();
        if extended != 0 {
            wire.extend_from_slice(&[0, 0, 41, 4, 208, extended, 0, 0, 0, 0, 0]);
            wire[11] = 1;
        }
        let mut response = Vec::new();
        let mut slots = [];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:42".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Tcp,
            domain: &root,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        let outcome = transfer
            .serve_with(&mut cx, DropNext, Some(&Provider))
            .await;
        match expected {
            Some(rcode) => assert_eq!(
                outcome,
                Outcome::Unanswered(rcode),
                "{flags:#x} {extended} {answers} {authorities}"
            ),
            None => assert_eq!(outcome, Outcome::Drop, "{flags:#x}"),
        }
    }
}
