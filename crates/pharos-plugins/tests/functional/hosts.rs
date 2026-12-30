#![forbid(unsafe_code)]
#![cfg(feature = "plugin-hosts")]

use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Type};
use pharos_server::{Context, Metadata, Outcome, Protocol, Transport};

#[tokio::test]
async fn inline_answers_nodata_and_fallthrough() {
    let text = ".:53 {\n hosts /nonexistent example.org {\n 192.0.2.1 one.example.org\n ::1 two.example.org\n ttl 60\n fallthrough\n }\n whoami\n}";
    let blocks = parse("Corefile", text).unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    let root: Name = ".".parse().unwrap();
    for (name, kind, answers, authority, additional) in [
        ("ONE.example.org.", Type::A, 1, 0, 0),
        ("one.example.org.", Type::AAAA, 0, 1, 0),
        ("one.example.org.", Type::TXT, 0, 1, 0),
        ("two.example.org.", Type::AAAA, 1, 0, 0),
        ("1.2.0.192.in-addr.arpa.", Type::PTR, 1, 0, 0),
        ("2.2.0.192.in-addr.arpa.", Type::PTR, 0, 0, 2),
        ("absent.example.org.", Type::A, 0, 0, 2),
        ("outside.test.", Type::A, 0, 0, 2),
    ] {
        let name: Name = name.parse().unwrap();
        let name_ref = NameRef::parse(name.as_wire(), 0).unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x0100).unwrap();
        builder.question(name_ref, kind, Class::IN).unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        let mut slots = [None; 8];
        let mut context = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:1234".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &root,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        assert_eq!(
            configured[0].config.serve(&mut context).await,
            Outcome::Response
        );
        let response = Message::parse(&response).unwrap();
        assert!(response.aa());
        assert_eq!(response.answer_count(), answers);
        assert_eq!(response.authority_count(), authority);
        assert_eq!(response.additional_count(), additional);
        if answers > 0 {
            assert_eq!(response.answers().next().unwrap().ttl, 60);
        }
        if authority > 0 {
            let soa = response.authorities().next().unwrap();
            assert_eq!(soa.rtype, Type::SOA);
            assert_eq!(soa.name.to_string(), "example.org.");
            assert_eq!(soa.ttl, 60);
        }
    }
}

#[tokio::test]
async fn unmapped_name_without_fallthrough_returns_authoritative_nxdomain() {
    let text = ".:53 {\n hosts /nonexistent example.org {\n 192.0.2.1 present.example.org\n }\n}";
    let blocks = parse("Corefile", text).unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    let name: Name = "absent.example.org.".parse().unwrap();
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
    let root: Name = ".".parse().unwrap();
    let mut response = Vec::with_capacity(512);
    let mut slots = [None; 8];
    let mut context = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &root,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(
        configured[0].config.serve(&mut context).await,
        Outcome::Response
    );
    let response = Message::parse(&response).unwrap();
    assert!(response.aa());
    assert_eq!(response.rcode(), pharos_proto::Rcode::NXDOMAIN);
    assert_eq!(response.answer_count(), 0);
    let soa = response.authorities().next().unwrap();
    assert_eq!(soa.rtype, Type::SOA);
    assert_eq!(soa.name.to_string(), "example.org.");
}

#[tokio::test]
async fn empty_non_terminals_get_nodata() {
    let path = std::env::temp_dir().join(format!("pharos-hosts-ent-{}", std::process::id()));
    std::fs::write(&path, "192.0.2.3 host.file.example.org\n").unwrap();
    let text = format!(
        ".:53 {{\n hosts {} example.org 192.in-addr.arpa {{\n 192.0.2.1 a.b.example.org\n 192.0.2.2 *.wild.example.org\n reload 0\n }}\n}}",
        path.display()
    );
    let blocks = parse("Corefile", &text).unwrap();
    let (mut servers, lifecycle) =
        pharos_plugins::servers(configure::<Chain>(&blocks, directives()).unwrap()).unwrap();
    lifecycle.run(pharos_server::Phase::Startup).await.unwrap();
    let (_, server) = servers.drain().next().unwrap();
    for (name, kind, rcode, soa) in [
        ("B.example.org.", Type::A, 0, "example.org."),
        ("b.example.org.", Type::TXT, 0, "example.org."),
        ("example.org.", Type::A, 0, "example.org."),
        ("wild.example.org.", Type::AAAA, 0, "example.org."),
        ("file.example.org.", Type::A, 0, "example.org."),
        ("2.0.192.in-addr.arpa.", Type::A, 0, "192.in-addr.arpa."),
        ("1.2.0.192.in-addr.arpa.", Type::A, 0, "192.in-addr.arpa."),
        ("c.example.org.", Type::A, 3, "example.org."),
        ("x.b.example.org.", Type::A, 3, "example.org."),
        ("9.2.0.192.in-addr.arpa.", Type::A, 3, "192.in-addr.arpa."),
    ] {
        let qname: Name = name.parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x0100).unwrap();
        builder
            .question(NameRef::parse(qname.as_wire(), 0).unwrap(), kind, Class::IN)
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        assert_eq!(
            pharos_server::Handler::handle(
                &server,
                &wire,
                "127.0.0.1:1234".parse().unwrap(),
                Protocol::Udp,
                &mut response,
            )
            .await,
            pharos_server::Action::Respond,
            "{name}"
        );
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.rcode().0, rcode, "{name}");
        assert_eq!(response.answer_count(), 0, "{name}");
        let authority = response.authorities().next().unwrap();
        assert_eq!(authority.rtype, Type::SOA, "{name}");
        assert_eq!(authority.name.to_string(), soa, "{name}");
    }
    lifecycle.run(pharos_server::Phase::Shutdown).await.unwrap();
    std::fs::remove_file(path).unwrap();
}
