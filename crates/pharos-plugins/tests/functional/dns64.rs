#![forbid(unsafe_code)]
#![cfg(all(feature = "plugin-dns64", feature = "plugin-hosts"))]

use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives, servers};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Rcode, Section, Type};
use pharos_server::{
    Action, Context, Error, Handler, Metadata, Next, Outcome, Plugin, Protocol, Transport,
};
use std::{
    net::Ipv6Addr,
    sync::{Arc, Mutex},
    time::Duration,
};

struct ScriptedChain {
    dns64: pharos_plugins::dns64::Dns64,
    initial_rcode: u16,
    initial_aa_ra: u16,
    initial_soa: bool,
    initial_cname: bool,
    initial_aaaa: InitialAaaa,
    fallback_rcode: u16,
    fallback_answers: bool,
    truncated: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum InitialAaaa {
    None,
    MappedOnly,
    UsableAndMapped,
}

impl pharos_server::Chain for ScriptedChain {
    async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
        self.dns64.serve(cx, ScriptedNext(self)).await
    }
    fn is_empty(&self) -> bool {
        false
    }
}

struct ScriptedNext<'a>(&'a ScriptedChain);
impl Next for ScriptedNext<'_> {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let fallback = q.qtype == Type::A;
        let code = if fallback {
            self.0.fallback_rcode
        } else {
            self.0.initial_rcode
        };
        let flags = 0x8100
            | if fallback {
                self.0.initial_aa_ra ^ 0x0480
            } else {
                self.0.initial_aa_ra
            }
            | code
            | if fallback && self.0.truncated {
                0x0200
            } else {
                0
            };
        let mut builder = MessageBuilder::new(cx.response, 512, cx.query.id(), flags).unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        if !fallback
            && matches!(
                self.0.initial_aaaa,
                InitialAaaa::MappedOnly | InitialAaaa::UsableAndMapped
            )
        {
            let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 42];
            builder
                .record(Section::Answer, q.name, Type::AAAA, Class::IN, 60, &mapped)
                .unwrap();
        }
        if !fallback && self.0.initial_aaaa == InitialAaaa::UsableAndMapped {
            let usable = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
            builder
                .record(Section::Answer, q.name, Type::AAAA, Class::IN, 60, &usable)
                .unwrap();
        }
        if !fallback && self.0.initial_cname {
            let target: Name = "missing.example.net.".parse().unwrap();
            builder
                .record(
                    Section::Answer,
                    q.name,
                    Type::CNAME,
                    q.qclass,
                    30,
                    target.as_wire(),
                )
                .unwrap();
        }
        if fallback && self.0.fallback_answers {
            builder
                .record(
                    Section::Answer,
                    q.name,
                    Type::A,
                    Class::IN,
                    60,
                    &[8, 8, 8, 42],
                )
                .unwrap();
            builder
                .record(
                    Section::Answer,
                    q.name,
                    Type::A,
                    Class::IN,
                    5000,
                    &[8, 8, 8, 43],
                )
                .unwrap();
        }
        if (!fallback && self.0.initial_soa) || (fallback && !self.0.fallback_answers) {
            // RFC 1035 §3.3.13: MNAME, RNAME and five unsigned 32-bit fields.
            let soa = [0u8; 22];
            builder
                .record(
                    Section::Authority,
                    q.name,
                    Type::SOA,
                    Class::IN,
                    if fallback { 3600 } else { 70 },
                    &soa,
                )
                .unwrap();
        }
        let _ = builder.finish();
        Outcome::Response
    }
}

// Derived from CoreDNS TestDNS64 and TestDNS64FallbackError.
#[tokio::test]
async fn coredns_dns64_fallback_rcodes_soa_ttl_and_truncation() {
    for (
        initial,
        soa,
        fallback,
        answers,
        truncated,
        role_flags,
        expected_code,
        expected_ttls,
        initial_aaaa,
        translate_all,
    ) in [
        (
            0,
            true,
            0,
            true,
            false,
            0x0480,
            0,
            vec![60, 70],
            InitialAaaa::None,
            false,
        ),
        (
            5,
            false,
            0,
            true,
            false,
            0x0480,
            0,
            vec![60, 600],
            InitialAaaa::None,
            false,
        ),
        (
            0,
            true,
            0,
            true,
            true,
            0x0480,
            0,
            vec![60, 70],
            InitialAaaa::None,
            false,
        ),
        (
            0,
            true,
            0,
            true,
            false,
            0,
            0,
            vec![60, 70],
            InitialAaaa::None,
            false,
        ),
        (
            0,
            true,
            0,
            false,
            false,
            0x0480,
            0,
            vec![],
            InitialAaaa::None,
            false,
        ),
        (
            0,
            false,
            2,
            false,
            false,
            0x0480,
            2,
            vec![],
            InitialAaaa::None,
            false,
        ),
        (
            0,
            false,
            5,
            false,
            false,
            0x0480,
            5,
            vec![],
            InitialAaaa::None,
            false,
        ),
        (
            0,
            false,
            1,
            false,
            false,
            0x0480,
            1,
            vec![],
            InitialAaaa::None,
            false,
        ),
        (
            0,
            false,
            3,
            false,
            false,
            0x0480,
            3,
            vec![],
            InitialAaaa::None,
            false,
        ),
        (
            0,
            false,
            4,
            false,
            false,
            0x0480,
            4,
            vec![],
            InitialAaaa::None,
            false,
        ),
        (
            0,
            true,
            0,
            true,
            false,
            0x0480,
            0,
            vec![60, 70],
            InitialAaaa::MappedOnly,
            false,
        ),
        (
            0,
            true,
            0,
            true,
            false,
            0x0480,
            0,
            vec![60],
            InitialAaaa::UsableAndMapped,
            false,
        ),
        (
            0,
            true,
            0,
            false,
            false,
            0x0480,
            0,
            vec![],
            InitialAaaa::MappedOnly,
            true,
        ),
    ] {
        let config = if translate_all {
            ".:53 {\n dns64 {\n  translate_all\n }\n}"
        } else {
            ".:53 {\n dns64\n}"
        };
        let blocks = parse("Corefile", config).unwrap();
        let mut chain = configure::<Chain>(&blocks, directives())
            .unwrap()
            .remove(0)
            .config;
        let scripted = ScriptedChain {
            dns64: chain.dns64.take().unwrap(),
            initial_rcode: initial,
            initial_aa_ra: role_flags,
            initial_soa: soa,
            initial_cname: false,
            initial_aaaa,
            fallback_rcode: fallback,
            fallback_answers: answers,
            truncated,
        };
        let key = pharos_server::ListenerKey {
            transport: Transport::Dns,
            address: "127.0.0.1:53".parse().unwrap(),
        };
        let mut router = pharos_server::Router::default();
        router.add(key, ".".parse().unwrap(), Some(scripted), vec![]);
        let server = pharos_server::Server::new(router, key);
        let name: Name = "example.com.".parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 42, 0x100).unwrap();
        builder
            .question(
                NameRef::parse(name.as_wire(), 0).unwrap(),
                Type::AAAA,
                Class::IN,
            )
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(65535);
        assert_eq!(
            server
                .handle(
                    &wire,
                    "[::1]:1234".parse().unwrap(),
                    Protocol::Udp,
                    &mut response
                )
                .await,
            Action::Respond
        );
        let message = Message::parse(&response).unwrap();
        assert_eq!(message.id(), 42);
        assert_eq!(message.questions().next().unwrap().qtype, Type::AAAA);
        assert_eq!(message.rcode(), Rcode(expected_code));
        assert_eq!(message.tc(), truncated);
        assert_eq!(message.flags() & 0x0480, role_flags);
        assert_eq!(
            message.answers().map(|rr| rr.ttl).collect::<Vec<_>>(),
            expected_ttls
        );
        if answers {
            assert!(message.answers().all(|rr| rr.rtype == Type::AAAA));
        } else if soa && fallback == 0 {
            assert_eq!(message.authorities().next().unwrap().ttl, 70);
        } else {
            assert_eq!(message.authorities().next().unwrap().ttl, 3600);
        }
    }
}

#[tokio::test]
async fn nxdomain_with_cname_does_not_trigger_dns64_synthesis() {
    let blocks = parse("Corefile", ".:53 {\n dns64\n}").unwrap();
    let mut config = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let chain = ScriptedChain {
        dns64: config.dns64.take().unwrap(),
        initial_rcode: 3,
        initial_aa_ra: 0,
        initial_soa: false,
        initial_cname: true,
        initial_aaaa: InitialAaaa::None,
        fallback_rcode: 0,
        fallback_answers: true,
        truncated: false,
    };
    let key = pharos_server::ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let mut router = pharos_server::Router::default();
    router.add(key, ".".parse().unwrap(), Some(chain), vec![]);
    let server = pharos_server::Server::new(router, key);
    let name: Name = "alias.example.org.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 42, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::AAAA,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(512);
    assert_eq!(
        server
            .handle(
                &wire,
                "127.0.0.1:1234".parse().unwrap(),
                Protocol::Udp,
                &mut response,
            )
            .await,
        Action::Respond
    );
    let message = Message::parse(&response).unwrap();
    // RFC 6604 §3: NXDOMAIN may accompany a CNAME chain to a nonexistent target.
    assert_eq!(message.rcode(), Rcode::NXDOMAIN);
    assert_eq!(
        message
            .answers()
            .filter(|rr| rr.rtype == Type::CNAME)
            .count(),
        1
    );
    assert_eq!(
        message
            .answers()
            .filter(|rr| rr.rtype == Type::AAAA)
            .count(),
        0
    );
}

struct FakeNext {
    rcode: u16,
    has_aaaa: bool,
}

struct ExpiredNx;
impl Next for ExpiredNx {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let mut builder = MessageBuilder::new(cx.response, 512, cx.query.id(), 0x8103).unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        let sig = b"\0\x02\x08\0\0\0\0\x3c\0\0\0\x96\0\0\0\x32\0\x01\0";
        builder
            .record(Section::Authority, q.name, Type::RRSIG, Class::IN, 60, sig)
            .unwrap();
        builder
            .record(
                Section::Additional,
                NameRef::parse(&[0], 0).unwrap(),
                Type::OPT,
                Class(1232),
                0x8000,
                &[],
            )
            .unwrap();
        let _ = builder.finish();
        Outcome::Response
    }
}

#[tokio::test]
async fn expired_signed_nxdomain_does_not_trigger_dns64_synthesis() {
    let blocks = parse("Corefile", ". {\n dns64\n}").unwrap();
    let chain = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let domain: Name = ".".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 42, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(domain.as_wire(), 0).unwrap(),
            Type::AAAA,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(512);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "[::1]:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(
        chain
            .dns64
            .as_ref()
            .unwrap()
            .serve(&mut cx, ExpiredNx)
            .await,
        Outcome::Response
    );
    let response = Message::parse(cx.response).unwrap();
    // RFC 6147 §5.1.2: RCODE NXDOMAIN remains a name error even with an expired RRSIG.
    assert_eq!(response.rcode(), Rcode::NXDOMAIN);
    assert_eq!(response.authorities().next().unwrap().rtype, Type::RRSIG);
}

struct MixedAaaa;
impl Next for MixedAaaa {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let question = cx.query.questions().next().unwrap();
        let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1];
        let usable: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut builder = MessageBuilder::new(cx.response, 512, cx.query.id(), 0x8180).unwrap();
        builder
            .question(question.name, question.qtype, question.qclass)
            .unwrap();
        builder
            .record(
                Section::Answer,
                question.name,
                Type::AAAA,
                Class::IN,
                60,
                &mapped,
            )
            .unwrap();
        builder
            .record(
                Section::Answer,
                question.name,
                Type::AAAA,
                Class::IN,
                60,
                &usable.octets(),
            )
            .unwrap();
        let _ = builder.finish();
        Outcome::Response
    }
}

#[tokio::test]
async fn dns64_does_not_return_ipv4_mapped_aaaa() {
    let blocks = parse("Corefile", ".:53 {\n dns64\n}").unwrap();
    let config = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let name: Name = "example.com.".parse().unwrap();
    let root: Name = ".".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 42, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::AAAA,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(512);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "[::1]:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &root,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(
        config
            .dns64
            .as_ref()
            .unwrap()
            .serve(&mut cx, MixedAaaa)
            .await,
        Outcome::Response
    );
    let message = Message::parse(cx.response).unwrap();
    assert_eq!(message.answer_count(), 1);
    let usable: Ipv6Addr = "2001:db8::1".parse().unwrap();
    assert_eq!(message.answers().next().unwrap().rdata, &usable.octets());
}

impl Next for FakeNext {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let mut builder =
            MessageBuilder::new(cx.response, 512, cx.query.id(), 0x8100 | self.rcode).unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        if self.has_aaaa {
            builder
                .record(Section::Answer, q.name, Type::AAAA, Class::IN, 60, &[0; 16])
                .unwrap();
        }
        let _ = builder.finish();
        Outcome::Response
    }
}

// Derived from CoreDNS TestRequestShouldIntercept and TestResponseShould.
#[tokio::test]
async fn coredns_dns64_interception_cases() {
    for (settings, client, typ, class, rcode, aaaa, synthesize) in [
        ("", "[::1]:1", Type::AAAA, Class::IN, 0, false, true),
        (
            "allow_ipv4",
            "127.0.0.1:1",
            Type::AAAA,
            Class::IN,
            0,
            false,
            true,
        ),
        ("", "127.0.0.1:1", Type::AAAA, Class::IN, 0, false, false),
        ("", "[::1]:1", Type::A, Class::IN, 0, false, false),
        ("", "[::1]:1", Type::AAAA, Class::CH, 0, false, false),
        ("", "[::1]:1", Type::AAAA, Class::IN, 0, true, false),
        ("", "[::1]:1", Type::AAAA, Class::IN, 4, false, true),
        ("", "[::1]:1", Type::AAAA, Class::IN, 3, false, false),
        (
            "translate_all",
            "[::1]:1",
            Type::AAAA,
            Class::IN,
            0,
            true,
            true,
        ),
    ] {
        let text = format!(".:53 {{\n dns64 {{\n {settings}\n }}\n}}");
        let blocks = parse("Corefile", &text).unwrap();
        let chain = configure::<Chain>(&blocks, directives())
            .unwrap()
            .remove(0)
            .config;
        let name: Name = "example.org.".parse().unwrap();
        let root: Name = ".".parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 42, 0x100).unwrap();
        builder
            .question(NameRef::parse(name.as_wire(), 0).unwrap(), typ, class)
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        let mut slots = [];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: client.parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &root,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        let outcome = chain
            .dns64
            .as_ref()
            .unwrap()
            .serve(
                &mut cx,
                FakeNext {
                    rcode,
                    has_aaaa: aaaa,
                },
            )
            .await;
        assert_eq!(
            outcome,
            if synthesize {
                Outcome::Error(Error::SelfLookupUnavailable)
            } else {
                Outcome::Response
            },
            "{settings} {client} {typ} {class} {rcode} {aaaa}"
        );
        if !synthesize {
            assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode(rcode));
        }
    }
}

// Derived from CoreDNS v1.15.0 plugin/dns64/dns64_test.go, TestTo6.
#[tokio::test]
async fn coredns_dns64_synthesizes_prefixes_through_self_lookup() {
    synthesizes_prefixes_through_self_lookup().await;
}

#[test]
fn dns64_rejects_invalid_well_known_prefix_lengths_and_reserved_octet() {
    for prefix in [
        "64:ff9b::/32",
        "64:ff9b:0:0:1::/32",
        "64:ff9b::/64",
        "2001:db8:0:0:100::/96",
    ] {
        let config = format!(".:53 {{\n dns64 {prefix}\n}}");
        let blocks = parse("Corefile", &config).unwrap();
        assert!(
            configure::<Chain>(&blocks, directives()).is_err(),
            "{prefix}"
        );
    }
}

async fn synthesizes_prefixes_through_self_lookup() {
    for (prefix, expected) in [
        ("64:ff9b::/96", "64:ff9b::4040:4040"),
        ("2001:db8:0:0::/64", "2001:db8:0:0:40:4040:4000:0"),
        ("2001:db8:0:40::/56", "2001:db8:0:40:40:4040::"),
        ("64::/32", "64:0:4040:4040::"),
    ] {
        let config = format!(
            ".:53 {{\n dns64 {prefix}\n hosts /nonexistent {{\n  64.64.64.64 example.org\n  ttl 60\n }}\n}}"
        );
        let blocks = parse("Corefile", &config).unwrap();
        let (mut listeners, _) =
            servers(configure::<Chain>(&blocks, directives()).unwrap()).unwrap();
        let (_, server) = listeners.drain().next().unwrap();
        let name: Name = "example.org.".parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 42, 0x100).unwrap();
        builder
            .question(
                NameRef::parse(name.as_wire(), 0).unwrap(),
                Type::AAAA,
                Class::IN,
            )
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(65535);
        assert_eq!(
            server
                .handle(
                    &wire,
                    "[::1]:1234".parse().unwrap(),
                    Protocol::Udp,
                    &mut response
                )
                .await,
            Action::Respond
        );
        let message = Message::parse(&response).unwrap();
        let answer = message.answers().next().expect(prefix);
        assert_eq!(answer.rtype, Type::AAAA, "{prefix}");
        assert_eq!(
            answer.rdata,
            expected.parse::<Ipv6Addr>().unwrap().octets(),
            "{prefix}"
        );
        assert_eq!(answer.ttl, 60);
        let mut metrics = String::new();
        server.metrics().encode(&mut metrics);
        assert!(
            metrics.contains("pharos_dns64_requests_translated_total{server=\"dns://:53\"} 1"),
            "{metrics}"
        );
    }
}

#[tokio::test]
async fn well_known_prefix_does_not_synthesize_non_global_ipv4() {
    let config = ".:53 {\n dns64\n hosts /nonexistent {\n  192.0.2.1 example.org\n  ttl 60\n }\n}";
    let blocks = parse("Corefile", config).unwrap();
    let (mut listeners, _) = servers(configure::<Chain>(&blocks, directives()).unwrap()).unwrap();
    let (_, server) = listeners.drain().next().unwrap();
    let name: Name = "example.org.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 42, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::AAAA,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(65535);
    assert_eq!(
        server
            .handle(
                &wire,
                "[::1]:1234".parse().unwrap(),
                Protocol::Udp,
                &mut response,
            )
            .await,
        Action::Respond
    );
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers().count(), 0);
}

struct ChasingDns64(pharos_plugins::dns64::Dns64);
impl pharos_server::Chain for ChasingDns64 {
    async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
        self.0.serve(cx, Dns64Backend).await
    }
    fn is_empty(&self) -> bool {
        false
    }
}
struct Dns64Backend;
impl Next for Dns64Backend {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let question = cx.query.questions().next().unwrap();
        let name = question.name.to_string();
        let mut builder = MessageBuilder::new(cx.response, 512, cx.query.id(), 0x8180).unwrap();
        builder
            .question(question.name, question.qtype, question.qclass)
            .unwrap();
        if name == "alias.example." && question.qtype == Type::A {
            let target: Name = "target.example.".parse().unwrap();
            builder
                .record(
                    Section::Answer,
                    question.name,
                    Type::CNAME,
                    Class::IN,
                    60,
                    target.as_wire(),
                )
                .unwrap();
        } else if name == "target.example." && question.qtype == Type::A {
            builder
                .record(
                    Section::Answer,
                    question.name,
                    Type::A,
                    Class::IN,
                    60,
                    &[8, 8, 8, 1],
                )
                .unwrap();
        }
        let _ = builder.finish();
        Outcome::Response
    }
}

#[tokio::test]
async fn dns64_follows_a_lookup_cname_to_terminal_address() {
    let blocks = parse("Corefile", ".:53 {\n dns64\n}").unwrap();
    let mut config = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let key = pharos_server::ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let mut router = pharos_server::Router::default();
    router.add(
        key,
        ".".parse().unwrap(),
        Some(ChasingDns64(config.dns64.take().unwrap())),
        vec![],
    );
    let server = pharos_server::Server::new(router, key);
    let name: Name = "alias.example.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 42, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::AAAA,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(65535);
    assert_eq!(
        server
            .handle(
                &wire,
                "[::1]:1234".parse().unwrap(),
                Protocol::Udp,
                &mut response,
            )
            .await,
        Action::Respond
    );
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.answer_count(), 2);
    assert!(message.answers().any(|rr| rr.rtype == Type::CNAME));
    let aaaa = message.answers().find(|rr| rr.rtype == Type::AAAA).unwrap();
    assert_eq!(
        aaaa.rdata,
        &[0, 100, 255, 155, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 1]
    );
}

struct CyclicDns64(pharos_plugins::dns64::Dns64);
impl pharos_server::Chain for CyclicDns64 {
    async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
        self.0.serve(cx, CnameCycleBackend).await
    }
    fn is_empty(&self) -> bool {
        false
    }
}
struct CnameCycleBackend;
impl Next for CnameCycleBackend {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let question = cx.query.questions().next().unwrap();
        let name = question.name.to_string();
        let mut builder = MessageBuilder::new(cx.response, 512, cx.query.id(), 0x8180).unwrap();
        builder
            .question(question.name, question.qtype, question.qclass)
            .unwrap();
        if question.qtype == Type::A {
            let target: Name = if name == "alias.example." {
                "target.example.".parse().unwrap()
            } else {
                "alias.example.".parse().unwrap()
            };
            builder
                .record(
                    Section::Answer,
                    question.name,
                    Type::CNAME,
                    Class::IN,
                    60,
                    target.as_wire(),
                )
                .unwrap();
        }
        let _ = builder.finish();
        Outcome::Response
    }
}

#[tokio::test]
async fn dns64_cname_cycle_returns_server_error_at_the_hop_limit() {
    let blocks = parse("Corefile", ".:53 {\n dns64\n}").unwrap();
    let mut config = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let key = pharos_server::ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let mut router = pharos_server::Router::default();
    router.add(
        key,
        ".".parse().unwrap(),
        Some(CyclicDns64(config.dns64.take().unwrap())),
        vec![],
    );
    let server = pharos_server::Server::new(router, key);
    let name: Name = "alias.example.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 42, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::AAAA,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(65535);
    assert_eq!(
        server
            .handle(
                &wire,
                "[::1]:1234".parse().unwrap(),
                Protocol::Udp,
                &mut response,
            )
            .await,
        Action::Respond
    );
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::SERVFAIL);
}

type Rr = (Section, &'static str, Type, Vec<u8>);

enum Reply {
    Wire(u16, Vec<Rr>),
    Unanswered(Rcode),
    NoNext,
}

/// Answers one lookup: the delay in seconds, then the reply.
type Script = fn(&str, Type) -> (u64, Reply);

struct Backend {
    dns64: pharos_plugins::dns64::Dns64,
    script: Script,
    lookups: Arc<Mutex<Vec<(String, Type)>>>,
}

impl pharos_server::Chain for Backend {
    async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
        self.dns64.serve(cx, BackendNext(self)).await
    }
    fn is_empty(&self) -> bool {
        false
    }
}

struct BackendNext<'a>(&'a Backend);
impl Next for BackendNext<'_> {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let question = cx.query.questions().next().unwrap();
        let name = question.name.to_string();
        self.0
            .lookups
            .lock()
            .unwrap()
            .push((name.clone(), question.qtype));
        let (delay, reply) = (self.0.script)(&name, question.qtype);
        if delay > 0 {
            tokio::time::sleep(Duration::from_secs(delay)).await;
        }
        let (rcode, records) = match reply {
            Reply::Wire(rcode, records) => (rcode, records),
            Reply::Unanswered(code) => return Outcome::Unanswered(code),
            Reply::NoNext => return Outcome::Error(Error::NoNextPlugin),
        };
        let mut builder =
            MessageBuilder::new(cx.response, 4096, cx.query.id(), 0x8180 | rcode).unwrap();
        builder
            .question(question.name, question.qtype, question.qclass)
            .unwrap();
        for (section, owner, rtype, rdata) in records {
            let owner: Name = owner.parse().unwrap();
            builder
                .record_with(
                    section,
                    owner.as_name_ref(),
                    rtype,
                    Class::IN,
                    60,
                    |writer| writer.write_bytes(&rdata),
                )
                .unwrap();
        }
        let _ = builder.finish();
        Outcome::Response
    }
}

fn an(owner: &'static str, rtype: Type, rdata: &[u8]) -> Rr {
    (Section::Answer, owner, rtype, rdata.to_vec())
}

fn target(name: &str) -> Vec<u8> {
    name.parse::<Name>().unwrap().as_wire().to_vec()
}

fn cname(owner: &'static str, to: &str) -> Rr {
    an(owner, Type::CNAME, &target(to))
}

fn soa(owner: &'static str) -> Rr {
    (Section::Authority, owner, Type::SOA, vec![0; 22])
}

const WKP_8888: [u8; 16] = [0, 100, 255, 155, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8];

struct Asked {
    response: Vec<u8>,
    lookups: Vec<(String, Type)>,
}

impl Asked {
    fn message(&self) -> Message<'_> {
        Message::parse(&self.response).unwrap()
    }

    fn answers(&self) -> Vec<(String, Type, Vec<u8>)> {
        self.message()
            .answers()
            .map(|rr| (rr.name.to_string(), rr.rtype, rr.rdata.to_vec()))
            .collect()
    }

    fn types(&self) -> Vec<Type> {
        self.message().answers().map(|rr| rr.rtype).collect()
    }
}

async fn ask(dns64: &str, script: Script, name: &str, qtype: Type) -> Asked {
    ask_from("[::1]:1234", NO_BITS, dns64, script, name, qtype).await
}

/// The DO and CD bits of a Query.
type Bits = (bool, bool);

const NO_BITS: Bits = (false, false);

async fn ask_from(
    client: &str,
    (dnssec_ok, checking_disabled): Bits,
    dns64: &str,
    script: Script,
    name: &str,
    qtype: Type,
) -> Asked {
    let text = format!(".:53 {{\n {dns64}\n}}");
    let blocks = parse("Corefile", &text).unwrap();
    let mut config = configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config;
    let lookups = Arc::new(Mutex::new(Vec::new()));
    let backend = Backend {
        dns64: config.dns64.take().unwrap(),
        script,
        lookups: Arc::clone(&lookups),
    };
    let key = pharos_server::ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let mut router = pharos_server::Router::default();
    router.add(key, ".".parse().unwrap(), Some(backend), vec![]);
    let server = pharos_server::Server::new(router, key);
    let name: Name = name.parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let flags = if checking_disabled { 0x110 } else { 0x100 };
    let mut builder = MessageBuilder::new(&mut wire, 512, 42, flags).unwrap();
    builder
        .question(name.as_name_ref(), qtype, Class::IN)
        .unwrap();
    if dnssec_ok || checking_disabled {
        let root = NameRef::parse(&[0], 0).unwrap();
        let ttl = if dnssec_ok { 0x8000 } else { 0 };
        builder
            .record(Section::Additional, root, Type::OPT, Class(1232), ttl, &[])
            .unwrap();
    }
    let _ = builder.finish();
    let mut response = Vec::with_capacity(65535);
    let peer = client.parse().unwrap();
    assert_eq!(
        server
            .handle(&wire, peer, Protocol::Udp, &mut response)
            .await,
        Action::Respond
    );
    let lookups = lookups.lock().unwrap().clone();
    Asked { response, lookups }
}

#[tokio::test]
async fn undecodable_records_without_names_are_copied_unchanged() {
    let asked = ask(
        "dns64",
        |_, qtype| {
            if qtype == Type::AAAA {
                return (0, Reply::Wire(0, vec![]));
            }
            // RFC 1035 §3.3.14: a TXT length octet that runs past RDLENGTH is malformed.
            let bad_txt = [9, b'a'];
            (
                0,
                Reply::Wire(
                    0,
                    vec![
                        an("a.example.", Type::A, &[8, 8, 8, 8]),
                        (
                            Section::Authority,
                            "a.example.",
                            Type::TXT,
                            bad_txt.to_vec(),
                        ),
                        (Section::Additional, "a.example.", Type::A, vec![1]),
                    ],
                ),
            )
        },
        "a.example.",
        Type::AAAA,
    )
    .await;
    let message = asked.message();
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers().next().unwrap().rdata, WKP_8888);
    assert_eq!(message.authorities().next().unwrap().rdata, [9, b'a']);
    assert_eq!(message.additionals().next().unwrap().rdata, [1]);
}

#[tokio::test]
async fn undecodable_records_with_names_are_left_out_of_authority_and_additional() {
    let asked = ask(
        "dns64",
        |_, qtype| {
            if qtype == Type::AAAA {
                return (0, Reply::Wire(0, vec![]));
            }
            // RFC 4025 §2.5: a type 3 gateway name must not use a compression pointer.
            let pointer_gateway = vec![10, 3, 0, 0xc0, 0x0c];
            (
                0,
                Reply::Wire(
                    0,
                    vec![
                        an("a.example.", Type::A, &[8, 8, 8, 8]),
                        (Section::Authority, "a.example.", Type::MX, vec![0]),
                        (
                            Section::Additional,
                            "a.example.",
                            Type::IPSECKEY,
                            pointer_gateway,
                        ),
                        (Section::Additional, "a.example.", Type::A, vec![8, 8, 4, 4]),
                    ],
                ),
            )
        },
        "a.example.",
        Type::AAAA,
    )
    .await;
    let message = asked.message();
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answers().next().unwrap().rdata, WKP_8888);
    assert_eq!(message.authority_count(), 0);
    assert_eq!(
        message.additionals().map(|rr| rr.rtype).collect::<Vec<_>>(),
        [Type::A]
    );
}

// RFC 6147 §5.1.6: an error from the A lookup is the basis of the Response.
#[tokio::test]
async fn an_a_lookup_error_is_not_synthesized() {
    let asked = ask(
        "dns64",
        |_, qtype| {
            if qtype == Type::AAAA {
                return (0, Reply::Wire(0, vec![]));
            }
            let records = vec![an("a.example.", Type::A, &[8, 8, 8, 8]), soa("example.")];
            (0, Reply::Wire(2, records))
        },
        "a.example.",
        Type::AAAA,
    )
    .await;
    assert_eq!(asked.message().rcode(), Rcode::SERVFAIL);
    assert_eq!(asked.types(), []);
    assert_eq!(asked.message().authority_count(), 1);
}

// RFC 6147 §5.1.5: the chain is followed from its last link and each record appears once.
#[tokio::test]
async fn a_cname_chain_without_an_address_is_followed_from_its_last_link() {
    let asked = ask(
        "dns64",
        |name, qtype| match (name, qtype) {
            (_, Type::AAAA) => (0, Reply::Wire(0, vec![])),
            // The last link comes before the middle one.
            ("a.example.", _) => (
                0,
                Reply::Wire(
                    0,
                    vec![
                        cname("a.example.", "B.example."),
                        cname("c.example.", "d.example."),
                        cname("b.example.", "c.example."),
                    ],
                ),
            ),
            _ => (0, Reply::Wire(0, vec![soa("example.")])),
        },
        "a.example.",
        Type::AAAA,
    )
    .await;
    assert_eq!(
        asked.lookups,
        [
            ("a.example.".into(), Type::AAAA),
            ("a.example.".into(), Type::A),
            ("d.example.".into(), Type::A),
        ]
    );
    assert_eq!(asked.message().rcode(), Rcode::NOERROR);
    assert_eq!(asked.types(), [Type::CNAME, Type::CNAME, Type::CNAME]);
    assert_eq!(asked.message().authority_count(), 1);
}

// Seventeen names, so sixteen links.
const LINKS: [&str; 17] = [
    "a.example.",
    "b.example.",
    "c.example.",
    "d.example.",
    "e.example.",
    "f.example.",
    "g.example.",
    "h.example.",
    "i.example.",
    "j.example.",
    "k.example.",
    "l.example.",
    "m.example.",
    "n.example.",
    "o.example.",
    "p.example.",
    "q.example.",
];

#[tokio::test]
async fn a_reversed_chain_of_sixteen_links_reaches_its_end() {
    let asked = ask(
        "dns64",
        |name, qtype| match (name, qtype) {
            (_, Type::AAAA) => (0, Reply::Wire(0, vec![])),
            ("a.example.", _) => {
                let records = LINKS.windows(2).rev().map(|link| cname(link[0], link[1]));
                (0, Reply::Wire(0, records.collect()))
            }
            _ => (
                0,
                Reply::Wire(0, vec![an("q.example.", Type::A, &[8, 8, 8, 8])]),
            ),
        },
        "a.example.",
        Type::AAAA,
    )
    .await;
    assert_eq!(asked.message().rcode(), Rcode::NOERROR);
    assert_eq!(asked.answers().last().unwrap().2, WKP_8888);
}

#[tokio::test]
async fn a_dname_chain_is_followed_and_kept() {
    let asked = ask(
        "dns64",
        |name, qtype| match (name, qtype) {
            (_, Type::AAAA) => (0, Reply::Wire(0, vec![])),
            // RFC 6672 §3.1: the DNAME comes with its synthesized CNAME.
            ("a.old.example.", _) => (
                0,
                Reply::Wire(
                    0,
                    vec![
                        an("old.example.", Type::DNAME, &target("new.example.")),
                        cname("a.old.example.", "a.new.example."),
                        cname("a.new.example.", "b.new.example."),
                    ],
                ),
            ),
            _ => (
                0,
                Reply::Wire(0, vec![an("b.new.example.", Type::A, &[8, 8, 8, 8])]),
            ),
        },
        "a.old.example.",
        Type::AAAA,
    )
    .await;
    assert_eq!(asked.lookups.last().unwrap().0, "b.new.example.");
    assert_eq!(
        asked.types(),
        [Type::DNAME, Type::CNAME, Type::CNAME, Type::AAAA]
    );
}

#[tokio::test]
async fn a_cname_loop_inside_one_response_is_a_server_failure() {
    let asked = ask(
        "dns64",
        |_, qtype| {
            let records = if qtype == Type::A {
                vec![
                    cname("a.example.", "b.example."),
                    cname("b.example.", "a.example."),
                ]
            } else {
                vec![]
            };
            (0, Reply::Wire(0, records))
        },
        "a.example.",
        Type::AAAA,
    )
    .await;
    assert_eq!(asked.message().rcode(), Rcode::SERVFAIL);
    assert_eq!(asked.lookups.len(), 2);
}

fn a_8888(name: &str, _: Type) -> (u64, Reply) {
    assert_eq!(name, "a.example.");
    (
        0,
        Reply::Wire(0, vec![an("a.example.", Type::A, &[8, 8, 8, 8])]),
    )
}

// RFC 6147 §§5.1.2–5.1.3: SERVFAIL, also without a wire Response, is an empty AAAA answer.
#[tokio::test]
async fn an_unanswered_server_failure_is_synthesized() {
    let asked = ask(
        "dns64",
        |name, qtype| match qtype {
            Type::AAAA => (0, Reply::Unanswered(Rcode::SERVFAIL)),
            _ => a_8888(name, qtype),
        },
        "a.example.",
        Type::AAAA,
    )
    .await;
    assert_eq!(asked.message().rcode(), Rcode::NOERROR);
    assert_eq!(asked.message().flags() & 0x0480, 0x0080);
    assert_eq!(asked.answers()[0].2, WKP_8888);
}

#[tokio::test]
async fn a_local_refusal_or_bad_query_starts_no_a_lookup() {
    for script in [
        (|_, _| (0, Reply::Unanswered(Rcode::REFUSED))) as Script,
        |_, _| (0, Reply::Unanswered(Rcode::FORMERR)),
        |_, _| (0, Reply::Unanswered(Rcode::NOTIMP)),
    ] {
        let asked = ask("dns64", script, "a.example.", Type::AAAA).await;
        assert_ne!(asked.message().rcode(), Rcode::NOERROR);
        assert_eq!(asked.lookups.len(), 1);
    }
}

// RFC 6147 §5.1.6: after a failed AAAA lookup an empty A answer is the basis of the Response.
#[tokio::test]
async fn an_empty_a_answer_replaces_a_failed_aaaa_answer() {
    for script in [
        (|_, qtype| match qtype {
            Type::AAAA => (0, Reply::Unanswered(Rcode::SERVFAIL)),
            _ => (0, Reply::Wire(0, vec![soa("example.")])),
        }) as Script,
        |_, qtype| match qtype {
            Type::AAAA => (0, Reply::Wire(2, vec![])),
            _ => (0, Reply::Wire(0, vec![soa("example.")])),
        },
    ] {
        let asked = ask("dns64", script, "a.example.", Type::AAAA).await;
        assert_eq!(asked.message().rcode(), Rcode::NOERROR);
        assert_eq!(asked.message().answer_count(), 0);
        assert_eq!(asked.message().authority_count(), 1);
    }
}

// RFC 6147 §5.1.3: a timeout is a server failure; the A lookup gets only the time that is left.
#[tokio::test(start_paused = true)]
async fn a_failed_aaaa_lookup_and_its_a_lookup_stay_inside_five_seconds() {
    for (script, lookups, seconds, rcode) in [
        (
            (|_, _| (5, Reply::Unanswered(Rcode::SERVFAIL))) as Script,
            1,
            5,
            Rcode::SERVFAIL,
        ),
        (
            |name, qtype| match qtype {
                Type::AAAA => (1, Reply::Unanswered(Rcode::SERVFAIL)),
                _ => (60, a_8888(name, qtype).1),
            },
            2,
            5,
            Rcode::SERVFAIL,
        ),
        (
            |name, qtype| match qtype {
                Type::AAAA => (4, Reply::Wire(2, vec![])),
                _ => a_8888(name, qtype),
            },
            2,
            4,
            Rcode::NOERROR,
        ),
    ] {
        let start = tokio::time::Instant::now();
        let asked = ask("dns64", script, "a.example.", Type::AAAA).await;
        assert_eq!(start.elapsed().as_secs(), seconds);
        assert_eq!(asked.lookups.len(), lookups);
        assert_eq!(asked.message().rcode(), rcode);
    }
}

// 64:ff9b::808:808, which DNS64 synthesizes for 8.8.8.8.
const PTR_8888: &str = "8.0.8.0.8.0.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.b.9.f.f.4.6.0.0.ip6.arpa.";

fn ptr_8888(name: &str) -> (u64, Reply) {
    assert_eq!(name, "8.8.8.8.in-addr.arpa.");
    let records = vec![an(
        "8.8.8.8.in-addr.arpa.",
        Type::PTR,
        &target("dns.example."),
    )];
    (0, Reply::Wire(0, records))
}

// RFC 6147 §5.3.1: a PTR Query under the Pref64 gets a CNAME to the IN-ADDR.ARPA name.
#[tokio::test]
async fn a_ptr_query_under_the_prefix_without_an_answer_gets_a_cname() {
    for script in [
        (|name, _| {
            if name.ends_with("ip6.arpa.") {
                (0, Reply::Wire(3, vec![soa("ip6.arpa.")]))
            } else {
                ptr_8888(name)
            }
        }) as Script,
        |name, _| {
            if name.ends_with("ip6.arpa.") {
                (0, Reply::NoNext)
            } else {
                ptr_8888(name)
            }
        },
        |name, _| {
            if name.ends_with("ip6.arpa.") {
                (0, Reply::Unanswered(Rcode::SERVFAIL))
            } else {
                ptr_8888(name)
            }
        },
    ] {
        let asked = ask("dns64", script, PTR_8888, Type::PTR).await;
        assert_eq!(asked.message().rcode(), Rcode::NOERROR);
        let answers: Vec<_> = asked
            .message()
            .answers()
            .map(|rr| format!("{} {} {}", rr.name, rr.rtype, rr.data().unwrap()))
            .collect();
        assert_eq!(
            answers,
            [
                format!("{PTR_8888} CNAME 8.8.8.8.in-addr.arpa."),
                "8.8.8.8.in-addr.arpa. PTR dns.example.".into(),
            ]
        );
        assert_eq!(asked.message().answers().next().unwrap().ttl, 60);
        assert_eq!(asked.message().authority_count(), 0);
    }
}

#[tokio::test]
async fn a_real_ptr_answer_under_the_prefix_is_kept() {
    for script in [
        (|name, _| {
            assert!(name.ends_with("ip6.arpa."));
            let records = vec![an(PTR_8888, Type::PTR, &target("real.example."))];
            (0, Reply::Wire(0, records))
        }) as Script,
        |_, _| (0, Reply::Wire(AA, vec![soa("ip6.arpa.")])),
        |_, _| (0, Reply::Unanswered(Rcode::REFUSED)),
    ] {
        let asked = ask("dns64", script, PTR_8888, Type::PTR).await;
        assert_eq!(asked.lookups.len(), 1);
    }
}

// The AA bit, passed to `Reply::Wire` next to the RCODE.
const AA: u16 = 0x0400;

// A recursive NODATA does not show that anyone owns the IP6.ARPA name.
#[tokio::test]
async fn a_non_authoritative_empty_ptr_answer_is_checked_against_ipv4() {
    let asked = ask(
        "dns64",
        |name, _| {
            if name.ends_with("ip6.arpa.") {
                (0, Reply::Wire(0, vec![soa("ip6.arpa.")]))
            } else {
                ptr_8888(name)
            }
        },
        PTR_8888,
        Type::PTR,
    )
    .await;
    assert_eq!(asked.types(), [Type::CNAME, Type::PTR]);

    let asked = ask(
        "dns64",
        |name, _| {
            if name.ends_with("ip6.arpa.") {
                (0, Reply::Wire(0, vec![soa("ip6.arpa.")]))
            } else {
                (0, Reply::Wire(3, vec![soa("in-addr.arpa.")]))
            }
        },
        PTR_8888,
        Type::PTR,
    )
    .await;
    assert_eq!(asked.lookups.len(), 2);
    assert_eq!(asked.message().rcode(), Rcode::NOERROR);
    assert_eq!(asked.message().answer_count(), 0);
    let authority = asked.message().authorities().next().unwrap().name;
    assert_eq!(authority.to_string(), "ip6.arpa.");
}

// RFC 6147 §5.3.1: a CNAME is only synthesized towards a name that has PTR data.
#[tokio::test]
async fn a_ptr_query_without_ipv4_ptr_data_keeps_its_answer() {
    let asked = ask(
        "dns64",
        |name, _| {
            if name.ends_with("ip6.arpa.") {
                (0, Reply::Wire(3, vec![soa("ip6.arpa.")]))
            } else {
                (0, Reply::Wire(3, vec![soa("in-addr.arpa.")]))
            }
        },
        PTR_8888,
        Type::PTR,
    )
    .await;
    assert_eq!(asked.message().rcode(), Rcode::NXDOMAIN);
    assert_eq!(asked.message().answer_count(), 0);
    let authority = asked.message().authorities().next().unwrap().name;
    assert_eq!(authority.to_string(), "ip6.arpa.");
    assert_eq!(asked.lookups.len(), 2);
}

fn reverse(address: &str) -> String {
    let octets = address.parse::<Ipv6Addr>().unwrap().octets();
    let nibbles = octets
        .iter()
        .rev()
        .map(|byte| format!("{:x}.{:x}.", byte & 0xf, byte >> 4));
    nibbles.collect::<String>() + "ip6.arpa."
}

fn nxdomain_then_ptr(name: &str, _: Type) -> (u64, Reply) {
    if name.ends_with("ip6.arpa.") {
        (0, Reply::Wire(3, vec![]))
    } else {
        ptr_8888(name)
    }
}

#[tokio::test]
async fn ptr_synthesis_applies_to_the_configured_and_the_well_known_prefix() {
    assert_eq!(reverse("64:ff9b::808:808"), PTR_8888);
    for (address, lookups) in [
        // RFC 6052 §2.2: a /64 prefix puts the IPv4 address after the u octet.
        ("2001:db8:0:0:8:808:800:0", 2),
        ("64:ff9b::808:808", 2),
        ("2001:db8:1::808:808", 1),
        // RFC 6052 §3.1: the Well-Known Prefix does not represent private addresses.
        ("64:ff9b::a00:1", 1),
    ] {
        let asked = ask(
            "dns64 2001:db8::/64",
            nxdomain_then_ptr,
            &reverse(address),
            Type::PTR,
        )
        .await;
        assert_eq!(asked.lookups.len(), lookups, "{address}");
    }
}

#[tokio::test]
async fn ptr_synthesis_leaves_ipv4_clients_alone() {
    let asked = ask_from(
        "127.0.0.1:1234",
        NO_BITS,
        "dns64",
        nxdomain_then_ptr,
        PTR_8888,
        Type::PTR,
    )
    .await;
    assert_eq!(asked.lookups.len(), 1);
}

// RFC 6147 §3 case 4 and §5.5 item 3: with DO and CD set the client validates, so nothing changes.
#[tokio::test]
async fn a_query_with_do_and_cd_gets_no_synthesis() {
    const MAPPED: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1];
    // An IPv4-mapped address, which DNS64 would otherwise replace.
    let script: Script = |name, qtype| match qtype {
        Type::PTR => nxdomain_then_ptr(name, qtype),
        Type::AAAA => (
            0,
            Reply::Wire(0, vec![an("a.example.", Type::AAAA, &MAPPED)]),
        ),
        _ => a_8888(name, qtype),
    };
    for (bits, synthesizes) in [
        ((true, true), false),
        ((true, false), true),
        ((false, true), true),
    ] {
        let aaaa = ask_from(
            "[::1]:1234",
            bits,
            "dns64",
            script,
            "a.example.",
            Type::AAAA,
        )
        .await;
        let ptr = ask_from("[::1]:1234", bits, "dns64", script, PTR_8888, Type::PTR).await;
        assert_eq!(aaaa.lookups.len(), 1 + usize::from(synthesizes), "{bits:?}");
        assert_eq!(ptr.lookups.len(), 1 + usize::from(synthesizes), "{bits:?}");
        let expected = if synthesizes { WKP_8888 } else { MAPPED };
        assert_eq!(aaaa.answers()[0].2, expected, "{bits:?}");
    }
}
