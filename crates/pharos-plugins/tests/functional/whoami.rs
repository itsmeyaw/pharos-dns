#![cfg(feature = "plugin-whoami")]

use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Type};
use pharos_server::{Context, Metadata, Next, Outcome, Plugin, Protocol, Transport};
use std::{
    future::Future,
    task::{Context as TaskContext, Poll, Waker},
};

fn run<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut TaskContext::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("whoami should be ready immediately"),
    }
}

struct NextDrop;
impl Next for NextDrop {
    async fn run(self, _: &mut Context<'_, '_>) -> Outcome {
        Outcome::Drop
    }
}

#[test]
fn corefile_whoami_answers_in_additional_for_both_families_and_protocols() {
    let blocks = parse("Corefile", ".:53 {\n whoami\n}").unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    let domain: Name = ".".parse().unwrap();
    for (address, protocol, name, kind) in [
        ("192.0.2.8:1234", Protocol::Udp, "Example.COM.", Type::A),
        ("[2001:db8::8]:53", Protocol::Tcp, ".", Type::AAAA),
        ("192.0.2.8:1234", Protocol::Tcp, "Example.COM.", Type::TXT),
        (
            "[2001:db8::8]:53",
            Protocol::Udp,
            "Example.COM.",
            Type::AAAA,
        ),
    ] {
        let parsed: Name = name.parse().unwrap();
        let name_ref = NameRef::parse(parsed.as_wire(), 0).unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 0x1234, 0x0110).unwrap();
        builder.question(name_ref, kind, Class::IN).unwrap();
        let _ = builder.finish();
        let query = Message::parse(&wire).unwrap();
        let mut response = Vec::with_capacity(512);
        let mut slots = [];
        let mut ctx = Context {
            query,
            client: address.parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol,
            domain: &domain,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        assert_eq!(run(configured[0].config.serve(&mut ctx)), Outcome::Response);
        let reply = Message::parse(&response).unwrap();
        // RFC 1035 §4.1.1: Copy the query identifier into the response.
        assert_eq!(reply.id(), 0x1234);
        // RFC 4035 §3.2.2: Copy the query's CD bit into the corresponding response.
        assert!(reply.qr() && reply.aa() && reply.rd() && reply.cd());
        assert_eq!(
            (
                reply.question_count(),
                reply.answer_count(),
                reply.authority_count(),
                reply.additional_count()
            ),
            (1, 0, 0, 2)
        );
        // RFC 1035 §4.1.3: Read the response's Additional resource records.
        let mut extra = reply.additionals();
        let ip = extra.next().unwrap();
        // RFC 4343 §4.1: Output preserves ASCII label case when compression does not change it.
        assert_eq!(ip.name.to_string(), name);
        // RFC 1035 §3.2.4: IN is the Internet class.
        assert_eq!((ip.class, ip.ttl), (Class::IN, 0));
        let socket: std::net::SocketAddr = address.parse().unwrap();
        // RFC 1035 §3.2.2: Type A denotes a host address.
        match socket.ip() {
            // RFC 1035 §3.4.1: An A record carries a 32-bit Internet address.
            std::net::IpAddr::V4(ipv4) => {
                assert_eq!(ip.rtype, Type::A);
                assert_eq!(ip.rdata, ipv4.octets());
            }
            // RFC 3596 §2.1: AAAA type 28 stores one Internet-class IPv6 address.
            std::net::IpAddr::V6(ipv6) => {
                assert_eq!(ip.rtype, Type::AAAA);
                assert_eq!(ip.rdata, ipv6.octets());
            }
        }
        // RFC 2782 §The format of the SRV RR: SRV owner carries _Service._Proto before the zone.
        let srv = extra.next().unwrap();
        let prefix = if protocol == Protocol::Udp {
            "_whoami._udp."
        } else {
            "_whoami._tcp."
        };
        assert_eq!(
            srv.name.to_string(),
            if name == "." {
                prefix.to_owned()
            } else {
                format!("{prefix}{name}")
            }
        );
        // RFC 2782 §2: SRV uses class IN and RDATA priority, weight, port, and target.
        assert_eq!((srv.rtype, srv.class, srv.ttl), (Type::SRV, Class::IN, 0));
        assert_eq!(
            srv.rdata,
            &[
                0,
                0,
                0,
                0,
                (socket.port() >> 8) as u8,
                socket.port() as u8,
                0
            ]
        );
    }
}

#[tokio::test]
async fn zero_question_query_runs_through_whoami_chain() {
    use pharos_plugins::servers;
    use pharos_server::{Action, Handler};

    let blocks = parse("Corefile", ".:53 {\n whoami\n}").unwrap();
    let (servers, _) = servers(configure::<Chain>(&blocks, directives()).unwrap()).unwrap();
    let server = servers.values().next().unwrap();
    // RFC 1035 §4.1.1: QDCOUNT records the number of Question entries.
    let query = [0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut response = Vec::with_capacity(512);
    assert_eq!(
        server
            .handle(
                &query,
                "127.0.0.1:1234".parse().unwrap(),
                Protocol::Udp,
                &mut response,
            )
            .await,
        Action::Respond
    );
    let reply = Message::parse(&response).unwrap();
    assert_eq!(reply.question_count(), 0);
    assert_eq!(reply.additional_count(), 2);
}

#[test]
fn whoami_passes_non_in_questions_to_next_plugin() {
    let blocks = parse("Corefile", ".:53 {\n whoami\n}").unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    let name: Name = "example.org.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x0100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::A,
            Class::CH,
        )
        .unwrap();
    let _ = builder.finish();
    let domain: Name = ".".parse().unwrap();
    let mut response = Vec::with_capacity(512);
    let mut slots = [];
    let mut context = Context {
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
    assert_eq!(
        run(configured[0]
            .config
            .whoami
            .as_ref()
            .unwrap()
            .serve(&mut context, NextDrop)),
        Outcome::Drop
    );
    assert!(response.is_empty());
}

#[tokio::test]
async fn non_in_whoami_query_passes_through_shared_listener() {
    use pharos_plugins::servers;
    use pharos_server::{Action, Handler};

    let text = "example.:0 {\n whoami\n}\nother.:0 {\n whoami\n}";
    let blocks = configure::<Chain>(&parse("Corefile", text).unwrap(), directives()).unwrap();
    let (mut listeners, _) = servers(blocks).unwrap();
    let (_, server) = listeners.drain().next().unwrap();
    // RFC 1035 §3.2.4: CH is the CHAOS class.
    let query = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x03www\x05other\0\0\x01\0\x03";
    let mut response = Vec::with_capacity(65535);
    assert_eq!(
        server
            .handle(
                query,
                "127.0.0.1:1000".parse().unwrap(),
                Protocol::Udp,
                &mut response,
            )
            .await,
        Action::Respond
    );
    let reply = Message::parse(&response).unwrap();
    // RFC 1035 §4.1.1: RCODE 5 means the server refused the operation for policy reasons.
    assert_eq!(reply.rcode(), pharos_proto::Rcode::REFUSED);
    let question = reply.questions().next().unwrap();
    assert_eq!(question.name.to_string(), "www.other.");
    assert_eq!(question.qclass, Class::CH);
    assert_eq!(reply.additional_count(), 0);
}

#[test]
fn insufficient_preallocated_buffer_is_an_error() {
    let blocks = parse("Corefile", ". {\n whoami\n}").unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    let query = Message::parse(&[0; 12]).unwrap();
    let domain: Name = ".".parse().unwrap();
    let mut response = Vec::new();
    let mut slots = [None; 1];
    let mut context = Context {
        query,
        client: "127.0.0.1:53".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(
        run(configured[0].config.serve(&mut context)),
        Outcome::Error(pharos_server::Error::ResponseBufferTooSmall)
    );
    assert_eq!(context.metadata.get("logging/plugin"), Some("whoami"));
}

#[test]
fn tcp_response_allocates_only_when_the_plugin_runs() {
    let blocks = parse("Corefile", ". {\n whoami\n}").unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    // RFC 1035 §4.1.2: Encode QNAME, QTYPE, and QCLASS in the Question section.
    let wire = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
    let mut response = Vec::new();
    let mut slots = [];
    let domain: Name = ".".parse().unwrap();
    let mut context = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Tcp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 65535,
    };
    assert_eq!(
        run(configured[0].config.serve(&mut context)),
        Outcome::Response
    );
    assert!(Message::parse(&response).is_ok());
}

#[test]
fn generated_chain_future_is_send_and_small() {
    fn assert_send<T: Send>(_: &T) {}
    let blocks = parse("Corefile", ". {\n whoami\n}").unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    let domain: Name = ".".parse().unwrap();
    let mut response = Vec::with_capacity(512);
    let mut slots = [];
    let mut context = Context {
        query: Message::parse(&[0; 12]).unwrap(),
        client: "127.0.0.1:53".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    let future = configured[0].config.serve(&mut context);
    assert_send(&future);
    let size = std::mem::size_of_val(&future);
    println!("chain future: {size} bytes");
    // Future size grows with the number of compiled Plugins.
    if directives().len() == 1 {
        assert!(size < 1024, "whoami-only future is {size} bytes");
    }
    assert_eq!(run(future), Outcome::Response);
}

#[test]
fn empty_chain_reports_no_next_plugin() {
    let chain = Chain::default();
    let domain: Name = ".".parse().unwrap();
    let mut response = Vec::with_capacity(512);
    let mut slots = [];
    let mut context = Context {
        query: Message::parse(&[0; 12]).unwrap(),
        client: "127.0.0.1:53".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(
        run(chain.serve(&mut context)),
        Outcome::Error(pharos_server::Error::NoNextPlugin)
    );
    assert_eq!(
        pharos_server::Error::NoNextPlugin.to_string(),
        "no next plugin found"
    );
}
