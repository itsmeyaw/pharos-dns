use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Type};
use pharos_server::{Context, Metadata, Outcome, Protocol, Transport};

#[test]
fn nxdomain_readme_corefile_is_accepted() {
    let blocks = parse(
        "Corefile",
        ". {\n template ANY ANY {\n  rcode NXDOMAIN\n }\n}",
    )
    .expect("valid Corefile");
    configure::<Chain>(&blocks, directives()).expect("template Directive is supported");
}

// RFC 2308 §3: the negative SOA TTL is min(SOA TTL, SOA.MINIMUM).
#[tokio::test]
async fn negative_soa_ttl_is_limited_to_minimum() {
    for (options, kind, ttl) in [
        (
            "rcode NXDOMAIN\n authority \"x. 3600 IN SOA ns. host. 1 2 3 4 60\"",
            Type::A,
            60,
        ),
        (
            "rcode NXDOMAIN\n answer \"x. 3600 IN SOA ns. host. 1 2 3 4 60\"",
            Type::A,
            60,
        ),
        (
            "authority \"x. 30 IN SOA ns. host. 1 2 3 4 60\"",
            Type::A,
            30,
        ),
        (
            "answer \"x. 3600 IN SOA ns. host. 1 2 3 4 60\"",
            Type::A,
            60,
        ),
        // A positive QTYPE=SOA answer keeps its own TTL.
        (
            "answer \"x. 3600 IN SOA ns. host. 1 2 3 4 60\"",
            Type::SOA,
            3600,
        ),
    ] {
        let text = format!(".:53 {{\n template IN ANY {{\n {options}\n }}\n}}");
        let configured =
            configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
        let name: Name = "x.".parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x0100).unwrap();
        builder
            .question(NameRef::parse(name.as_wire(), 0).unwrap(), kind, Class::IN)
            .unwrap();
        let _ = builder.finish();
        let root: Name = ".".parse().unwrap();
        let mut response = Vec::with_capacity(512);
        let mut slots = [];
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
        let record = response
            .authorities()
            .chain(response.answers())
            .next()
            .unwrap();
        assert_eq!(record.ttl, ttl, "{options} {kind}");
    }
}
