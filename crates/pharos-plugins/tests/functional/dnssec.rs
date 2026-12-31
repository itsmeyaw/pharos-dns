#![cfg(feature = "plugin-dnssec")]

use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Section, Type};
use pharos_server::{Context, Metadata, Next, Outcome, Plugin, Protocol, Transport};

// RFC 4034 §6.1: canonical ordering puts descendants inside the CoreDNS referral span.
#[test]
fn synthetic_nsec_spans_match_coredns_canonical_ordering() {
    use pharos_dnssec::denial::{BlackLieKind, black_lie};

    let apex: Name = "miek.nl.".parse().unwrap();
    let owner: Name = "child.miek.nl.".parse().unwrap();
    let descendant: Name = "a.child.miek.nl.".parse().unwrap();
    let negative = black_lie(&owner, &apex, Type::A, BlackLieKind::Negative).unwrap();
    let referral = black_lie(&owner, &apex, Type::DS, BlackLieKind::Referral).unwrap();
    assert_eq!(negative.next, "\\000.child.miek.nl.".parse().unwrap());
    assert_eq!(referral.next, "child\\000.miek.nl.".parse().unwrap());
    assert!(owner < negative.next && negative.next < descendant);
    assert!(owner < descendant && descendant < referral.next);
}

fn verify_signatures(records: &[pharos_proto::Record<'_>]) {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};
    use pharos_dnssec::canonical::{CanonicalRecord, signed_data};
    use pharos_proto::Rdata;

    let key = pharos_dnssec::keys::parse_dnskey(include_str!(
        "../fixtures/dnssec/Kmiek.nl.+013+59725.key"
    ))
    .unwrap();
    let mut point = vec![4];
    point.extend_from_slice(&key.public_key);
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point);
    let ed_key =
        pharos_dnssec::keys::parse_dnskey(include_str!("../fixtures/dnssec/miek-ed25519-ksk.key"))
            .unwrap();
    let ed_verifier = UnparsedPublicKey::new(&ED25519, ed_key.public_key);
    let mut checked = 0;
    for rr in records.iter().filter(|rr| rr.rtype == Type::RRSIG) {
        let sig = rr.data().unwrap();
        let Rdata::Rrsig {
            type_covered,
            algorithm,
            inception,
            expiration,
            signature,
            ..
        } = sig
        else {
            unreachable!()
        };
        // RFC 4034 §3.1.5: a signature must be valid at the current time.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        assert!(pharos_dnssec::digest::signature_valid_at(
            inception, expiration, now
        ));
        let set: Vec<_> = records
            .iter()
            .filter(|r| r.name == rr.name && r.rtype == type_covered && r.class == rr.class)
            .map(|r| CanonicalRecord {
                owner: r.name,
                class: r.class,
                data: r.data().unwrap(),
            })
            .collect();
        let mut data = signed_data(&sig, &set).unwrap();
        match algorithm {
            13 => verifier.verify(&data, signature).unwrap(),
            15 => ed_verifier.verify(&data, signature).unwrap(),
            _ => panic!("unexpected signature algorithm {algorithm}"),
        }
        data[0] ^= 1;
        assert!(match algorithm {
            13 => verifier.verify(&data, signature).is_err(),
            15 => ed_verifier.verify(&data, signature).is_err(),
            _ => unreachable!(),
        });
        checked += 1;
    }
    assert!(checked > 0);
}

#[tokio::test]
async fn apex_dnskey_without_do_is_authoritative() {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base}\n }}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    let name = NameRef::parse(domain.as_wire(), 0).unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x110).unwrap();
    builder.question(name, Type::DNSKEY, Class::IN).unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(512);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(chain[0].config.serve(&mut cx).await, Outcome::Response);
    let reply = Message::parse(&response).unwrap();
    assert!(reply.aa());
    assert_eq!(reply.flags() & 0x0010, 0);
    assert_eq!(
        reply.answers().map(|rr| rr.rtype).collect::<Vec<_>>(),
        [Type::DNSKEY]
    );
    assert_eq!(reply.answers().next().unwrap().ttl, 3600);
}

struct NonApexDnskey;
impl Next for NonApexDnskey {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let mut builder =
            MessageBuilder::new(cx.response, cx.max_response_size, cx.query.id(), 0x8400).unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        builder
            .record(
                Section::Answer,
                q.name,
                Type::DNSKEY,
                Class::IN,
                300,
                &[1, 0, 3, 13, 1],
            )
            .unwrap();
        let _ = builder.finish();
        Outcome::Response
    }
}

// RFC 4034 §3.1.4: the Original TTL is the covered DNSKEY RRset's TTL.
#[tokio::test]
async fn apex_dnskey_signature_uses_key_rrset_ttl() {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/miek-ttl7200"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base}\n }}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    let name = NameRef::parse(domain.as_wire(), 0).unwrap();
    let mut wire = Vec::with_capacity(1232);
    let mut builder = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
    builder.question(name, Type::DNSKEY, Class::IN).unwrap();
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
    let mut response = Vec::with_capacity(1232);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };
    assert_eq!(chain[0].config.serve(&mut cx).await, Outcome::Response);
    let reply = Message::parse(cx.response).unwrap();
    let records: Vec<_> = reply.answers().collect();
    assert_eq!(
        records
            .iter()
            .find(|rr| rr.rtype == Type::DNSKEY)
            .unwrap()
            .ttl,
        7200
    );
    assert_eq!(
        records
            .iter()
            .find(|rr| rr.rtype == Type::RRSIG)
            .unwrap()
            .ttl,
        7200
    );
    assert!(matches!(
        records
            .iter()
            .find(|rr| rr.rtype == Type::RRSIG)
            .unwrap()
            .data()
            .unwrap(),
        pharos_proto::Rdata::Rrsig {
            original_ttl: 7200,
            ..
        }
    ));
    verify_signatures(&records);
}

#[tokio::test]
async fn split_keys_sign_dnskey_with_ksk_only() {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dnssec/");
    let text = format!(
        "miek.nl {{\n dnssec {{\n key file {directory}Kmiek.nl.+013+59725 {directory}miek-zsk\n }}\n}}"
    );
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    let mut wire = Vec::with_capacity(1232);
    let mut b = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
    b.question(
        NameRef::parse(domain.as_wire(), 0).unwrap(),
        Type::DNSKEY,
        Class::IN,
    )
    .unwrap();
    b.record(
        Section::Additional,
        NameRef::parse(&[0], 0).unwrap(),
        Type::OPT,
        Class(1232),
        0x8000,
        &[],
    )
    .unwrap();
    let _ = b.finish();
    let mut response = Vec::with_capacity(1232);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };
    assert_eq!(chain[0].config.serve(&mut cx).await, Outcome::Response);
    let reply = Message::parse(cx.response).unwrap();
    let keys: Vec<_> = reply
        .answers()
        .filter(|rr| rr.rtype == Type::DNSKEY)
        .collect();
    assert_eq!(keys.len(), 2);
    let ksk_tag =
        pharos_dnssec::digest::key_tag(keys.iter().find(|rr| rr.rdata[1] == 1).unwrap().rdata)
            .unwrap();
    let tags: Vec<_> = reply
        .answers()
        .filter_map(|rr| match rr.data().unwrap() {
            pharos_proto::Rdata::Rrsig {
                type_covered: Type::DNSKEY,
                key_tag,
                ..
            } => Some(key_tag),
            _ => None,
        })
        .collect();
    assert_eq!(tags, [ksk_tag]);
    verify_signatures(&reply.answers().collect::<Vec<_>>());
}

// RFC 6781 §3.1: Only the ZSK signs non-apex DNSKEY RRsets in a split-key Zone.
#[tokio::test]
async fn split_keys_use_zsk_for_non_apex_dnskey_rrsets() {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dnssec/");
    let text = format!(
        "miek.nl {{\n dnssec {{\n key file {directory}Kmiek.nl.+013+59725 {directory}miek-zsk\n }}\n}}"
    );
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    let name: Name = "child.miek.nl.".parse().unwrap();
    let mut wire = Vec::with_capacity(1232);
    let mut builder = MessageBuilder::new(&mut wire, 1232, 2, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::DNSKEY,
            Class::IN,
        )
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
    let mut response = Vec::with_capacity(1232);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };
    assert_eq!(
        chain[0]
            .config
            .dnssec
            .as_ref()
            .unwrap()
            .serve(&mut cx, NonApexDnskey)
            .await,
        Outcome::Response
    );
    let reply = Message::parse(cx.response).unwrap();
    let zsk =
        pharos_dnssec::keys::parse_dnskey(include_str!("../fixtures/dnssec/miek-zsk.key")).unwrap();
    let mut zsk_rdata = zsk.flags.to_be_bytes().to_vec();
    zsk_rdata.extend_from_slice(&[zsk.protocol, zsk.algorithm]);
    zsk_rdata.extend_from_slice(&zsk.public_key);
    let zsk_tag = pharos_dnssec::digest::key_tag(&zsk_rdata).unwrap();
    let tags: Vec<_> = reply
        .answers()
        .filter_map(|rr| match rr.data().unwrap() {
            pharos_proto::Rdata::Rrsig {
                type_covered: Type::DNSKEY,
                key_tag,
                ..
            } => Some(key_tag),
            _ => None,
        })
        .collect();
    assert_eq!(tags, [zsk_tag]);
}

struct Negative(bool);
impl Next for Negative {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let mut b = MessageBuilder::new(
            cx.response,
            cx.max_response_size,
            cx.query.id(),
            if self.0 { 0x8403 } else { 0x8400 },
        )
        .unwrap();
        b.question(q.name, q.qtype, q.qclass).unwrap();
        let apex = NameRef::parse(cx.domain.as_wire(), 0).unwrap();
        b.record(
            Section::Authority,
            apex,
            Type::SOA,
            Class::IN,
            60,
            &[
                0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5,
            ],
        )
        .unwrap();
        let _ = b.finish();
        Outcome::Response
    }
}

struct ExistingNoData;
impl Next for ExistingNoData {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        use pharos_dnssec::denial::type_bitmap;

        let q = cx.query.questions().next().unwrap();
        let mut builder =
            MessageBuilder::new(cx.response, cx.max_response_size, cx.query.id(), 0x8400).unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        let apex = NameRef::parse(cx.domain.as_wire(), 0).unwrap();
        builder
            .record(
                Section::Authority,
                apex,
                Type::SOA,
                Class::IN,
                60,
                &[
                    0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5,
                ],
            )
            .unwrap();
        let next: Name = "zzz.miek.nl.".parse().unwrap();
        let mut nsec = next.as_wire().to_vec();
        nsec.extend_from_slice(&type_bitmap(&[Type::A, Type::NSEC, Type::RRSIG]).unwrap());
        builder
            .record(Section::Authority, q.name, Type::NSEC, Class::IN, 60, &nsec)
            .unwrap();
        let _ = builder.finish();
        Outcome::Response
    }
}

struct NegativeCname(&'static str);
impl Next for NegativeCname {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let question = cx.query.questions().next().unwrap();
        let target: Name = self.0.parse().unwrap();
        let mut builder =
            MessageBuilder::new(cx.response, cx.max_response_size, cx.query.id(), 0x8403).unwrap();
        builder
            .question(question.name, question.qtype, question.qclass)
            .unwrap();
        // RFC 6604 §3: A final CNAME chain may carry NXDOMAIN for its target.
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
        let apex = NameRef::parse(cx.domain.as_wire(), 0).unwrap();
        builder
            .record(
                Section::Authority,
                apex,
                Type::SOA,
                Class::IN,
                60,
                &[
                    0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5,
                ],
            )
            .unwrap();
        let _ = builder.finish();
        Outcome::Response
    }
}

// RFC 4035 §3.1.3.1: NSEC denial proofs and signatures belong in Authority.
// CoreDNS v1.15.0 plugin/dnssec/dnssec.go: NSEC queries move only the final two records.
#[tokio::test]
async fn negative_nsec_proof_is_in_authority_for_any_key_count() {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let other = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/miek-ed25519-ksk"
    );
    let domain: Name = "miek.nl.".parse().unwrap();
    let name: Name = "missing.miek.nl.".parse().unwrap();
    let mut wire = Vec::with_capacity(1232);
    let mut builder = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::NSEC,
            Class::IN,
        )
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
    for keys in [
        String::new(),
        format!("key file {base}"),
        format!("key file {base} {other}"),
    ] {
        let text = format!("miek.nl {{\n dnssec {{\n {keys}\n }}\n}}");
        let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
        let mut response = Vec::with_capacity(1232);
        let mut slots = [];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:1".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &domain,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 1232,
        };
        assert_eq!(
            chain[0]
                .config
                .dnssec
                .as_ref()
                .unwrap()
                .serve(&mut cx, Negative(true))
                .await,
            Outcome::Response
        );
        let reply = Message::parse(cx.response).unwrap();
        if keys.is_empty() {
            assert_eq!(reply.rcode(), pharos_proto::Rcode::NXDOMAIN);
            assert!(!reply.authorities().any(|rr| rr.rtype == Type::NSEC));
            assert!(!reply.authorities().any(|rr| rr.rtype == Type::RRSIG));
            continue;
        }
        assert_eq!(reply.answer_count(), 0);
        let records: Vec<_> = reply.authorities().collect();
        assert!(records.iter().any(|rr| rr.rtype == Type::SOA), "{keys}");
        assert!(records.iter().any(|rr| rr.rtype == Type::NSEC), "{keys}");
        if !keys.is_empty() {
            verify_signatures(&records);
            let algorithms: Vec<_> = records
                .iter()
                .filter_map(|rr| match rr.data().unwrap() {
                    pharos_proto::Rdata::Rrsig {
                        type_covered: Type::NSEC,
                        algorithm,
                        ..
                    } => Some(algorithm),
                    _ => None,
                })
                .collect();
            assert_eq!(algorithms.len(), if keys.contains(other) { 2 } else { 1 });
        }
    }
}

struct Referral(bool);
impl Next for Referral {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let mut b =
            MessageBuilder::new(cx.response, cx.max_response_size, cx.query.id(), 0x8000).unwrap();
        b.question(q.name, q.qtype, q.qclass).unwrap();
        b.record(Section::Authority, q.name, Type::NS, Class::IN, 60, &[0])
            .unwrap();
        if self.0 {
            let mut ds = [0; 36];
            ds[..4].copy_from_slice(&[0, 1, 13, 2]);
            b.record(Section::Authority, q.name, Type::DS, Class::IN, 60, &ds)
                .unwrap();
        }
        let _ = b.finish();
        Outcome::Response
    }
}

struct Minfo;
impl Next for Minfo {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let mut builder =
            MessageBuilder::new(cx.response, cx.max_response_size, cx.query.id(), 0x8400).unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        builder
            .record(
                Section::Answer,
                q.name,
                Type::MINFO,
                Class::IN,
                60,
                b"\x05Admin\x04MIEK\x02nl\0\x06Errors\x04miek\x02NL\0",
            )
            .unwrap();
        let _ = builder.finish();
        Outcome::Response
    }
}

// RFC 4034 §6.2: the online signer signs legacy name-bearing types.
#[tokio::test]
async fn do_query_signs_minfo_with_uppercase_names() {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base}\n }}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    let mut wire = Vec::with_capacity(1232);
    let mut builder = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
    builder
        .question(domain.as_name_ref(), Type::MINFO, Class::IN)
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
    let mut response = Vec::with_capacity(1232);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };
    let dnssec = chain[0].config.dnssec.as_ref().unwrap();
    assert_eq!(dnssec.serve(&mut cx, Minfo).await, Outcome::Response);
    let reply = Message::parse(cx.response).unwrap();
    verify_signatures(&reply.answers().collect::<Vec<_>>());
}

struct Unsupported;
impl Next for Unsupported {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let mut builder =
            MessageBuilder::new(cx.response, cx.max_response_size, cx.query.id(), 0x8400).unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        builder
            // RFC 2874 §3.1.1: a Prefix Length above 128 is malformed.
            .record(Section::Answer, q.name, Type(38), Class::IN, 60, &[129; 17])
            .unwrap();
        let _ = builder.finish();
        Outcome::Response
    }
}

// CoreDNS plugin/dnssec ignores signing errors; Pharos returns a plugin error.
#[tokio::test]
async fn unsupported_rrset_signing_returns_error() {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base}\n }}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    let mut wire = Vec::with_capacity(1232);
    let mut builder = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(domain.as_wire(), 0).unwrap(),
            Type(38),
            Class::IN,
        )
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
    let mut response = Vec::with_capacity(1232);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };
    assert_eq!(
        chain[0]
            .config
            .dnssec
            .as_ref()
            .unwrap()
            .serve(&mut cx, Unsupported)
            .await,
        Outcome::Error(pharos_server::Error::InvalidQuery)
    );
}

#[tokio::test]
async fn referral_signs_nsec_but_not_ns() {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base}\n }}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    let name: Name = "child.miek.nl.".parse().unwrap();
    let mut wire = Vec::with_capacity(1232);
    let mut b = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
    b.question(
        NameRef::parse(name.as_wire(), 0).unwrap(),
        Type::A,
        Class::IN,
    )
    .unwrap();
    b.record(
        Section::Additional,
        NameRef::parse(&[0], 0).unwrap(),
        Type::OPT,
        Class(1232),
        0x8000,
        &[],
    )
    .unwrap();
    let _ = b.finish();
    let mut response = Vec::with_capacity(1232);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };
    for (has_ds, expected) in [(false, Type::NSEC), (true, Type::DS)] {
        assert_eq!(
            chain[0]
                .config
                .dnssec
                .as_ref()
                .unwrap()
                .serve(&mut cx, Referral(has_ds))
                .await,
            Outcome::Response
        );
        let reply = Message::parse(cx.response).unwrap();
        verify_signatures(&reply.authorities().collect::<Vec<_>>());
        assert_eq!(
            reply
                .authorities()
                .filter(|rr| rr.rtype == Type::NSEC)
                .count(),
            usize::from(!has_ds)
        );
        if !has_ds {
            let rr = reply
                .authorities()
                .find(|rr| rr.rtype == Type::NSEC)
                .unwrap();
            let pharos_proto::Rdata::Nsec { next, .. } = rr.data().unwrap() else {
                unreachable!()
            };
            let expected: Name = "child\\000.miek.nl.".parse().unwrap();
            assert_eq!(next, NameRef::parse(expected.as_wire(), 0).unwrap());
        }
        let covered: Vec<_> = reply
            .authorities()
            .filter_map(|rr| match rr.data().unwrap() {
                pharos_proto::Rdata::Rrsig { type_covered, .. } => Some(type_covered),
                _ => None,
            })
            .collect();
        assert_eq!(covered, [expected]);
    }
}

#[tokio::test]
async fn nxdomain_gets_signed_black_lie_and_nodata_rcode() {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base}\n }}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    let name: Name = "missing.miek.nl.".parse().unwrap();
    let mut wire = Vec::with_capacity(1232);
    let mut b = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
    b.question(
        NameRef::parse(name.as_wire(), 0).unwrap(),
        Type::A,
        Class::IN,
    )
    .unwrap();
    b.record(
        Section::Additional,
        NameRef::parse(&[0], 0).unwrap(),
        Type::OPT,
        Class(1232),
        0x8000,
        &[],
    )
    .unwrap();
    let _ = b.finish();
    let mut response = Vec::with_capacity(1232);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };
    for nxdomain in [true, false] {
        assert_eq!(
            chain[0]
                .config
                .dnssec
                .as_ref()
                .unwrap()
                .serve(&mut cx, Negative(nxdomain))
                .await,
            Outcome::Response
        );
        let reply = Message::parse(cx.response).unwrap();
        verify_signatures(&reply.authorities().collect::<Vec<_>>());
        assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
        let signatures: Vec<_> = reply
            .authorities()
            .filter(|rr| rr.rtype == Type::RRSIG)
            .collect();
        assert!(signatures.iter().any(|rr| matches!(
            rr.data().unwrap(),
            pharos_proto::Rdata::Rrsig {
                type_covered: Type::SOA,
                original_ttl: 60,
                ..
            }
        )));
        assert!(signatures.iter().any(|rr| matches!(
            rr.data().unwrap(),
            pharos_proto::Rdata::Rrsig {
                type_covered: Type::NSEC,
                original_ttl: 5,
                ..
            }
        )));
        assert_eq!(
            reply
                .authorities()
                .filter(|rr| rr.rtype == Type::NSEC)
                .count(),
            1
        );
        assert_eq!(
            reply
                .authorities()
                .filter(|rr| rr.rtype == Type::RRSIG)
                .count(),
            2
        );
    }
    assert_eq!(
        chain[0]
            .config
            .dnssec
            .as_ref()
            .unwrap()
            .serve(&mut cx, NegativeCname("gone.miek.nl."))
            .await,
        Outcome::Response
    );
    let reply = Message::parse(cx.response).unwrap();
    assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
    assert_eq!(
        reply.answers().filter(|rr| rr.rtype == Type::CNAME).count(),
        1
    );
    let [(owner, ..)] = &nsec_records(&reply)[..] else {
        panic!("expected one NSEC")
    };
    assert_eq!(*owner, "gone.miek.nl.".parse().unwrap());
    verify_signatures(
        &reply
            .answers()
            .chain(reply.authorities())
            .collect::<Vec<_>>(),
    );
    cx.query = cx.query.with_question_type(Type::NSEC);
    assert_eq!(
        chain[0]
            .config
            .dnssec
            .as_ref()
            .unwrap()
            .serve(&mut cx, Negative(true))
            .await,
        Outcome::Response
    );
    let reply = Message::parse(cx.response).unwrap();
    assert!(reply.authority_count() > 0);
    assert_eq!(
        reply
            .authorities()
            .filter(|rr| rr.rtype == Type::NSEC)
            .count(),
        1
    );
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

// RFC 4035 §3.1.3.1: Existing-name NODATA uses its exact-owner NSEC proof.
#[tokio::test]
async fn existing_name_nodata_uses_the_real_nsec_record() {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base}\n }}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    let name: Name = "www.miek.nl.".parse().unwrap();
    let mut wire = Vec::with_capacity(1232);
    let mut builder = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::AAAA,
            Class::IN,
        )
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
    let mut response = Vec::with_capacity(1232);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };

    assert_eq!(
        chain[0]
            .config
            .dnssec
            .as_ref()
            .unwrap()
            .serve(&mut cx, ExistingNoData)
            .await,
        Outcome::Response
    );
    let reply = Message::parse(cx.response).unwrap();
    let nsecs: Vec<_> = reply
        .authorities()
        .filter(|rr| rr.rtype == Type::NSEC)
        .collect();
    assert_eq!(nsecs.len(), 1);
    assert_eq!(nsecs[0].name.to_name(), name);
    assert!(matches!(
        nsecs[0].data().unwrap(),
        pharos_proto::Rdata::Nsec { next, .. } if next.to_name().to_string() == "zzz.miek.nl."
    ));
}

#[tokio::test]
async fn signing_rejects_undersized_udp_response_buffer() {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base}\n }}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    let mut wire = Vec::with_capacity(1232);
    let mut b = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
    b.question(
        NameRef::parse(domain.as_wire(), 0).unwrap(),
        Type::A,
        Class::IN,
    )
    .unwrap();
    b.record(
        Section::Additional,
        NameRef::parse(&[0], 0).unwrap(),
        Type::OPT,
        Class(1232),
        0x8000,
        &[],
    )
    .unwrap();
    let _ = b.finish();
    let mut response = Vec::with_capacity(512);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };
    assert_eq!(
        chain[0]
            .config
            .dnssec
            .as_ref()
            .unwrap()
            .serve(&mut cx, Negative(true))
            .await,
        Outcome::Error(pharos_server::Error::ResponseBufferTooSmall)
    );
}

#[cfg(feature = "plugin-whoami")]
#[tokio::test]
async fn do_query_signs_whoami_records_and_reuses_signatures() {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let zsk = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/miek-zsk"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base} {zsk}\n }}\n whoami\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    let name: Name = "www.miek.nl.".parse().unwrap();
    let name = NameRef::parse(name.as_wire(), 0).unwrap();
    let root = NameRef::parse(&[0], 0).unwrap();
    let mut wire = Vec::with_capacity(1232);
    let mut builder = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
    builder.question(name, Type::A, Class::IN).unwrap();
    builder
        .record(
            Section::Additional,
            root,
            Type::OPT,
            Class(1232),
            0x8000,
            &[],
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(1232);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };
    assert_eq!(chain[0].config.serve(&mut cx).await, Outcome::Response);
    let reply = Message::parse(cx.response).unwrap();
    verify_signatures(&reply.additionals().collect::<Vec<_>>());
    let signatures = reply
        .additionals()
        .filter(|rr| rr.rtype == Type::RRSIG)
        .count();
    assert_eq!(signatures, 2);
    let zsk =
        pharos_dnssec::keys::parse_dnskey(include_str!("../fixtures/dnssec/miek-zsk.key")).unwrap();
    let mut rdata = zsk.flags.to_be_bytes().to_vec();
    rdata.extend_from_slice(&[zsk.protocol, zsk.algorithm]);
    rdata.extend_from_slice(&zsk.public_key);
    let tag = pharos_dnssec::digest::key_tag(&rdata).unwrap();
    assert!(reply.additionals().filter(|rr| rr.rtype == Type::RRSIG).all(|rr| matches!(rr.data().unwrap(), pharos_proto::Rdata::Rrsig { key_tag, .. } if key_tag == tag)));
    let first = cx.response.clone();
    assert_eq!(chain[0].config.serve(&mut cx).await, Outcome::Response);
    assert_eq!(*cx.response, first);
}

#[cfg(feature = "plugin-whoami")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cache_misses_produce_valid_signatures() {
    use std::sync::Arc;

    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base}\n }}\n whoami\n}}");
    let mut configured =
        configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let chain = Arc::new(configured.remove(0).config);
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let chain = Arc::clone(&chain);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            let wire = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\x01\x03www\x04miek\x02nl\0\0\x01\0\x01\0\0\x29\x04\xd0\0\0\x80\0\0\0";
            let domain: Name = "miek.nl.".parse().unwrap();
            let mut response = Vec::with_capacity(1232);
            let mut slots = [];
            let mut cx = Context { query: Message::parse(wire).unwrap(), client: "127.0.0.1:1".parse().unwrap(), local: "127.0.0.1:53".parse().unwrap(), transport: Transport::Dns, protocol: Protocol::Udp, domain: &domain, metadata: Metadata::new(&mut slots), response: &mut response, max_response_size: 1232 };
            barrier.wait().await;
            assert_eq!(chain.serve(&mut cx).await, Outcome::Response);
            response
        }));
    }
    for task in tasks {
        let response = task.await.unwrap();
        let message = Message::parse(&response).unwrap();
        verify_signatures(&message.additionals().collect::<Vec<_>>());
    }
}

// The whole chain: `dnssec` signs what `file` serves from `denial.zone`, after `directives`.
#[cfg(feature = "plugin-file")]
fn zone_server(directives_text: &str) -> impl pharos_server::Handler {
    fixture_server("denial.zone", directives_text)
}

#[cfg(feature = "plugin-file")]
fn fixture_server(zone: &str, directives_text: &str) -> impl pharos_server::Handler {
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dnssec");
    let text = format!(
        "miek.nl:0 {{\n {directives_text}\n dnssec {{\n key file {fixtures}/Kmiek.nl.+013+59725\n }}\n file {fixtures}/{zone}\n}}"
    );
    let blocks = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let (mut listeners, _) = pharos_plugins::servers(blocks).unwrap();
    listeners.drain().next().unwrap().1
}

#[cfg(feature = "plugin-file")]
async fn ask(server: &impl pharos_server::Handler, wire: &[u8]) -> Vec<u8> {
    let mut response = Vec::with_capacity(65535);
    let action = server
        .handle(
            wire,
            "127.0.0.1:1234".parse().unwrap(),
            Protocol::Udp,
            &mut response,
        )
        .await;
    assert_eq!(action, pharos_server::Action::Respond);
    response
}

#[cfg(feature = "plugin-file")]
async fn signed_zone_query(name: &Name, qtype: Type) -> Vec<u8> {
    ask(&zone_server(""), &do_query(name, qtype, Class::IN)).await
}

// RFC 9824 §3.1: the bitmap of a nonexistent name holds RRSIG, NSEC and NXNAME.
const NXNAME_BITMAP: [u8; 19] = [0, 17, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80];

fn do_query(name: &Name, qtype: Type, class: Class) -> Vec<u8> {
    let mut wire = Vec::with_capacity(1232);
    let mut builder = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
    builder
        .question(NameRef::parse(name.as_wire(), 0).unwrap(), qtype, class)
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
    wire
}

/// Owner, Next Domain Name, Type Bit Maps, CLASS and TTL of every NSEC in Authority.
fn nsec_records(reply: &Message<'_>) -> Vec<(Name, Name, Vec<u8>, Class, u32)> {
    reply
        .authorities()
        .filter_map(|rr| match rr.data().unwrap() {
            pharos_proto::Rdata::Nsec { next, bitmap } => Some((
                rr.name.to_name(),
                next.to_name(),
                bitmap.to_vec(),
                rr.class,
                rr.ttl,
            )),
            _ => None,
        })
        .collect()
}

fn name(text: &str) -> Name {
    text.parse().unwrap()
}

// RFC 4035 §3.1.4: an unsigned referral places the NS RRset before the NSEC proof.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn referral_places_ns_before_the_nsec_proof() {
    let wire = signed_zone_query(&name("sub.miek.nl."), Type::A).await;
    let reply = Message::parse(&wire).unwrap();
    assert_eq!(
        reply.authorities().map(|rr| rr.rtype).collect::<Vec<_>>(),
        [Type::NS, Type::NSEC, Type::RRSIG]
    );
}

// RFC 9824 §3.4: the referral NSEC is owned by the delegation, not by a name below it.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn referral_below_a_zone_cut_proves_the_cut() {
    let wire = signed_zone_query(&name("a.www.sub.miek.nl."), Type::A).await;
    let reply = Message::parse(&wire).unwrap();
    let [(owner, next, bitmap, ..)] = &nsec_records(&reply)[..] else {
        panic!("expected one NSEC")
    };
    assert_eq!(*owner, name("sub.miek.nl."));
    assert_eq!(*next, name("sub\\000.miek.nl."));
    // RFC 4035 §2.3: the parent asserts only NS, RRSIG and NSEC at an unsigned delegation.
    assert_eq!(bitmap[..], [0, 6, 0x20, 0, 0, 0, 0, 0x03]);
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

// RFC 9077 §3.2: the NSEC TTL is the lesser of SOA TTL (3600) and SOA.MINIMUM (120).
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn referral_nsec_uses_the_negative_ttl_of_the_zone_soa() {
    let wire = signed_zone_query(&name("sub.miek.nl."), Type::A).await;
    let reply = Message::parse(&wire).unwrap();
    assert_eq!(nsec_records(&reply)[0].4, 120);
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

// RFC 4035 §3.1.1: every signed Answer RRset carries its RRSIG, also before an NXDOMAIN.
// RFC 6604 §3 and RFC 9824 §3.1: the last query cycle denies the target with NOERROR.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn cname_chain_to_a_missing_name_signs_cnames_and_denies_the_target() {
    let wire = signed_zone_query(&name("chain.miek.nl."), Type::A).await;
    let reply = Message::parse(&wire).unwrap();
    assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
    let answers: Vec<_> = reply.answers().collect();
    assert_eq!(
        answers.iter().map(|rr| rr.rtype).collect::<Vec<_>>(),
        [Type::CNAME, Type::RRSIG, Type::CNAME, Type::RRSIG]
    );
    let [(owner, next, bitmap, ..)] = &nsec_records(&reply)[..] else {
        panic!("expected one NSEC")
    };
    assert_eq!(*owner, name("missing.miek.nl."));
    assert_eq!(*next, name("\\000.missing.miek.nl."));
    assert_eq!(bitmap[..], NXNAME_BITMAP);
    verify_signatures(&answers);
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

// RFC 9824 §3.1: NXNAME is for names that do not exist, not for a missing type.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn cname_chain_to_a_name_without_the_type_has_no_nxname() {
    // `tame` points below a wildcard, so `file` follows it with a Self Lookup; `alias` does not.
    for (qname, target) in [
        ("alias.miek.nl.", "www.miek.nl."),
        ("tame.miek.nl.", "x.wild.miek.nl."),
    ] {
        let wire = signed_zone_query(&name(qname), Type::AAAA).await;
        let reply = Message::parse(&wire).unwrap();
        assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
        let [(owner, _, bitmap, ..)] = &nsec_records(&reply)[..] else {
            panic!("{qname}: expected one NSEC")
        };
        assert_eq!(*owner, name(target));
        assert!(bitmap.len() < NXNAME_BITMAP.len(), "{qname}: {bitmap:?}");
        verify_signatures(&reply.authorities().collect::<Vec<_>>());
    }
}

// RFC 6672 §3.2; RFC 6604 §3: a DNAME chain can end at a missing name too.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn dname_chain_to_a_missing_name_denies_the_target() {
    let wire = signed_zone_query(&name("x.gone.miek.nl."), Type::A).await;
    let reply = Message::parse(&wire).unwrap();
    assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
    let [(owner, _, bitmap, ..)] = &nsec_records(&reply)[..] else {
        panic!("expected one NSEC")
    };
    assert_eq!(*owner, name("x.nowhere.miek.nl."));
    assert_eq!(bitmap[..], NXNAME_BITMAP);
    verify_signatures(&reply.answers().collect::<Vec<_>>());
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

// RFC 6604 §3: without DO there is no compact denial, so the chain ends in NXDOMAIN.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn client_without_do_gets_nxdomain_for_a_chain_to_a_missing_name() {
    for qname in ["chain.miek.nl.", "x.gone.miek.nl."] {
        let qname = name(qname);
        let mut query = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut query, 512, 1, 0x100).unwrap();
        builder
            .question(
                NameRef::parse(qname.as_wire(), 0).unwrap(),
                Type::A,
                Class::IN,
            )
            .unwrap();
        let _ = builder.finish();
        let wire = ask(&zone_server(""), &query).await;
        let reply = Message::parse(&wire).unwrap();
        assert_eq!(reply.rcode(), pharos_proto::Rcode::NXDOMAIN, "{qname}");
    }
}

// RFC 9824 §5: a cached compact denial still tells the Self Lookup that the name is missing,
// and stays NOERROR for the client that asks for that name.
#[cfg(all(feature = "plugin-file", feature = "plugin-cache"))]
#[tokio::test]
async fn cached_compact_denial_reads_as_nxdomain_in_a_self_lookup() {
    let server = zone_server("cache");
    let direct = do_query(&name("missing.miek.nl."), Type::A, Class::IN);
    let chain = do_query(&name("chain.miek.nl."), Type::A, Class::IN);
    for query in [&direct, &chain, &direct] {
        let wire = ask(&server, query).await;
        let reply = Message::parse(&wire).unwrap();
        assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
        assert_eq!(nsec_records(&reply)[0].2[..], NXNAME_BITMAP);
    }
}

// A `template` CNAME has no SOA; the Zone's SOA still dates the proof (RFC 9077 §3.2).
#[cfg(all(feature = "plugin-file", feature = "plugin-template"))]
#[tokio::test]
async fn template_cname_to_a_missing_name_denies_the_target() {
    let server = zone_server(
        "template IN A miek.nl {\n match ^tpl[.]\n answer \"{{ .Name }} 60 IN CNAME missing.miek.nl.\"\n fallthrough\n }",
    );
    let wire = ask(
        &server,
        &do_query(&name("tpl.miek.nl."), Type::A, Class::IN),
    )
    .await;
    let reply = Message::parse(&wire).unwrap();
    assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
    let [(owner, _, bitmap, _, ttl)] = &nsec_records(&reply)[..] else {
        panic!("expected one NSEC")
    };
    assert_eq!(*owner, name("missing.miek.nl."));
    assert_eq!(bitmap[..], NXNAME_BITMAP);
    assert_eq!(*ttl, 120);
    verify_signatures(&reply.answers().collect::<Vec<_>>());
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

// RFC 9824 §3.1: a 254 or 255 octet name has no room for a \000 label, but still gets a proof.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn longest_qnames_get_a_signed_denial() {
    let label = |len| "a".repeat(len);
    let rest = format!("{0}.{0}.{0}.miek.nl.", label(63));
    for (first, next_first) in [
        (label(52), format!("{}\\000", label(52))),
        (label(53), format!("{}b", label(52))),
    ] {
        let qname = name(&format!("{first}.{rest}"));
        assert_eq!(qname.as_wire().len(), first.len() + 202);
        let wire = signed_zone_query(&qname, Type::A).await;
        let reply = Message::parse(&wire).unwrap();
        assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
        let [(owner, next, ..)] = &nsec_records(&reply)[..] else {
            panic!("expected one NSEC")
        };
        assert_eq!(*owner, qname);
        assert_eq!(*next, name(&format!("{next_first}.{rest}")));
        verify_signatures(&reply.authorities().collect::<Vec<_>>());
    }
}

async fn stub_reply(qname: &Name, next: impl Next + Send) -> Vec<u8> {
    stub_reply_for(&do_query(qname, Type::A, Class::IN), next).await
}

async fn stub_reply_for(wire: &[u8], next: impl Next + Send) -> Vec<u8> {
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base}\n }}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain = name("miek.nl.");
    let mut response = Vec::with_capacity(1232);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };
    let dnssec = chain[0].config.dnssec.as_ref().unwrap();
    assert_eq!(dnssec.serve(&mut cx, next).await, Outcome::Response);
    response
}

// RFC 1035 §3.2.5: ANY is a QCLASS, never the CLASS of a record.
#[tokio::test]
async fn denial_for_class_any_uses_class_in() {
    let wire = do_query(&name("missing.miek.nl."), Type::A, Class::ANY);
    let reply = stub_reply_for(&wire, Negative(true)).await;
    let reply = Message::parse(&reply).unwrap();
    assert_eq!(nsec_records(&reply)[0].3, Class::IN);
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

// RFC 6604 §3: a target this server cannot prove keeps its NXDOMAIN, and no name is denied.
#[tokio::test]
async fn cname_chain_leaving_the_signed_zones_keeps_nxdomain() {
    let reply = stub_reply(&name("www.miek.nl."), NegativeCname("missing.example.net.")).await;
    let reply = Message::parse(&reply).unwrap();
    assert_eq!(reply.rcode(), pharos_proto::Rcode::NXDOMAIN);
    assert!(nsec_records(&reply).is_empty());
    let answers: Vec<_> = reply.answers().collect();
    assert_eq!(
        answers.iter().map(|rr| rr.rtype).collect::<Vec<_>>(),
        [Type::CNAME, Type::RRSIG]
    );
    verify_signatures(&answers);
}

struct ProvenReferral;
impl Next for ProvenReferral {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let cut: Name = "sub.miek.nl.".parse().unwrap();
        let cut = NameRef::parse(cut.as_wire(), 0).unwrap();
        let mut b =
            MessageBuilder::new(cx.response, cx.max_response_size, cx.query.id(), 0x8000).unwrap();
        b.question(q.name, q.qtype, q.qclass).unwrap();
        b.record(Section::Authority, cut, Type::NS, Class::IN, 60, &[0])
            .unwrap();
        let next: Name = "www.miek.nl.".parse().unwrap();
        let mut nsec = next.as_wire().to_vec();
        nsec.extend_from_slice(&[0, 6, 0x20, 0, 0, 0, 0, 0x03]);
        b.record(Section::Authority, cut, Type::NSEC, Class::IN, 60, &nsec)
            .unwrap();
        let _ = b.finish();
        Outcome::Response
    }
}

// RFC 4035 §3.1.4: an NSEC already at the delegation is the proof; sign it, add no second one.
#[tokio::test]
async fn referral_signs_the_nsec_it_already_carries() {
    let reply = stub_reply(&name("a.sub.miek.nl."), ProvenReferral).await;
    let reply = Message::parse(&reply).unwrap();
    assert_eq!(
        reply.authorities().map(|rr| rr.rtype).collect::<Vec<_>>(),
        [Type::NS, Type::NSEC, Type::RRSIG]
    );
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

/// Counts the SOA Queries reaching the chain, which only the Self Lookup of a Referral sends here.
#[cfg(feature = "plugin-file")]
struct CountSoa(Chain, std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[cfg(feature = "plugin-file")]
impl pharos_server::Chain for CountSoa {
    async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
        if cx.query.questions().next().unwrap().qtype == Type::SOA {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.0.serve(cx).await
    }

    fn is_empty(&self) -> bool {
        false
    }
}

// RFC 9077 §3.2: only an uncached signed Referral needs the Zone's SOA.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn only_an_uncached_do_referral_looks_up_the_zone_soa() {
    use pharos_server::{Action, Handler, ListenerKey, Router, Server};
    use std::sync::{Arc, atomic::AtomicUsize, atomic::Ordering};

    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dnssec");
    let text = format!(
        "miek.nl {{\n dnssec {{\n key file {fixtures}/Kmiek.nl.+013+59725\n }}\n file {fixtures}/denial.zone\n}}"
    );
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives())
        .unwrap()
        .remove(0)
        .config;
    let lookups = Arc::new(AtomicUsize::new(0));
    let key = ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let mut router = Router::default();
    router.add(
        key,
        name("miek.nl."),
        Some(CountSoa(chain, Arc::clone(&lookups))),
        vec![],
    );
    let server = Arc::new(Server::new(router, key));
    let mut unsigned = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut unsigned, 512, 1, 0x100).unwrap();
    let below = name("sub.miek.nl.");
    builder
        .question(
            NameRef::parse(below.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let signed = do_query(&name("sub.miek.nl."), Type::A, Class::IN);
    let other = do_query(&name("www.sub.miek.nl."), Type::A, Class::IN);
    for (query, expected) in [(&unsigned, 0), (&signed, 1), (&signed, 1), (&other, 2)] {
        let mut response = Vec::with_capacity(65535);
        assert_eq!(
            Handler::handle_shared(
                &server,
                query,
                "127.0.0.1:1234".parse().unwrap(),
                Protocol::Udp,
                &mut response,
            )
            .await,
            Action::Respond
        );
        assert_eq!(lookups.load(Ordering::SeqCst), expected);
    }
}

struct ProvenChain;
impl Next for ProvenChain {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        NegativeCname("gone.miek.nl.").run(cx).await;
        let reply = Message::parse(cx.response).unwrap();
        let q = reply.questions().next().unwrap();
        let mut wire = Vec::with_capacity(1232);
        let mut b = MessageBuilder::new(&mut wire, 1232, reply.id(), reply.flags()).unwrap();
        b.question(q.name, q.qtype, q.qclass).unwrap();
        for (section, records) in [
            (Section::Answer, reply.answers()),
            (Section::Authority, reply.authorities()),
        ] {
            for rr in records {
                b.record(section, rr.name, rr.rtype, rr.class, rr.ttl, rr.rdata)
                    .unwrap();
            }
        }
        let target: Name = "gone.miek.nl.".parse().unwrap();
        let next: Name = "\\000.gone.miek.nl.".parse().unwrap();
        let mut nsec = next.as_wire().to_vec();
        nsec.extend_from_slice(&NXNAME_BITMAP);
        let target = NameRef::parse(target.as_wire(), 0).unwrap();
        b.record(Section::Authority, target, Type::NSEC, Class::IN, 5, &nsec)
            .unwrap();
        let _ = b.finish();
        cx.response.clear();
        cx.response.extend_from_slice(&wire);
        Outcome::Response
    }
}

// RFC 9824 §3.1: a Backend may copy the proof its Self Lookup got; sign it, add no second one.
#[tokio::test]
async fn chain_signs_the_nsec_it_already_carries() {
    let reply = stub_reply(&name("www.miek.nl."), ProvenChain).await;
    let reply = Message::parse(&reply).unwrap();
    assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
    assert_eq!(nsec_records(&reply).len(), 1);
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

/// Serves a Referral through `dnssec`; the Zone's SOA Query fails.
struct NoZoneSoa(Chain, std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl pharos_server::Chain for NoZoneSoa {
    async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
        if cx.query.questions().next().unwrap().qtype == Type::SOA {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Outcome::Unanswered(pharos_proto::Rcode::SERVFAIL);
        }
        self.0
            .dnssec
            .as_ref()
            .unwrap()
            .serve(cx, Referral(false))
            .await
    }

    fn is_empty(&self) -> bool {
        false
    }
}

// RFC 9077 §3.2: with no SOA the NSEC TTL is 0, and the guess is not cached.
#[tokio::test]
async fn referral_without_a_zone_soa_gets_ttl_zero_and_is_not_cached() {
    use pharos_server::{Action, Handler, ListenerKey, Router, Server};
    use std::sync::{Arc, atomic::AtomicUsize, atomic::Ordering};

    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
    );
    let text = format!("miek.nl {{\n dnssec {{\n key file {base}\n }}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives())
        .unwrap()
        .remove(0)
        .config;
    let lookups = Arc::new(AtomicUsize::new(0));
    let key = ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let mut router = Router::default();
    router.add(
        key,
        name("miek.nl."),
        Some(NoZoneSoa(chain, Arc::clone(&lookups))),
        vec![],
    );
    let server = Arc::new(Server::new(router, key));
    let query = do_query(&name("sub.miek.nl."), Type::A, Class::IN);
    for expected in [1, 2] {
        let mut wire = Vec::with_capacity(65535);
        assert_eq!(
            Handler::handle_shared(
                &server,
                &query,
                "127.0.0.1:1234".parse().unwrap(),
                Protocol::Udp,
                &mut wire,
            )
            .await,
            Action::Respond
        );
        let reply = Message::parse(&wire).unwrap();
        assert_eq!(nsec_records(&reply)[0].4, 0);
        verify_signatures(&reply.authorities().collect::<Vec<_>>());
        assert_eq!(lookups.load(Ordering::SeqCst), expected);
    }
}

fn plain_query(name: &Name, qtype: Type) -> Vec<u8> {
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x100).unwrap();
    builder
        .question(NameRef::parse(name.as_wire(), 0).unwrap(), qtype, Class::IN)
        .unwrap();
    let _ = builder.finish();
    wire
}

/// Owner, TYPE and RDATA of Authority and Additional, without the signatures and OPT.
fn proof_records(reply: &Message<'_>) -> Vec<(Name, Type, Vec<u8>)> {
    reply
        .authorities()
        .chain(reply.additionals())
        .filter(|rr| !matches!(rr.rtype, Type::OPT | Type::RRSIG))
        .map(|rr| {
            let mut rdata = Vec::new();
            if let pharos_proto::Rdata::Nsec { next, bitmap } = rr.data().unwrap() {
                rdata.extend_from_slice(next.to_name().as_wire());
                rdata.extend_from_slice(bitmap);
            }
            (rr.name.to_name(), rr.rtype, rdata)
        })
        .collect()
}

// RFC 1034 §4.3.2; RFC 6604 §3: after a `rewrite` CNAME, the RCODE, Authority and Additional
// are those of the new target, so DO and non-DO clients get what a query for the target gets.
#[cfg(all(feature = "plugin-file", feature = "plugin-rewrite"))]
#[tokio::test]
async fn rewritten_cname_carries_the_proof_of_the_new_target() {
    use pharos_proto::Rcode;
    // (new target, QTYPE, RCODE without DO)
    for (target, qtype, rcode) in [
        ("absent.miek.nl.", Type::A, Rcode::NXDOMAIN),
        ("ns.miek.nl.", Type::AAAA, Rcode::NOERROR),
        ("ns.miek.nl.", Type::A, Rcode::NOERROR),
        ("sub.miek.nl.", Type::A, Rcode::NOERROR),
    ] {
        let server = zone_server(&format!("rewrite cname www.miek.nl. {target}"));
        for dnssec_ok in [false, true] {
            let ask_for = async |qname: &str| {
                let qname = name(qname);
                let query = if dnssec_ok {
                    do_query(&qname, qtype, Class::IN)
                } else {
                    plain_query(&qname, qtype)
                };
                ask(&server, &query).await
            };
            let wire = ask_for("alias.miek.nl.").await;
            let reply = Message::parse(&wire).unwrap();
            let direct = ask_for(target).await;
            let direct = Message::parse(&direct).unwrap();
            let case = format!("{target} {qtype:?} DO={dnssec_ok}");
            // RFC 9824 §5.1: without the CO flag, a compact denial keeps NOERROR.
            let expected = if dnssec_ok { Rcode::NOERROR } else { rcode };
            assert_eq!(reply.rcode(), expected, "{case}");
            assert_eq!(direct.rcode(), expected, "{case}");
            assert_eq!(proof_records(&reply), proof_records(&direct), "{case}");
            assert_eq!(reply.opt().is_some(), dnssec_ok, "{case}");
            if dnssec_ok {
                verify_signatures(&reply.authorities().collect::<Vec<_>>());
            }
            let proofs = nsec_records(&reply);
            if dnssec_ok && rcode == Rcode::NXDOMAIN {
                assert_eq!(proofs[0].0, name(target), "{case}");
                assert_eq!(proofs[0].2[..], NXNAME_BITMAP, "{case}");
            } else if dnssec_ok && qtype == Type::AAAA {
                assert_eq!(proofs[0].0, name(target), "{case}");
                assert!(proofs[0].2.len() < NXNAME_BITMAP.len(), "{case}");
            }
        }
    }
}

// RFC 4035 §3.1.1: a proof that does not fit sets TC.
#[cfg(all(feature = "plugin-file", feature = "plugin-rewrite"))]
#[tokio::test]
async fn rewritten_cname_sets_tc_when_the_proof_does_not_fit() {
    let label = "a".repeat(63);
    let server = zone_server(&format!(
        "rewrite cname www.miek.nl. {label}.{label}.{label}.miek.nl."
    ));
    let mut query = do_query(&name("alias.miek.nl."), Type::A, Class::IN);
    // The OPT CLASS is the UDP payload size.
    let class = query.len() - 8;
    query[class..class + 2].copy_from_slice(&512u16.to_be_bytes());
    let wire = ask(&server, &query).await;
    let reply = Message::parse(&wire).unwrap();
    assert!(wire.len() <= 512, "{}", wire.len());
    assert!(reply.tc());
    assert!(reply.opt().is_some());
}

// RFC 9824 §5.1: DNS64 follows a CNAME to a missing name; without CO, DO keeps NOERROR.
#[cfg(all(feature = "plugin-file", feature = "plugin-dns64"))]
#[tokio::test]
async fn dns64_cname_to_a_missing_name_keeps_noerror_under_do() {
    let server = zone_server("dns64 {\n allow_ipv4\n }");
    let wire = ask(
        &server,
        &do_query(&name("dangling.miek.nl."), Type::AAAA, Class::IN),
    )
    .await;
    let reply = Message::parse(&wire).unwrap();
    assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
    assert_eq!(nsec_records(&reply)[0].2[..], NXNAME_BITMAP);
}

// RFC 6672 §3.2; RFC 2308 §2.2: a DNAME chain to a name without the type is NODATA.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn dname_chain_to_a_name_without_the_type_has_no_nxname() {
    let wire = signed_zone_query(&name("x.moved.miek.nl."), Type::AAAA).await;
    let reply = Message::parse(&wire).unwrap();
    assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
    let [(owner, _, bitmap, ..)] = &nsec_records(&reply)[..] else {
        panic!("expected one NSEC")
    };
    assert_eq!(*owner, name("x.wild.miek.nl."));
    assert!(bitmap.len() < NXNAME_BITMAP.len(), "{bitmap:?}");
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

// RFC 2308 §2.2: a `template` CNAME with its SOA and no data of the QTYPE is NODATA.
#[cfg(all(feature = "plugin-file", feature = "plugin-template"))]
#[tokio::test]
async fn template_cname_to_a_name_without_the_type_has_no_nxname() {
    let server = zone_server(
        "template IN AAAA miek.nl {\n match ^tpl[.]\n answer \"{{ .Name }} 60 IN CNAME www.miek.nl.\"\n authority \"miek.nl. 60 IN SOA ns.miek.nl. hostmaster.miek.nl. 1 7200 900 1209600 30\"\n fallthrough\n }",
    );
    let wire = ask(
        &server,
        &do_query(&name("tpl.miek.nl."), Type::AAAA, Class::IN),
    )
    .await;
    let reply = Message::parse(&wire).unwrap();
    assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR);
    let [(owner, _, bitmap, _, ttl)] = &nsec_records(&reply)[..] else {
        panic!("expected one NSEC")
    };
    assert_eq!(*owner, name("www.miek.nl."));
    assert!(bitmap.len() < NXNAME_BITMAP.len(), "{bitmap:?}");
    assert_eq!(*ttl, 30);
    verify_signatures(&reply.answers().collect::<Vec<_>>());
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

/// `a.miek.nl.` repeats the RCODE of a Self Lookup of `b.miek.nl.`, whose reply is NOERROR with an
/// NXNAME NSEC owned by `owner`, after a CNAME when `target` is set.
struct NxnameAt {
    owner: &'static str,
    target: Option<&'static str>,
}

impl pharos_server::Chain for NxnameAt {
    async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let mut rcode = 0;
        if q.name.to_string() == "a.miek.nl." {
            let lookup = cx.self_lookup(&name("b.miek.nl."), q.qtype).await.unwrap();
            rcode = Message::parse(&lookup).unwrap().rcode().0;
        }
        let mut b = MessageBuilder::new(cx.response, 512, cx.query.id(), 0x8000 | rcode).unwrap();
        b.question(q.name, q.qtype, q.qclass).unwrap();
        if let Some(target) = self.target {
            let target = name(target);
            b.record_with(Section::Answer, q.name, Type::CNAME, Class::IN, 5, |w| {
                w.write_name(NameRef::parse(target.as_wire(), 0).unwrap())
            })
            .unwrap();
        }
        let owner = name(self.owner);
        let mut nsec = name("\\000.b.miek.nl.").as_wire().to_vec();
        nsec.extend_from_slice(&NXNAME_BITMAP);
        let owner = NameRef::parse(owner.as_wire(), 0).unwrap();
        b.record(Section::Authority, owner, Type::NSEC, Class::IN, 5, &nsec)
            .unwrap();
        let _ = b.finish();
        Outcome::Response
    }

    fn is_empty(&self) -> bool {
        false
    }
}

// RFC 9824 §5; RFC 6604 §3: only an NXNAME NSEC owned by the last name of the chain of the
// lookup denies that name, and only a DO lookup can get a compact denial.
#[tokio::test]
async fn self_lookup_reads_nxname_only_at_the_last_name() {
    use pharos_proto::Rcode;
    use pharos_server::{ListenerKey, Router, Server};

    for (owner, target, dnssec_ok, expected) in [
        ("b.miek.nl.", None, true, Rcode::NXDOMAIN),
        ("other.miek.nl.", None, true, Rcode::NOERROR),
        ("c.miek.nl.", Some("c.miek.nl."), true, Rcode::NXDOMAIN),
        ("b.miek.nl.", Some("c.miek.nl."), true, Rcode::NOERROR),
        ("b.miek.nl.", None, false, Rcode::NOERROR),
    ] {
        let key = ListenerKey {
            transport: Transport::Dns,
            address: "127.0.0.1:53".parse().unwrap(),
        };
        let mut router = Router::default();
        router.add(
            key,
            name("miek.nl."),
            Some(NxnameAt { owner, target }),
            vec![],
        );
        let server = std::sync::Arc::new(Server::new(router, key));
        let query = if dnssec_ok {
            do_query(&name("a.miek.nl."), Type::A, Class::IN)
        } else {
            plain_query(&name("a.miek.nl."), Type::A)
        };
        let mut response = Vec::with_capacity(65535);
        pharos_server::Handler::handle_shared(
            &server,
            &query,
            "127.0.0.1:1234".parse().unwrap(),
            Protocol::Udp,
            &mut response,
        )
        .await;
        let reply = Message::parse(&response).unwrap();
        assert_eq!(reply.rcode(), expected, "{owner} {target:?} {dnssec_ok}");
    }
}

/// A CNAME chain of `links` from the QNAME in reverse order, then the SOA of a denial.
struct ReversedChain {
    links: usize,
    rcode: u16,
}

impl Next for ReversedChain {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let mut b =
            MessageBuilder::new(cx.response, 1232, cx.query.id(), 0x8000 | self.rcode).unwrap();
        b.question(q.name, q.qtype, q.qclass).unwrap();
        let hop = |i| match i {
            0 => q.name.to_name(),
            i => name(&format!("h{i}.miek.nl.")),
        };
        for i in (0..self.links).rev() {
            let (owner, target) = (hop(i), hop(i + 1));
            b.record_with(
                Section::Answer,
                owner.as_name_ref(),
                Type::CNAME,
                Class::IN,
                5,
                |w| w.write_name(target.as_name_ref()),
            )
            .unwrap();
        }
        let apex = name("miek.nl.");
        b.record_with(
            Section::Authority,
            apex.as_name_ref(),
            Type::SOA,
            Class::IN,
            5,
            |w| {
                w.write_name(apex.as_name_ref())?;
                w.write_name(apex.as_name_ref())?;
                w.write_bytes(&[0; 20])
            },
        )
        .unwrap();
        let _ = b.finish();
        Outcome::Response
    }
}

// RFC 6604 §3: the signer proves the last name of a chain, and no name when it cannot find it.
// A name in the middle has a CNAME in the same Answer, so a proof for it would be false.
#[tokio::test]
async fn a_chain_with_an_unknown_end_gets_no_nsec() {
    use pharos_proto::Rcode;
    for (links, rcode, expected) in [
        (8, Rcode::NXDOMAIN, Rcode::NOERROR),
        (9, Rcode::NXDOMAIN, Rcode::NXDOMAIN),
        (8, Rcode::NOERROR, Rcode::NOERROR),
        (9, Rcode::NOERROR, Rcode::NOERROR),
    ] {
        let next = ReversedChain {
            links,
            rcode: rcode.0,
        };
        let wire = stub_reply(&name("a.miek.nl."), next).await;
        let reply = Message::parse(&wire).unwrap();
        let case = format!("{links} {rcode:?}");
        assert_eq!(reply.rcode(), expected, "{case}");
        let owners: Vec<_> = nsec_records(&reply).into_iter().map(|n| n.0).collect();
        if links == 8 {
            assert_eq!(owners, [name("h8.miek.nl.")], "{case}");
        } else {
            assert_eq!(owners, [], "{case}");
        }
        let signed = |rtype| reply.answers().filter(|rr| rr.rtype == rtype).count();
        assert_eq!(signed(Type::CNAME), links, "{case}");
        assert_eq!(signed(Type::RRSIG), links, "{case}");
    }
}

fn types(records: impl Iterator<Item = Type>) -> Vec<Type> {
    records.collect()
}

// RFC 4035 §2.2: a CNAME into a delegation is signed; the delegation NS and glue never are.
// RFC 4035 §3.1.4: the delegation is proven by its signed DS, or by an NSEC without DS.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn cname_into_a_delegation_signs_the_cname_and_proves_the_cut() {
    for (qname, cut, proof) in [
        ("into.miek.nl.", "sub.miek.nl.", Type::NSEC),
        ("intosec.miek.nl.", "secure.miek.nl.", Type::DS),
    ] {
        let wire = signed_zone_query(&name(qname), Type::A).await;
        let reply = Message::parse(&wire).unwrap();
        assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR, "{qname}");
        assert_eq!(
            types(reply.answers().map(|rr| rr.rtype)),
            [Type::CNAME, Type::RRSIG],
            "{qname}"
        );
        assert_eq!(
            types(reply.authorities().map(|rr| rr.rtype)),
            [Type::NS, proof, Type::RRSIG],
            "{qname}"
        );
        assert!(
            reply.authorities().all(|rr| rr.name.to_name() == name(cut)),
            "{qname}"
        );
        assert!(reply.additionals().all(|rr| rr.rtype != Type::RRSIG));
        verify_signatures(&reply.answers().collect::<Vec<_>>());
        verify_signatures(&reply.authorities().collect::<Vec<_>>());
    }
}

/// A CNAME from the QNAME to `x.` below `cut`, the NS of `cut`, its DS when `ds` is set, and glue.
struct AliasReferral {
    cut: &'static str,
    ds: bool,
}

impl Next for AliasReferral {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let cut = name(self.cut);
        let target = name(&format!("x.{}", self.cut));
        let server = name(&format!("ns.{}", self.cut));
        let mut b = MessageBuilder::new(cx.response, 1232, cx.query.id(), 0x8400).unwrap();
        b.question(q.name, q.qtype, q.qclass).unwrap();
        b.record_with(Section::Answer, q.name, Type::CNAME, Class::IN, 60, |w| {
            w.write_name(target.as_name_ref())
        })
        .unwrap();
        b.record_with(
            Section::Authority,
            cut.as_name_ref(),
            Type::NS,
            Class::IN,
            60,
            |w| w.write_name(server.as_name_ref()),
        )
        .unwrap();
        if self.ds {
            let mut ds = vec![0x30, 0x39, 13, 2];
            ds.extend_from_slice(&[7; 32]);
            b.record(
                Section::Authority,
                cut.as_name_ref(),
                Type::DS,
                Class::IN,
                60,
                &ds,
            )
            .unwrap();
        }
        b.record(
            Section::Additional,
            server.as_name_ref(),
            Type::A,
            Class::IN,
            60,
            &[192, 0, 2, 3],
        )
        .unwrap();
        let _ = b.finish();
        Outcome::Response
    }
}

// RFC 4035 §§2.2, 2.4: only the parent Zone signs DS or the delegation NSEC. When this server does
// not sign the parent, the Referral has no proof.
#[tokio::test]
async fn a_referral_after_a_cname_is_proven_only_by_a_signed_parent() {
    for ds in [false, true] {
        let next = AliasReferral {
            cut: "child.example.net.",
            ds,
        };
        let wire = stub_reply(&name("www.miek.nl."), next).await;
        let reply = Message::parse(&wire).unwrap();
        assert_eq!(
            types(reply.answers().map(|rr| rr.rtype)),
            [Type::CNAME, Type::RRSIG]
        );
        let mut expected = vec![Type::NS];
        expected.extend(ds.then_some(Type::DS));
        assert_eq!(types(reply.authorities().map(|rr| rr.rtype)), expected);
        assert_eq!(types(reply.additionals().map(|rr| rr.rtype)), [Type::A]);
        verify_signatures(&reply.answers().collect::<Vec<_>>());
    }
}

// RFC 4035 §2.4: the parent signs the DS, also when this server signs the child Zone too.
#[tokio::test]
async fn a_ds_after_a_cname_is_signed_by_the_parent_zone() {
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dnssec");
    let text = format!(
        "miek.nl {{\n dnssec miek.nl sub.miek.nl {{\n key file {fixtures}/Kmiek.nl.+013+59725 {fixtures}/Ksub.miek.nl.+013+59725\n }}\n}}"
    );
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain = name("miek.nl.");
    let query = do_query(&name("www.miek.nl."), Type::A, Class::IN);
    let mut response = Vec::with_capacity(1232);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(&query).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 1232,
    };
    let next = AliasReferral {
        cut: "sub.miek.nl.",
        ds: true,
    };
    let dnssec = chain[0].config.dnssec.as_ref().unwrap();
    assert_eq!(dnssec.serve(&mut cx, next).await, Outcome::Response);
    let reply = Message::parse(&response).unwrap();
    let signers: Vec<_> = reply
        .authorities()
        .filter_map(|rr| match rr.data().unwrap() {
            pharos_proto::Rdata::Rrsig { signer, .. } => Some(signer.to_name()),
            _ => None,
        })
        .collect();
    assert_eq!(signers, [name("miek.nl.")]);
}

// RFC 4035 §2.2: the apex NS after a CNAME is authoritative data, not a delegation. `file` sends it
// when it stops following a long chain.
#[tokio::test]
async fn cname_with_the_apex_ns_still_signs_it() {
    let next = AliasReferral {
        cut: "miek.nl.",
        ds: false,
    };
    let wire = stub_reply(&name("www.miek.nl."), next).await;
    let reply = Message::parse(&wire).unwrap();
    assert_eq!(
        types(reply.authorities().map(|rr| rr.rtype)),
        [Type::NS, Type::RRSIG]
    );
    verify_signatures(&reply.answers().collect::<Vec<_>>());
    verify_signatures(&reply.authorities().collect::<Vec<_>>());
}

// RFC 9824 §3.1; RFC 4035 §3.1.3: a compact NSEC is the whole denial. The stored NSEC records that
// say the name is absent are not sent with it, and no wildcard signature is left to need them.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn compact_denial_replaces_the_stored_wildcard_proofs() {
    let server = fixture_server("wildcard.zone", "");
    for (qname, qtype, terminal, chain, missing) in [
        ("x.wild.miek.nl.", Type::AAAA, "x.wild.miek.nl.", 0, false),
        ("alias.miek.nl.", Type::AAAA, "x.wild.miek.nl.", 1, false),
        ("a.w.miek.nl.", Type::AAAA, "x.wild.miek.nl.", 1, false),
        ("nothere.miek.nl.", Type::A, "nothere.miek.nl.", 0, true),
        ("gone.miek.nl.", Type::A, "nothere.miek.nl.", 1, true),
    ] {
        let wire = ask(&server, &do_query(&name(qname), qtype, Class::IN)).await;
        let reply = Message::parse(&wire).unwrap();
        assert_eq!(reply.rcode(), pharos_proto::Rcode::NOERROR, "{qname}");
        // A Self Lookup brings signatures that are signed again, so only the data is counted.
        let data = reply.authorities().filter(|rr| rr.rtype != Type::RRSIG);
        assert_eq!(
            types(data.map(|rr| rr.rtype)),
            [Type::SOA, Type::NSEC],
            "{qname}"
        );
        let [(owner, _, bitmap, ..)] = &nsec_records(&reply)[..] else {
            panic!("{qname}: expected one NSEC")
        };
        assert_eq!(*owner, name(terminal), "{qname}");
        assert_eq!(bitmap[..] == NXNAME_BITMAP, missing, "{qname}");
        let data = reply.answers().filter(|rr| rr.rtype != Type::RRSIG);
        assert_eq!(
            types(data.map(|rr| rr.rtype)),
            vec![Type::CNAME; chain],
            "{qname}"
        );
        if chain > 0 {
            verify_signatures(&reply.answers().collect::<Vec<_>>());
        }
        verify_signatures(&reply.authorities().collect::<Vec<_>>());
    }
}

// RFC 4035 §2.4: the parent Zone signs a DS RRset and the NSEC that denies one at the cut, also when
// this server signs the child Zone too.
#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn ds_and_its_denial_are_signed_by_the_parent_zone() {
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dnssec");
    let text = format!(
        "miek.nl:0 {{\n dnssec miek.nl sub.miek.nl secure.miek.nl {{\n key file {fixtures}/Kmiek.nl.+013+59725 {fixtures}/Ksub.miek.nl.+013+59725 {fixtures}/Ksecure.miek.nl.+013+59725\n }}\n file {fixtures}/denial.zone\n}}"
    );
    let blocks = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let (mut listeners, _) = pharos_plugins::servers(blocks).unwrap();
    let server = listeners.drain().next().unwrap().1;
    // (QNAME, section with the signed records, the type it must cover)
    for (qname, section, covered) in [
        ("secure.miek.nl.", Section::Answer, Type::DS),
        ("sub.miek.nl.", Section::Authority, Type::NSEC),
    ] {
        let wire = ask(&server, &do_query(&name(qname), Type::DS, Class::IN)).await;
        let reply = Message::parse(&wire).unwrap();
        let records: Vec<_> = if section == Section::Answer {
            reply.answers().collect()
        } else {
            reply.authorities().collect()
        };
        let signers: Vec<_> = records
            .iter()
            .filter_map(|rr| match rr.data().unwrap() {
                pharos_proto::Rdata::Rrsig {
                    type_covered,
                    signer,
                    ..
                } if type_covered == covered => Some(signer.to_name()),
                _ => None,
            })
            .collect();
        assert_eq!(signers, [name("miek.nl.")], "{qname}");
        if covered == Type::NSEC {
            // RFC 4035 §2.3: the parent's NSEC at a delegation asserts NS and no SOA.
            let [(owner, _, bitmap, ..)] = &nsec_records(&reply)[..] else {
                panic!("{qname}: expected one NSEC")
            };
            assert_eq!(*owner, name(qname));
            assert_eq!(bitmap[2] & 0x22, 0x20, "{bitmap:?}");
        }
    }
}
