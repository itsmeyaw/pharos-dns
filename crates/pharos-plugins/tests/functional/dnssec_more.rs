#![cfg(feature = "plugin-dnssec")]

use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives, dnssec::Dnssec};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Rcode, Rdata, Section, Type};
use pharos_server::{Context, Metadata, Next, Outcome, Plugin, Protocol, Transport};

const KEY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
);
const OTHER_KEY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/dnssec/miek-ed25519-ksk"
);

fn plugin(zones: &str, keys: &str) -> Dnssec {
    let text = format!("miek.nl {{\n dnssec {zones} {{\n key file {keys}\n }}\n}}");
    let mut chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    chain[0].config.dnssec.take().unwrap()
}

fn plugin_without_key() -> Dnssec {
    let mut chain = configure::<Chain>(
        &parse("Corefile", "miek.nl {\n dnssec\n}").unwrap(),
        directives(),
    )
    .unwrap();
    chain[0].config.dnssec.take().unwrap()
}

// RFC 6891 §6.1.4: The DO bit is carried in the OPT flags.
fn query(name: &str, qtype: Type, id: u16, opt: Option<bool>) -> Vec<u8> {
    let name: Name = name.parse().unwrap();
    let mut wire = Vec::with_capacity(4096);
    let mut builder = MessageBuilder::new(&mut wire, 4096, id, 0x100).unwrap();
    builder
        .question(NameRef::parse(name.as_wire(), 0).unwrap(), qtype, Class::IN)
        .unwrap();
    if let Some(do_bit) = opt {
        builder
            .record(
                Section::Additional,
                NameRef::parse(&[0], 0).unwrap(),
                Type::OPT,
                Class(4096),
                if do_bit { 0x8000 } else { 0 },
                &[],
            )
            .unwrap();
    }
    let _ = builder.finish();
    wire
}

#[derive(Clone, Copy)]
enum Reply {
    Negative { nxdomain: bool, extra: bool },
    NegativeNoSoa,
    Positive(Type),
    MixedCase,
    MixedTtl,
    CrossSectionTtl,
    OutOfZoneTtl,
    ReferralTtl,
    ExistingSignatures,
    Large,
    Priority,
    AdditionalLarge,
    AdditionalExistingSignatures { large_second: bool },
    AdditionalSignatureLarge,
    DnameWithRealCname,
    AdditionalDataLarge,
}

impl Next for Reply {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let flags = match self {
            Self::Negative { nxdomain: true, .. } => 0x8403,
            Self::NegativeNoSoa => 0x8403,
            Self::ReferralTtl => 0x8000,
            _ => 0x8400,
        };
        let response_limit = if matches!(
            self,
            Self::AdditionalDataLarge | Self::AdditionalExistingSignatures { .. }
        ) {
            65535
        } else {
            cx.max_response_size
        };
        let mut b = MessageBuilder::new(cx.response, response_limit, cx.query.id(), flags).unwrap();
        b.question(q.name, q.qtype, q.qclass).unwrap();
        match self {
            Self::Negative { extra, .. } => {
                let apex = NameRef::parse(cx.domain.as_wire(), 0).unwrap();
                b.record(
                    Section::Authority,
                    apex,
                    Type::SOA,
                    Class::IN,
                    1800,
                    &[
                        0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5,
                    ],
                )
                .unwrap();
                if extra {
                    b.record(Section::Authority, apex, Type::NS, Class::IN, 1800, &[0])
                        .unwrap();
                }
            }
            Self::NegativeNoSoa => {}
            Self::Positive(rtype) => {
                let ds = [
                    0, 1, 13, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ];
                let data: &[u8] = match rtype {
                    Type::DS => &ds,
                    Type::TXT => b"\x08response",
                    Type::DNSKEY => &[1, 1, 3, 13, 1, 2, 3, 4],
                    _ => &[127, 0, 0, 1],
                };
                b.record(Section::Answer, q.name, rtype, Class::IN, 1800, data)
                    .unwrap();
                if rtype == Type::DS {
                    b.record(
                        Section::Authority,
                        NameRef::parse(cx.domain.as_wire(), 0).unwrap(),
                        Type::NS,
                        Class::IN,
                        1800,
                        &[0],
                    )
                    .unwrap();
                }
            }
            Self::MixedCase => {
                let other: Name = "wWw.MiEk.nL.".parse().unwrap();
                for (name, data) in [
                    (q.name, [192, 0, 2, 1]),
                    (NameRef::parse(other.as_wire(), 0).unwrap(), [192, 0, 2, 2]),
                ] {
                    b.record(Section::Answer, name, Type::A, Class::IN, 1800, &data)
                        .unwrap();
                }
            }
            Self::MixedTtl => {
                let other: Name = "wWw.MiEk.nL.".parse().unwrap();
                for (name, ttl, data) in [
                    (q.name, 240, [192, 0, 2, 1]),
                    (
                        NameRef::parse(other.as_wire(), 0).unwrap(),
                        60,
                        [192, 0, 2, 2],
                    ),
                    (q.name, 3600, [192, 0, 2, 3]),
                ] {
                    b.record(Section::Answer, name, Type::A, Class::IN, ttl, &data)
                        .unwrap();
                }
                b.record(
                    Section::Answer,
                    q.name,
                    Type::TXT,
                    Class::IN,
                    480,
                    b"\x04test",
                )
                .unwrap();
            }
            Self::CrossSectionTtl => {
                for (section, ttl, last) in [
                    (Section::Answer, 300, 1),
                    (Section::Authority, 60, 2),
                    (Section::Additional, 30, 3),
                ] {
                    b.record(section, q.name, Type::A, Class::IN, ttl, &[192, 0, 2, last])
                        .unwrap();
                }
            }
            Self::OutOfZoneTtl => {
                let other: Name = "outside.example.".parse().unwrap();
                let other = NameRef::parse(other.as_wire(), 0).unwrap();
                for section in [Section::Answer, Section::Authority, Section::Additional] {
                    for (name, ttl, last) in [
                        (q.name, 240, 1),
                        (q.name, 60, 2),
                        (other, 300, 3),
                        (other, 30, 4),
                    ] {
                        b.record(section, name, Type::A, Class::IN, ttl, &[192, 0, 2, last])
                            .unwrap();
                    }
                    for ttl in [300, 30] {
                        let sig = Rdata::Rrsig {
                            type_covered: Type::A,
                            algorithm: 13,
                            labels: 2,
                            original_ttl: ttl,
                            expiration: 0,
                            inception: 0,
                            key_tag: 1,
                            signer: other,
                            signature: &[1],
                        };
                        b.record_with(section, other, Type::RRSIG, Class::IN, ttl, |writer| {
                            sig.write(writer)
                        })
                        .unwrap();
                    }
                }
            }
            Self::ReferralTtl => {
                // RFC 4509 §2.2: SHA-256 DS data must carry 32 digest octets.
                let mut sha256_ds = [0_u8; 36];
                sha256_ds[..4].copy_from_slice(&[0, 1, 13, 2]);
                sha256_ds[4] = 42;
                for ttl in [300, 30] {
                    b.record(Section::Authority, q.name, Type::NS, Class::IN, ttl, &[0])
                        .unwrap();
                    b.record(
                        Section::Authority,
                        q.name,
                        Type::DS,
                        Class::IN,
                        ttl,
                        &sha256_ds,
                    )
                    .unwrap();
                }
            }
            Self::ExistingSignatures => {
                b.record(
                    Section::Answer,
                    q.name,
                    Type::A,
                    Class::IN,
                    120,
                    &[192, 0, 2, 1],
                )
                .unwrap();
                b.record(
                    Section::Answer,
                    q.name,
                    Type::TXT,
                    Class::IN,
                    300,
                    b"\x04test",
                )
                .unwrap();
                let signer = NameRef::parse(cx.domain.as_wire(), 0).unwrap();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as u32;
                for (covered, ttl) in [(Type::A, 300), (Type::A, 30), (Type::TXT, 300)] {
                    let sig = Rdata::Rrsig {
                        type_covered: covered,
                        algorithm: 13,
                        labels: 3,
                        original_ttl: ttl,
                        expiration: now.wrapping_add(86400),
                        inception: now.wrapping_sub(3600),
                        key_tag: 59725,
                        signer,
                        signature: &[1],
                    };
                    b.record_with(
                        Section::Answer,
                        q.name,
                        Type::RRSIG,
                        Class::IN,
                        ttl,
                        |writer| sig.write(writer),
                    )
                    .unwrap();
                }
            }
            Self::Large => {
                for i in 0..27 {
                    assert!(
                        b.record(
                            Section::Answer,
                            q.name,
                            Type::A,
                            Class::IN,
                            1800,
                            &[192, 0, 2, i]
                        )
                        .unwrap()
                    );
                }
            }
            Self::Priority => {
                b.record(
                    Section::Answer,
                    q.name,
                    Type::A,
                    Class::IN,
                    1800,
                    &[192, 0, 2, 1],
                )
                .unwrap();
                for i in 0..20 {
                    let owner: Name = format!("n{i}.miek.nl.").parse().unwrap();
                    if !b
                        .record(
                            Section::Answer,
                            NameRef::parse(owner.as_wire(), 0).unwrap(),
                            Type::TXT,
                            Class::IN,
                            1800,
                            b"\x01x",
                        )
                        .unwrap()
                    {
                        break;
                    }
                }
            }
            Self::AdditionalLarge => {
                b.record(
                    Section::Answer,
                    q.name,
                    Type::A,
                    Class::IN,
                    1800,
                    &[192, 0, 2, 1],
                )
                .unwrap();
                for i in 0..20 {
                    assert!(
                        b.record(
                            Section::Additional,
                            q.name,
                            Type::A,
                            Class::IN,
                            1800,
                            &[192, 0, 2, i],
                        )
                        .unwrap()
                    );
                }
            }
            Self::AdditionalExistingSignatures { large_second } => {
                b.record(
                    Section::Answer,
                    q.name,
                    Type::A,
                    Class::IN,
                    1800,
                    &[192, 0, 2, 1],
                )
                .unwrap();
                for i in 0..20 {
                    b.record(
                        Section::Additional,
                        q.name,
                        Type::A,
                        Class::IN,
                        1800,
                        &[192, 0, 2, i],
                    )
                    .unwrap();
                }
                let signer = NameRef::parse(cx.domain.as_wire(), 0).unwrap();
                let large_signature = [2u8; 128];
                for i in 0..if large_second { 2 } else { 1 } {
                    let signature = if i == 0 { &[1u8][..] } else { &large_signature };
                    let sig = Rdata::Rrsig {
                        type_covered: Type::A,
                        algorithm: 13,
                        labels: 3,
                        original_ttl: 1800,
                        expiration: 4_000_000_000,
                        inception: 1_000_000_000,
                        key_tag: 59725,
                        signer,
                        signature,
                    };
                    b.record_with(
                        Section::Additional,
                        q.name,
                        Type::RRSIG,
                        Class::IN,
                        1800,
                        |writer| sig.write(writer),
                    )
                    .unwrap();
                }
            }
            Self::AdditionalSignatureLarge => {
                b.record(
                    Section::Answer,
                    q.name,
                    Type::A,
                    Class::IN,
                    1800,
                    &[192, 0, 2, 1],
                )
                .unwrap();
                for i in 0..16 {
                    b.record(
                        Section::Additional,
                        q.name,
                        Type::A,
                        Class::IN,
                        1800,
                        &[192, 0, 2, i],
                    )
                    .unwrap();
                }
            }
            Self::DnameWithRealCname => {
                let dname: Name = "dname.miek.nl.".parse().unwrap();
                let target: Name = "a.target.miek.nl.".parse().unwrap();
                let canonical: Name = "www.miek.nl.".parse().unwrap();
                b.record(
                    Section::Answer,
                    NameRef::parse(dname.as_wire(), 0).unwrap(),
                    Type::DNAME,
                    Class::IN,
                    1800,
                    target.as_wire(),
                )
                .unwrap();
                b.record(
                    Section::Answer,
                    q.name,
                    Type::CNAME,
                    Class::IN,
                    1800,
                    target.as_wire(),
                )
                .unwrap();
                b.record(
                    Section::Answer,
                    NameRef::parse(target.as_wire(), 0).unwrap(),
                    Type::CNAME,
                    Class::IN,
                    1800,
                    canonical.as_wire(),
                )
                .unwrap();
                b.record(
                    Section::Answer,
                    NameRef::parse(canonical.as_wire(), 0).unwrap(),
                    Type::A,
                    Class::IN,
                    1800,
                    &[192, 0, 2, 1],
                )
                .unwrap();
            }
            Self::AdditionalDataLarge => {
                b.record(
                    Section::Answer,
                    q.name,
                    Type::A,
                    Class::IN,
                    1800,
                    &[192, 0, 2, 1],
                )
                .unwrap();
                for i in 0..40 {
                    b.record(
                        Section::Additional,
                        q.name,
                        Type::A,
                        Class::IN,
                        1800,
                        &[192, 0, 2, i],
                    )
                    .unwrap();
                }
            }
        }
        let _ = b.finish();
        Outcome::Response
    }
}

// RFC 4035 §3.1.1: Answer-section RRSIGs have higher inclusion priority than other Answer RRsets.
#[tokio::test]
async fn answer_rrsig_precedes_later_answer_rrsets() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(&dnssec, &q, Reply::Priority, Protocol::Udp, 512, 512).await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    let records: Vec<_> = msg.answers().collect();
    let signature = records
        .iter()
        .position(|rr| {
            matches!(
                rr.data(),
                Ok(Rdata::Rrsig {
                    type_covered: Type::A,
                    ..
                })
            )
        })
        .unwrap();
    let later_rrset = records.iter().position(|rr| rr.rtype == Type::TXT).unwrap();
    assert!(signature < later_rrset);
}

// RFC 6672 §5.3.1: A DNAME-synthesized CNAME is unsigned, while a real CNAME RRset may be signed.
#[tokio::test]
async fn dname_suppresses_only_the_synthesized_cname_signature() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("a.dname.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(
        &dnssec,
        &q,
        Reply::DnameWithRealCname,
        Protocol::Udp,
        4096,
        4096,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    let mut covered = covered(msg.answers());
    covered.sort();
    assert_eq!(covered, [Type::A, Type::CNAME, Type::DNAME]);
    let signatures: Vec<_> = msg
        .answers()
        .filter_map(|rr| match rr.data().unwrap() {
            Rdata::Rrsig {
                type_covered: Type::CNAME,
                ..
            } => Some(rr.name.to_name().to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(signatures, ["a.target.miek.nl."]);
}

// RFC 4035 §3.1.1: Place Authority RRSIGs with their RRsets and prioritize their inclusion.
#[tokio::test]
async fn authority_rrsig_precedes_later_authority_rrsets() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("missing.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(
        &dnssec,
        &q,
        Reply::Negative {
            nxdomain: false,
            extra: true,
        },
        Protocol::Udp,
        4096,
        4096,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    let records: Vec<_> = msg.authorities().collect();
    let soa_signature = records
        .iter()
        .position(|rr| {
            matches!(
                rr.data(),
                Ok(Rdata::Rrsig {
                    type_covered: Type::SOA,
                    ..
                })
            )
        })
        .unwrap();
    let ns = records.iter().position(|rr| rr.rtype == Type::NS).unwrap();
    assert!(soa_signature < ns);
}

#[tokio::test]
async fn signed_negative_without_soa_fails_closed() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("missing.miek.nl.", Type::A, 1, Some(true));
    let (outcome, _) = serve(&dnssec, &q, Reply::NegativeNoSoa, Protocol::Udp, 4096, 4096).await;
    assert_eq!(outcome, Outcome::Error(pharos_server::Error::Internal));
}

// RFC 9824 §3.5: An explicit QTYPE NXNAME query requires FORMERR.
#[tokio::test]
async fn nxname_formerr_applies_with_or_without_do_and_keys() {
    let keyed = plugin("miek.nl", KEY);
    let unkeyed = plugin_without_key();
    for dnssec in [&keyed, &unkeyed] {
        for do_bit in [None, Some(false), Some(true)] {
            let q = query("www.miek.nl.", Type::NXNAME, 1, do_bit);
            let (outcome, wire) =
                serve(dnssec, &q, Reply::NegativeNoSoa, Protocol::Udp, 4096, 4096).await;
            assert_eq!(outcome, Outcome::Response);
            assert_eq!(Message::parse(&wire).unwrap().rcode(), Rcode::FORMERR);
        }
    }
}

#[tokio::test]
async fn nxname_formerr_applies_outside_configured_zones() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("outside.example.", Type::NXNAME, 1, None);
    let (outcome, wire) = serve(&dnssec, &q, Reply::NegativeNoSoa, Protocol::Udp, 4096, 4096).await;
    assert_eq!(outcome, Outcome::Response);
    assert_eq!(Message::parse(&wire).unwrap().rcode(), Rcode::FORMERR);
}

// RFC 9619 §4: A QUERY with QDCOUNT greater than one requires FORMERR.
#[tokio::test]
async fn nxname_in_later_question_gets_formerr() {
    let dnssec = plugin("miek.nl", KEY);
    let first: Name = "www.miek.nl.".parse().unwrap();
    let second: Name = "outside.example.".parse().unwrap();
    let mut query_wire = Vec::with_capacity(512);
    let mut query_builder = MessageBuilder::new(&mut query_wire, 512, 1, 0x0100).unwrap();
    query_builder
        .question(
            NameRef::parse(first.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    query_builder
        .question(
            NameRef::parse(second.as_wire(), 0).unwrap(),
            Type::NXNAME,
            Class::IN,
        )
        .unwrap();
    let _ = query_builder.finish();
    let (outcome, response) = serve(
        &dnssec,
        &query_wire,
        Reply::NegativeNoSoa,
        Protocol::Udp,
        4096,
        4096,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.rcode(), Rcode::FORMERR);
    assert_eq!(message.questions().count(), 2);
}

// RFC 4035 §3.1.6: A security-aware authoritative server SHOULD clear CD in its response.
#[tokio::test]
async fn signed_responses_clear_cd() {
    let dnssec = plugin("miek.nl", KEY);
    for (name, qtype, reply) in [
        ("www.miek.nl.", Type::A, Reply::Positive(Type::A)),
        ("miek.nl.", Type::DNSKEY, Reply::Positive(Type::DNSKEY)),
    ] {
        let mut q = query(name, qtype, 1, Some(true));
        q[3] |= 0x10;
        let (outcome, wire) = serve(&dnssec, &q, reply, Protocol::Udp, 4096, 4096).await;
        assert_eq!(outcome, Outcome::Response);
        assert_eq!(Message::parse(&wire).unwrap().flags() & 0x10, 0);
    }
}

#[tokio::test]
async fn additional_rrsig_overflow_does_not_set_tc() {
    // RFC 4035 §3.1.1: Additional RRSIGs may be omitted without setting TC for their omission.
    let dnssec = plugin("miek.nl", KEY);
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(&dnssec, &q, Reply::AdditionalLarge, Protocol::Udp, 512, 512).await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    assert!(!msg.tc());
    assert_eq!(
        msg.additionals().filter(|rr| rr.rtype == Type::A).count(),
        20
    );
    assert!(!msg.additionals().any(|rr| rr.rtype == Type::RRSIG));
}

// RFC 4035 §3.1.1: Additional RRSIGs may be omitted without setting TC solely for their omission.
#[tokio::test]
async fn existing_additional_signatures_are_omitted_as_a_group() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    let (one_outcome, one_wire) = serve(
        &dnssec,
        &q,
        Reply::AdditionalExistingSignatures {
            large_second: false,
        },
        Protocol::Udp,
        512,
        512,
    )
    .await;
    assert_eq!(one_outcome, Outcome::Response);
    let one = Message::parse(&one_wire).unwrap();
    assert!(!one.tc());
    assert_eq!(
        one.additionals().filter(|rr| rr.rtype == Type::A).count(),
        20
    );
    assert!(one.additionals().any(|rr| rr.rtype == Type::RRSIG));

    let (two_outcome, two_wire) = serve(
        &dnssec,
        &q,
        Reply::AdditionalExistingSignatures { large_second: true },
        Protocol::Udp,
        512,
        512,
    )
    .await;
    assert_eq!(two_outcome, Outcome::Response);
    let two = Message::parse(&two_wire).unwrap();
    assert!(!two.tc());
    assert_eq!(
        two.additionals().filter(|rr| rr.rtype == Type::A).count(),
        20
    );
    assert!(!two.additionals().any(|rr| rr.rtype == Type::RRSIG));
}

// RFC 2181 §9: Omit an Additional RRset whole and leave TC clear when optional data does not fit.
#[tokio::test]
async fn additional_data_overflow_does_not_set_tc() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(
        &dnssec,
        &q,
        Reply::AdditionalDataLarge,
        Protocol::Udp,
        512,
        512,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    assert!(!msg.tc());
    assert!(msg.answers().any(|rr| rr.rtype == Type::RRSIG));
    let additional = msg.additionals().filter(|rr| rr.rtype == Type::A).count();
    assert_eq!(additional, 0);
}

// RFC 4035 §3.1.1: Additional RRSIGs may be omitted without setting TC solely for their omission.
#[tokio::test]
async fn additional_signature_rrset_is_omitted_whole_without_tc() {
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    let single_key = plugin("miek.nl", KEY);
    let (outcome, wire) = serve(
        &single_key,
        &q,
        Reply::AdditionalSignatureLarge,
        Protocol::Udp,
        512,
        512,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    assert!(!msg.tc());
    assert_eq!(
        msg.additionals().filter(|rr| rr.rtype == Type::A).count(),
        16
    );
    assert_eq!(
        msg.additionals()
            .filter(|rr| rr.rtype == Type::RRSIG)
            .count(),
        1
    );

    let text = format!("miek.nl {{\n dnssec {{\n key file {KEY}\n key file {OTHER_KEY}\n }}\n}}");
    let mut chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let two_keys = chain[0].config.dnssec.take().unwrap();
    let (outcome, wire) = serve(
        &two_keys,
        &q,
        Reply::AdditionalSignatureLarge,
        Protocol::Udp,
        512,
        512,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    assert!(!msg.tc());
    assert_eq!(
        msg.additionals().filter(|rr| rr.rtype == Type::A).count(),
        16
    );
    assert_eq!(
        msg.additionals()
            .filter(|rr| rr.rtype == Type::RRSIG)
            .count(),
        0
    );
}

async fn serve(
    plugin: &Dnssec,
    wire: &[u8],
    reply: Reply,
    protocol: Protocol,
    limit: usize,
    capacity: usize,
) -> (Outcome, Vec<u8>) {
    let domain: Name = "miek.nl.".parse().unwrap();
    let mut response = Vec::with_capacity(capacity);
    let mut slots = [];
    let mut cx = Context {
        query: Message::parse(wire).unwrap(),
        client: "127.0.0.1:1".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: limit,
    };
    let outcome = plugin.serve(&mut cx, reply).await;
    (outcome, response)
}

fn covered<'a>(records: impl Iterator<Item = pharos_proto::Record<'a>>) -> Vec<Type> {
    records
        .filter_map(|rr| match rr.data().unwrap() {
            Rdata::Rrsig { type_covered, .. } => Some(type_covered),
            _ => None,
        })
        .collect()
}

// RFC 2181 §5.2: normalize the signed RRset without changing out-of-Zone TTLs.
#[tokio::test]
async fn signed_response_preserves_out_of_zone_rrset_ttls() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    let other: Name = "outside.example.".parse().unwrap();
    let other = NameRef::parse(other.as_wire(), 0).unwrap();
    // Repeat to check that a cache hit preserves the TTLs.
    for _ in 0..2 {
        let (outcome, wire) =
            serve(&dnssec, &q, Reply::OutOfZoneTtl, Protocol::Udp, 4096, 4096).await;
        assert_eq!(outcome, Outcome::Response);
        let msg = Message::parse(&wire).unwrap();
        for records in [msg.answers(), msg.authorities(), msg.additionals()] {
            let records: Vec<_> = records.collect();
            assert_eq!(
                records
                    .iter()
                    .filter(|rr| rr.rtype == Type::A)
                    .map(|rr| rr.ttl.to_be_bytes())
                    .collect::<Vec<_>>(),
                [
                    60u32.to_be_bytes(),
                    60u32.to_be_bytes(),
                    300u32.to_be_bytes(),
                    30u32.to_be_bytes()
                ]
            );
            assert_eq!(
                records
                    .iter()
                    .filter(|rr| rr.rtype == Type::RRSIG && rr.name == other)
                    .map(|rr| rr.ttl.to_be_bytes())
                    .collect::<Vec<_>>(),
                [300u32.to_be_bytes(), 30u32.to_be_bytes()]
            );
            assert_eq!(
                records.iter().filter(|rr| rr.rtype == Type::RRSIG).count(),
                3
            );
        }
    }
}

// RFC 2181 §5.2: a keyless Plugin leaves unsigned RRsets unchanged.
#[tokio::test]
async fn keyless_response_preserves_unsigned_rrset_ttls() {
    let mut chain = configure::<Chain>(
        &parse("Corefile", "miek.nl {\n dnssec miek.nl\n}").unwrap(),
        directives(),
    )
    .unwrap();
    let dnssec = chain[0].config.dnssec.take().unwrap();
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(&dnssec, &q, Reply::MixedTtl, Protocol::Udp, 4096, 4096).await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    assert_eq!(
        msg.answers()
            .filter(|rr| rr.rtype == Type::A)
            .map(|rr| rr.ttl)
            .collect::<Vec<_>>(),
        [240, 60, 3600]
    );
    assert!(msg.answers().all(|rr| rr.rtype != Type::RRSIG));
}

// RFC 4035 §2.2: NS RRsets at delegation points and glue MUST NOT be signed.
#[tokio::test]
async fn referral_preserves_unsigned_ns_ttls() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("child.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(&dnssec, &q, Reply::ReferralTtl, Protocol::Udp, 4096, 4096).await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    let records: Vec<_> = msg.authorities().collect();
    assert_eq!(
        records
            .iter()
            .filter(|rr| rr.rtype == Type::NS)
            .map(|rr| rr.ttl)
            .collect::<Vec<_>>(),
        [300, 30]
    );
    assert_eq!(
        records
            .iter()
            .filter(|rr| rr.rtype == Type::DS)
            .map(|rr| rr.ttl)
            .collect::<Vec<_>>(),
        [30, 30]
    );
    assert_eq!(covered(msg.authorities()), [Type::DS]);
}

// RFC 2181 §5.2: inconsistent TTLs in an RRset are reduced to the lowest value.
// RFC 4034 §3.1.8: The signature covers the RRSIG prefix and canonical covered RRset.
// RFC 4034 §3.1.4: RRSIG Original TTL records the covered RRset's authoritative TTL.
#[tokio::test]
async fn signed_rrsets_use_the_lowest_ttl_for_records_and_signatures() {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use pharos_dnssec::canonical::{CanonicalRecord, signed_data};

    let dnssec = plugin("miek.nl", KEY);
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(&dnssec, &q, Reply::MixedTtl, Protocol::Udp, 4096, 4096).await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    let records: Vec<_> = msg.answers().collect();
    assert_eq!(
        records
            .iter()
            .filter(|rr| rr.rtype == Type::A)
            .map(|rr| rr.ttl)
            .collect::<Vec<_>>(),
        [60, 60, 60]
    );
    assert_eq!(
        records.iter().find(|rr| rr.rtype == Type::TXT).unwrap().ttl,
        480
    );
    let key = pharos_dnssec::keys::parse_dnskey(include_str!(
        "../fixtures/dnssec/Kmiek.nl.+013+59725.key"
    ))
    .unwrap();
    let mut point = vec![4];
    point.extend_from_slice(&key.public_key);
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point);
    let mut checked = 0;
    for rr in records.iter().filter(|rr| rr.rtype == Type::RRSIG) {
        let sig = rr.data().unwrap();
        let Rdata::Rrsig {
            type_covered,
            original_ttl,
            signature,
            ..
        } = sig
        else {
            unreachable!()
        };
        let expected = if type_covered == Type::A { 60 } else { 480 };
        assert_eq!((rr.ttl, original_ttl), (expected, expected));
        let set: Vec<_> = records
            .iter()
            .filter(|r| r.rtype == type_covered)
            .map(|r| CanonicalRecord {
                owner: r.name,
                class: r.class,
                data: r.data().unwrap(),
            })
            .collect();
        verifier
            .verify(&signed_data(&sig, &set).unwrap(), signature)
            .unwrap();
        checked += 1;
    }
    assert_eq!(checked, 2);
}

// RFC 2181 §5.2: one RRset has one TTL across the entire Response.
#[tokio::test]
async fn rrset_ttl_is_normalized_across_response_sections() {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use pharos_dnssec::canonical::{CanonicalRecord, signed_data};

    let dnssec = plugin("miek.nl", KEY);
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(
        &dnssec,
        &q,
        Reply::CrossSectionTtl,
        Protocol::Udp,
        4096,
        4096,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    let key = pharos_dnssec::keys::parse_dnskey(include_str!(
        "../fixtures/dnssec/Kmiek.nl.+013+59725.key"
    ))
    .unwrap();
    let mut point = vec![4];
    point.extend_from_slice(&key.public_key);
    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point);
    for (section, records) in [
        (Section::Answer, msg.answers()),
        (Section::Authority, msg.authorities()),
        (Section::Additional, msg.additionals()),
    ] {
        let records: Vec<_> = records.collect();
        let rr = records.iter().find(|rr| rr.rtype == Type::A).unwrap();
        assert_eq!(rr.ttl, 30);
        let Some(sig) = records.iter().find(|rr| rr.rtype == Type::RRSIG) else {
            assert_eq!(section, Section::Additional);
            continue;
        };
        assert_eq!(sig.ttl, 30);
        let data = sig.data().unwrap();
        let Rdata::Rrsig {
            original_ttl,
            signature,
            ..
        } = data
        else {
            unreachable!()
        };
        assert_eq!(original_ttl, 30);
        let rrset = [CanonicalRecord {
            owner: rr.name,
            class: rr.class,
            data: rr.data().unwrap(),
        }];
        verifier
            .verify(&signed_data(&data, &rrset).unwrap(), signature)
            .unwrap();
    }
}

// RFC 4034 §3: RRSIGs covering different RRsets can have different TTLs.
#[tokio::test]
async fn existing_rrsig_ttls_are_grouped_by_covered_type() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(
        &dnssec,
        &q,
        Reply::ExistingSignatures,
        Protocol::Udp,
        4096,
        4096,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    let mut existing = Vec::new();
    for rr in msg.answers().filter(|rr| rr.rtype == Type::RRSIG) {
        if let Rdata::Rrsig {
            type_covered,
            original_ttl,
            signature: [1],
            ..
        } = rr.data().unwrap()
        {
            existing.push((type_covered, rr.ttl, original_ttl));
        }
    }
    assert_eq!(
        existing,
        [(Type::A, 30, 300), (Type::A, 30, 30), (Type::TXT, 300, 300)]
    );
    assert_eq!(
        msg.answers().find(|rr| rr.rtype == Type::A).unwrap().ttl,
        30
    );
    assert!(msg.answers().any(|rr| {
        rr.rtype == Type::RRSIG && rr.ttl == 30 && matches!(
            rr.data().unwrap(),
            Rdata::Rrsig { type_covered: Type::A, original_ttl: 30, signature, .. } if signature.len() > 1
        )
    }));
}

// RFC 2181 §5.2: DNSKEYs at the same Apex share their lowest TTL, even without DO.
// RFC 4035 §3.1: Treat explicit DNSKEY queries as ordinary RRset queries when DO is clear.
#[tokio::test]
async fn apex_dnskeys_use_the_lowest_ttl_with_and_without_do() {
    let long_key = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/dnssec/miek-ttl7200"
    );
    let dnssec = plugin("miek.nl", &format!("{long_key} {OTHER_KEY}"));
    for opt in [Some(false), Some(true)] {
        let q = query("miek.nl.", Type::DNSKEY, 1, opt);
        let (outcome, wire) = serve(
            &dnssec,
            &q,
            Reply::Positive(Type::A),
            Protocol::Udp,
            4096,
            4096,
        )
        .await;
        assert_eq!(outcome, Outcome::Response);
        let msg = Message::parse(&wire).unwrap();
        let records: Vec<_> = msg.answers().collect();
        assert_eq!(
            records
                .iter()
                .filter(|rr| rr.rtype == Type::DNSKEY)
                .map(|rr| rr.ttl)
                .collect::<Vec<_>>(),
            [3600, 3600]
        );
        for rr in records.iter().filter(|rr| rr.rtype == Type::RRSIG) {
            assert_eq!(rr.ttl, 3600);
            assert!(matches!(
                rr.data().unwrap(),
                Rdata::Rrsig {
                    original_ttl: 3600,
                    ..
                }
            ));
        }
    }
}

// CoreDNS v1.15.0 plugin/dnssec/handler.go: requests without DO bypass signing.
// RFC 3225 §3: DNSSEC records are omitted when DO is clear unless explicitly queried.
#[tokio::test]
async fn negative_without_do_passes_through_with_or_without_opt() {
    let dnssec = plugin("miek.nl", KEY);
    for nxdomain in [false, true] {
        for opt in [None, Some(false)] {
            let q = query("missing.miek.nl.", Type::A, 1, opt);
            let (outcome, wire) = serve(
                &dnssec,
                &q,
                Reply::Negative {
                    nxdomain,
                    extra: false,
                },
                Protocol::Udp,
                4096,
                4096,
            )
            .await;
            assert_eq!(outcome, Outcome::Response);
            let msg = Message::parse(&wire).unwrap();
            assert_eq!(
                msg.rcode(),
                if nxdomain {
                    Rcode::NXDOMAIN
                } else {
                    Rcode::NOERROR
                }
            );
            assert_eq!(
                msg.authorities().map(|rr| rr.rtype).collect::<Vec<_>>(),
                [Type::SOA]
            );
            assert_eq!(msg.answer_count(), 0);
        }
    }
}

// RFC 4035 §3.1.1: only an Apex DNSKEY query is intercepted.
#[tokio::test]
async fn non_apex_dnskey_and_out_of_zone_do_pass_through() {
    let dnssec = plugin("miek.nl", KEY);
    for (name, qtype) in [
        ("child.miek.nl.", Type::DNSKEY),
        ("www.example.org.", Type::A),
    ] {
        let q = query(name, qtype, 1, Some(true));
        let (outcome, wire) = serve(
            &dnssec,
            &q,
            Reply::Positive(qtype),
            Protocol::Udp,
            4096,
            4096,
        )
        .await;
        assert_eq!(outcome, Outcome::Response);
        let msg = Message::parse(&wire).unwrap();
        assert_eq!(msg.answers().next().unwrap().rtype, qtype);
        assert_eq!(
            msg.answer_count(),
            if qtype == Type::DNSKEY { 2 } else { 1 }
        );
        assert_eq!(
            covered(msg.answers()),
            if qtype == Type::DNSKEY {
                vec![Type::DNSKEY]
            } else {
                vec![]
            }
        );
    }
}

// RFC 4035 §3.1.3: Negative Responses with extra Authority data retain denial proofs.
async fn multiple_authorities_include_denial_proofs(nxdomain: bool) {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("missing.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(
        &dnssec,
        &q,
        Reply::Negative {
            nxdomain,
            extra: true,
        },
        Protocol::Udp,
        4096,
        4096,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    assert_eq!(msg.rcode(), Rcode::NOERROR);
    let authorities: Vec<_> = msg.authorities().collect();
    for rtype in [Type::SOA, Type::NS, Type::NSEC] {
        assert!(authorities.iter().any(|rr| rr.rtype == rtype));
    }
    let mut signatures = covered(msg.authorities());
    signatures.sort();
    assert_eq!(signatures, [Type::NS, Type::SOA, Type::NSEC]);
}

#[tokio::test]
async fn nodata_with_multiple_authority_records_includes_proofs() {
    multiple_authorities_include_denial_proofs(false).await;
}

#[tokio::test]
async fn nxdomain_with_multiple_authority_records_includes_proofs() {
    multiple_authorities_include_denial_proofs(true).await;
}

// CoreDNS v1.15.0 plugin/dnssec/handler_test.go: positive DS and authority NS are signed.
// RFC 4035 §3.1.1: Return RRSIG records in the same section as each signed RRset.
#[tokio::test]
async fn positive_ds_is_signed_without_synthetic_nsec() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("deleg.miek.nl.", Type::DS, 1, Some(true));
    let (outcome, wire) = serve(
        &dnssec,
        &q,
        Reply::Positive(Type::DS),
        Protocol::Udp,
        4096,
        4096,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    assert_eq!(covered(msg.answers()), [Type::DS]);
    assert_eq!(covered(msg.authorities()), [Type::NS]);
    assert!(
        !msg.answers()
            .chain(msg.authorities())
            .any(|rr| rr.rtype == Type::NSEC)
    );
}

// CoreDNS v1.15.0 plugin/dnssec/black_lies_test.go TestBlackLiesNoError.
#[tokio::test]
async fn positive_txt_has_no_synthetic_nsec() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("www.miek.nl.", Type::TXT, 1, Some(true));
    let (outcome, wire) = serve(
        &dnssec,
        &q,
        Reply::Positive(Type::TXT),
        Protocol::Udp,
        4096,
        4096,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    assert_eq!(
        msg.answers().map(|rr| rr.rtype).collect::<Vec<_>>(),
        [Type::TXT, Type::RRSIG]
    );
    assert_eq!(msg.authority_count(), 0);
}

// CoreDNS v1.15.0 plugin/dnssec/dnssec_test.go TestZoneSigningDouble.
// RFC 4034 §3.1.2: The RRSIG Algorithm field identifies the cryptographic algorithm.
// RFC 4035 §2.2: Sign each authoritative RRset with each algorithm in the apex DNSKEY RRset.
#[tokio::test]
async fn two_non_split_keys_sign_each_rrset() {
    let dnssec = plugin("miek.nl", &format!("{KEY} {OTHER_KEY}"));
    let q = query("deleg.miek.nl.", Type::DS, 1, Some(true));
    let (outcome, wire) = serve(
        &dnssec,
        &q,
        Reply::Positive(Type::DS),
        Protocol::Udp,
        4096,
        4096,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    assert_eq!(covered(msg.answers()), [Type::DS, Type::DS]);
    assert_eq!(covered(msg.authorities()), [Type::NS, Type::NS]);
    let mut algorithms: Vec<_> = msg
        .answers()
        .filter_map(|rr| match rr.data().unwrap() {
            Rdata::Rrsig { algorithm, .. } => Some(algorithm),
            _ => None,
        })
        .collect();
    algorithms.sort();
    assert_eq!(algorithms, [13, 15]);
}

// RFC 4343 §3 and RFC 2181 §5: owner names differing only in ASCII case form one RRset.
// RFC 4343 §4.1: DNS output does not case-fold stored ASCII labels.
#[tokio::test]
async fn mixed_case_owners_form_one_signed_rrset() {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    use pharos_dnssec::canonical::{CanonicalRecord, signed_data};

    let dnssec = plugin("miek.nl", KEY);
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    let (outcome, wire) = serve(&dnssec, &q, Reply::MixedCase, Protocol::Udp, 4096, 4096).await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    let records: Vec<_> = msg.answers().filter(|rr| rr.rtype == Type::A).collect();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].name.to_string(), "www.miek.nl.");
    assert_eq!(records[1].name.to_string(), "wWw.MiEk.nL.");
    assert_eq!(covered(msg.answers()), [Type::A]);
    let signature = msg.answers().find(|rr| rr.rtype == Type::RRSIG).unwrap();
    let sig = signature.data().unwrap();
    let Rdata::Rrsig { signature, .. } = sig else {
        unreachable!()
    };
    let set: Vec<_> = records
        .iter()
        .map(|rr| CanonicalRecord {
            owner: rr.name,
            class: rr.class,
            data: rr.data().unwrap(),
        })
        .collect();
    let key = pharos_dnssec::keys::parse_dnskey(include_str!(
        "../fixtures/dnssec/Kmiek.nl.+013+59725.key"
    ))
    .unwrap();
    let mut point = vec![4];
    point.extend_from_slice(&key.public_key);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(&signed_data(&sig, &set).unwrap(), signature)
        .unwrap();
}

// RFC 4035 §2.1: Select nested zones case-insensitively and never reuse parent keys for them.
// RFC 4343 §3: Compare DNS ASCII labels without regard to case.
#[tokio::test]
async fn nested_zone_selection_is_case_insensitive() {
    let dnssec = plugin("miek.nl sub.miek.nl", KEY);
    for (name, expected) in [
        ("WWW.SuB.MiEk.Nl.", None::<String>),
        ("WWW.MiEk.Nl.", Some("miek.nl.".to_owned())),
    ] {
        let q = query(name, Type::A, 1, Some(true));
        let (outcome, wire) = serve(
            &dnssec,
            &q,
            Reply::Positive(Type::A),
            Protocol::Udp,
            4096,
            4096,
        )
        .await;
        assert_eq!(outcome, Outcome::Response);
        let msg = Message::parse(&wire).unwrap();
        let signer = msg.answers().find_map(|rr| match rr.data().unwrap() {
            Rdata::Rrsig { signer, .. } => Some(signer.to_string()),
            _ => None,
        });
        assert_eq!(signer, expected);
    }
}

// RFC 1035 §4.1.1: a Response repeats the Query's ID even when signatures are cached.
#[tokio::test]
async fn cached_signature_reuses_data_but_not_query_id() {
    let dnssec = plugin("miek.nl", KEY);
    let mut responses = Vec::new();
    for id in [0x1234, 0x5678] {
        let q = query("www.miek.nl.", Type::A, id, Some(true));
        let (outcome, wire) = serve(
            &dnssec,
            &q,
            Reply::Positive(Type::A),
            Protocol::Udp,
            4096,
            4096,
        )
        .await;
        assert_eq!(outcome, Outcome::Response);
        let msg = Message::parse(&wire).unwrap();
        assert_eq!(msg.id(), id);
        assert_eq!(covered(msg.answers()), [Type::A]);
        responses.push(wire);
    }
    assert_eq!(&responses[0][2..], &responses[1][2..]);
}

// CoreDNS v1.15.0 plugin/dnssec/black_lies_test.go TestZoneSigningBlackLies.
// RFC 9824 §3.1: Compact NSEC uses QNAME as owner and its successor as Next Domain Name.
#[tokio::test]
async fn nxdomain_synthesizes_expected_nsec_owner_and_next() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("ww.miek.nl.", Type::TXT, 1, Some(true));
    let (outcome, wire) = serve(
        &dnssec,
        &q,
        Reply::Negative {
            nxdomain: true,
            extra: false,
        },
        Protocol::Udp,
        4096,
        4096,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    assert_eq!(msg.rcode(), Rcode::NOERROR);
    let rr = msg.authorities().find(|rr| rr.rtype == Type::NSEC).unwrap();
    assert_eq!(rr.name.to_string(), "ww.miek.nl.");
    let Rdata::Nsec { next, .. } = rr.data().unwrap() else {
        panic!("expected NSEC")
    };
    let expected: Name = "\\000.ww.miek.nl.".parse().unwrap();
    assert_eq!(next, NameRef::parse(expected.as_wire(), 0).unwrap());
    let mut sigs = covered(msg.authorities());
    sigs.sort();
    let mut expected = [Type::SOA, Type::NSEC];
    expected.sort();
    assert_eq!(sigs, expected);
}

// RFC 1035 §4.1.1: TC marks a truncated but complete DNS Message.
// RFC 2181 §5.1: Mark a response truncated when a required RRset cannot fit in full.
#[tokio::test]
async fn udp_truncation_remains_parseable_on_repeat() {
    let dnssec = plugin("miek.nl", KEY);
    let q = query("www.miek.nl.", Type::A, 1, Some(true));
    for _ in 0..2 {
        let (outcome, wire) = serve(&dnssec, &q, Reply::Large, Protocol::Udp, 512, 512).await;
        assert_eq!(outcome, Outcome::Response);
        assert!(wire.len() <= 512);
        let msg = Message::parse(&wire).unwrap();
        assert!(msg.tc());
        assert_eq!(msg.questions().count(), 1);
        assert_eq!(msg.answers().count(), msg.answer_count() as usize);
    }
}

// RFC 7766 §8: DNS over TCP supports Messages larger than the UDP minimum.
// RFC 7766 §5: Authoritative DNS servers MUST support TCP so responses need not fit a UDP packet.
#[tokio::test]
async fn tcp_dnskey_response_grows_small_buffer() {
    let dnssec = plugin("miek.nl", &format!("{KEY} {OTHER_KEY}"));
    let q = query("miek.nl.", Type::DNSKEY, 1, Some(true));
    let (outcome, wire) = serve(
        &dnssec,
        &q,
        Reply::Positive(Type::A),
        Protocol::Tcp,
        4096,
        1,
    )
    .await;
    assert_eq!(outcome, Outcome::Response);
    let msg = Message::parse(&wire).unwrap();
    assert!(!msg.tc());
    assert_eq!(
        msg.answers().filter(|rr| rr.rtype == Type::DNSKEY).count(),
        2
    );
    assert_eq!(covered(msg.answers()), [Type::DNSKEY, Type::DNSKEY]);
}
