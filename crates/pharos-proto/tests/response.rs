use pharos_proto::{
    Class, Message, MessageBuilder, Name, NameRef, ResponseClass, ResponseType, Section, Type,
    classify_response, typify_response,
};

fn response(flags: u16, qtype: Type, records: &[(Section, Type, &[u8])], do_bit: bool) -> Vec<u8> {
    let mut wire = Vec::new();
    let root = NameRef::parse(&[0], 0).unwrap();
    let mut builder = MessageBuilder::new(&mut wire, 512, 0, flags).unwrap();
    builder.question(root, qtype, Class::IN).unwrap();
    for &(section, rtype, data) in records {
        builder
            .record(section, root, rtype, Class::IN, 60, data)
            .unwrap();
    }
    if do_bit {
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
    }
    let _ = builder.finish();
    wire
}

fn typify(wire: &[u8], now: i64) -> ResponseType {
    typify_response(Some(&Message::parse(wire).unwrap()), now)
}

#[test]
fn response_types_and_classes_follow_coredns() {
    use ResponseClass::{Denial, Error, Success};
    use ResponseType::{
        Meta, NoData, NxDomain, OtherError, Positive, Referral, ServerError, Update,
    };
    assert_eq!(typify_response(None, 100), OtherError);
    let ns = [(Section::Authority, Type::NS, &b"\0"[..])];
    let soa = [(Section::Authority, Type::SOA, &b""[..])];
    let answer = [(Section::Answer, Type::A, &b"\x7f\0\0\x01"[..])];
    for (flags, qtype, records, expected, class) in [
        (0x8000, Type::A, &[][..], Positive, Success),
        (0x8000, Type::A, &answer[..], Positive, Success),
        (0x8000, Type::A, &ns[..], Referral, Success),
        (0x8000, Type::A, &soa[..], NoData, Denial),
        (0x8003, Type::A, &[][..], NxDomain, Denial),
        (0x8003, Type::A, &answer[..], OtherError, Error),
        (0x8002, Type::A, &[][..], ServerError, Error),
        (0x8004, Type::A, &[][..], ServerError, Error),
        (0x8005, Type::A, &[][..], ServerError, Error),
        (0xa000, Type::A, &[][..], Meta, Error),
        (0xa800, Type::A, &[][..], Update, Error),
        (0x8000, Type::AXFR, &[][..], Meta, Error),
        (0x8000, Type::IXFR, &[][..], Meta, Error),
    ] {
        let wire = response(flags, qtype, records, false);
        assert_eq!(typify(&wire, 100), expected, "flags={flags:x}");
        assert_eq!(classify_response(expected), class);
    }
}

#[test]
fn dnssec_signature_validity_is_checked_only_with_do() {
    // RRSIG inception 50, expiration 150, root signer, empty signature.
    let sig = b"\0\x02\x08\0\0\0\0\x3c\0\0\0\x96\0\0\0\x32\0\x01\0";
    for section in [Section::Answer, Section::Authority, Section::Additional] {
        let records = [(section, Type::RRSIG, &sig[..])];
        let wire = response(0x8000, Type::A, &records, true);
        assert_ne!(typify(&wire, 100), ResponseType::OtherError);
        assert_ne!(typify(&wire, 50), ResponseType::OtherError);
        assert_ne!(typify(&wire, 150), ResponseType::OtherError);
        assert_eq!(typify(&wire, 151), ResponseType::OtherError);
        assert_eq!(typify(&wire, 49), ResponseType::OtherError);
        let wire = response(0x8000, Type::A, &records, false);
        assert_ne!(typify(&wire, 151), ResponseType::OtherError);
    }
}

#[test]
fn malformed_dnssec_signature_is_not_classified_as_cacheable() {
    let sig = b"\0\x02\x08\0\0\0\0\x3c\0\0\0\x96\0\0\0\x32";
    let records = [(Section::Answer, Type::RRSIG, &sig[..])];
    let wire = response(0x8000, Type::A, &records, true);
    assert_eq!(typify(&wire, 100), ResponseType::OtherError);
}

#[test]
fn soa_takes_precedence_over_ns_and_rrsig_times_use_serial_arithmetic() {
    let authority = [
        (Section::Authority, Type::NS, &b"\0"[..]),
        (Section::Authority, Type::SOA, &b""[..]),
    ];
    let wire = response(0x8000, Type::A, &authority, false);
    assert_eq!(typify(&wire, 100), ResponseType::NoData);

    let sig = b"\0\x02\x08\0\0\0\0\x3c\0\0\0\x96\0\0\0\x32\0\x01\0";
    let records = [(Section::Answer, Type::RRSIG, &sig[..])];
    let wire = response(0x8000, Type::A, &records, true);
    assert_eq!(typify(&wire, (1_i64 << 32) + 100), ResponseType::Positive);
}

#[test]
fn nxdomain_may_carry_cname_answers() {
    let cname = [(Section::Answer, Type::CNAME, &b"\x01a\0"[..])];
    let wire = response(0x8003, Type::A, &cname, false);
    assert_eq!(typify(&wire, 100), ResponseType::NxDomain);
}

#[test]
fn nxdomain_may_carry_a_dname_and_its_cname() {
    let dname = (Section::Answer, Type::DNAME, &b"\x01a\0"[..]);
    let cname = (Section::Answer, Type::CNAME, &b"\x01a\0"[..]);
    let address = (Section::Answer, Type::A, &[192, 0, 2, 1][..]);
    let wire = response(0x8003, Type::A, &[dname, cname], false);
    assert_eq!(typify(&wire, 100), ResponseType::NxDomain);
    let wire = response(0x8003, Type::A, &[dname, cname, address], false);
    assert_eq!(typify(&wire, 100), ResponseType::OtherError);
}

/// A NOERROR Response to `alias.a.test.` whose Answer is a CNAME to `host.b.test.`.
fn alias_response(qtype: Type, authority: &[(&str, Type)]) -> Vec<u8> {
    let mut wire = Vec::new();
    let name = |text: &str| text.parse::<Name>().unwrap();
    let (alias, target) = (name("alias.a.test."), name("host.b.test."));
    let mut builder = MessageBuilder::new(&mut wire, 512, 0, 0x8400).unwrap();
    builder
        .question(alias.as_name_ref(), qtype, Class::IN)
        .unwrap();
    builder
        .record(
            Section::Answer,
            alias.as_name_ref(),
            Type::CNAME,
            Class::IN,
            60,
            target.as_wire(),
        )
        .unwrap();
    for &(owner, rtype) in authority {
        builder
            .record(
                Section::Authority,
                name(owner).as_name_ref(),
                rtype,
                Class::IN,
                60,
                &[0],
            )
            .unwrap();
    }
    let _ = builder.finish();
    wire
}

// RFC 2308 §2.2: NODATA and Referral are judged by relevant answers, not by any Answer record.
#[test]
fn a_bare_cname_chain_is_classified_by_its_authority() {
    use ResponseType::{NoData, Positive, Referral};
    for (qtype, authority, expected) in [
        (Type::A, &[("b.test.", Type::SOA)][..], NoData),
        (Type::A, &[("b.test.", Type::NS)][..], Referral),
        (Type::A, &[("HOST.b.test.", Type::NS)][..], Referral),
        // Apex NS of the alias' Zone does not delegate the target.
        (Type::A, &[("a.test.", Type::NS)][..], Positive),
        (Type::A, &[][..], Positive),
        (Type::CNAME, &[("b.test.", Type::SOA)][..], Positive),
        (Type::ANY, &[("b.test.", Type::SOA)][..], Positive),
    ] {
        let wire = alias_response(qtype, authority);
        assert_eq!(typify(&wire, 100), expected, "{qtype} {authority:?}");
    }
}

// RFC 6604 §3: a chain has a last name only when the whole chain was followed.
#[test]
fn chain_end_gives_no_name_for_a_loop_or_a_chain_it_cannot_finish() {
    // `n0.` CNAME `n1.` and so on, `links` times.
    let chain = |links: usize| (0..links).map(|i| (i, i + 1)).collect::<Vec<_>>();
    let reversed = |links| chain(links).into_iter().rev().collect::<Vec<_>>();
    let name = |i: usize| format!("n{i}.").parse::<Name>().unwrap();
    for (links, end) in [
        (chain(0), Some(0)),
        (chain(100), Some(100)),
        (reversed(8), Some(8)),
        (reversed(9), None),
        (vec![(0, 0)], None),
        (vec![(0, 1), (1, 0)], None),
        (vec![(1, 0), (0, 1)], None),
    ] {
        let start = name(0);
        let mut wire = Vec::with_capacity(4096);
        let mut builder = MessageBuilder::new(&mut wire, 4096, 1, 0x8000).unwrap();
        builder
            .question(start.as_name_ref(), Type::A, Class::IN)
            .unwrap();
        for &(owner, target) in &links {
            builder
                .record(
                    Section::Answer,
                    name(owner).as_name_ref(),
                    Type::CNAME,
                    Class::IN,
                    60,
                    name(target).as_wire(),
                )
                .unwrap();
        }
        let _ = builder.finish();
        let message = Message::parse(&wire).unwrap();
        let last = pharos_proto::chain_end(&message, start.as_name_ref());
        assert_eq!(last.map(|last| last.to_name()), end.map(name), "{links:?}");
    }
}
