use pharos_proto::Message;

#[test]
fn rewritten_question_preserves_names_compressed_against_its_fields() {
    use pharos_proto::{Class, Type};
    // The second QNAME points at the original first QTYPE's zero high octet.
    let wire = b"\0\x01\x01\0\0\x02\0\0\0\0\0\0\0\0\x01\0\x01\xc0\x0d\0\x01\0\x01";
    let message = Message::parse(wire).unwrap().with_question_type(Type(257));
    let mut out = Vec::with_capacity(512);
    message.copy_wire(&mut out);
    let decoded = Message::parse(&out).unwrap();
    let mut questions = decoded.questions();
    assert_eq!(questions.next().unwrap().qtype, Type(257));
    let second = questions.next().unwrap();
    assert_eq!(second.name.to_string(), ".");
    assert_eq!(second.qclass, Class::IN);
}

#[test]
fn authenticated_query_view_does_not_mutate_wire() {
    let wire = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x01x\0\0\x01\0\x01";
    let original = Message::parse(wire).unwrap();
    let authenticated = original.with_ad();
    assert!(!original.ad());
    assert!(authenticated.ad());
    assert_eq!(authenticated.as_wire(), wire);
}

#[test]
fn udp_payload_view_and_ad_copy_preserve_other_wire_fields() {
    let wire = b"\0\x01\x01\0\0\x01\0\0\0\0\0\x02\x01x\0\0\x01\0\x01\0\0\x29\x10\0\0\0\x80\0\0\x04\xfd\xe9\0\0\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\x7f\0\0\x01";
    let original = Message::parse(wire).unwrap();
    let opt = original.additionals().next().unwrap();
    let class_offset = opt.ttl_offset - 2;
    let changed = original.with_udp_payload_limit(1232).with_ad();
    assert!(changed.wire_changed());
    assert_eq!(changed.opt().unwrap().udp_payload_size(), 1232);
    assert_eq!(original.opt().unwrap().udp_payload_size(), 4096);
    assert_eq!(changed.as_wire(), wire);

    let mut expected = wire.to_vec();
    expected[3] |= 0x20;
    expected[class_offset..class_offset + 2].copy_from_slice(&1232_u16.to_be_bytes());
    let mut copied = Vec::new();
    changed.copy_wire(&mut copied);
    assert_eq!(copied, expected);
    let decoded = Message::parse(&copied).unwrap();
    assert!(decoded.ad());
    assert_eq!(decoded.opt().unwrap().udp_payload_size(), 1232);
}

#[test]
fn udp_payload_view_never_increases_or_adds_an_opt() {
    for wire in [
        &b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\0\0\x01\0\x01\0\0\x29\x02\0\0\0\0\0\0\0"[..],
        &b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\0\0\x01\0\x01"[..],
    ] {
        let view = Message::parse(wire).unwrap().with_udp_payload_limit(1232);
        assert!(!view.wire_changed());
        let mut copied = Vec::new();
        view.copy_wire(&mut copied);
        assert_eq!(copied, wire);
    }
}

#[test]
fn ad_wire_safety_checks_names_without_treating_edns_data_as_pointers() {
    let header_pointer = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\xc0\x03\0\x01\0\x01";
    let label_data = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x02\xc0\x03\0\0\x01\0\x01";
    let option_data = b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x01x\0\0\x01\0\x01\0\0\x29\x04\xd0\0\0\0\0\0\x06\xfd\xe9\0\x02\xc0\x01";
    let indirect = b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\x02\xc0\x03\0\0\x01\0\x01\0\0\x05\0\x01\0\0\0\0\0\x02\xc0\x0d";
    let qclass_pointer =
        b"\0\x01\x01\0\0\x01\0\0\0\0\0\x01\0\0\x01\xc0\x03\0\0\x05\0\x01\0\0\0\0\0\x02\xc0\x0f";
    assert!(!Message::parse(header_pointer).unwrap().can_set_ad_in_wire());
    assert!(Message::parse(label_data).unwrap().can_set_ad_in_wire());
    assert!(Message::parse(option_data).unwrap().can_set_ad_in_wire());
    assert!(!Message::parse(indirect).unwrap().can_set_ad_in_wire());
    assert!(!Message::parse(qclass_pointer).unwrap().can_set_ad_in_wire());
}

#[test]
fn flag_safety_checks_raw_questions_after_name_rewrite() {
    use pharos_proto::{Name, NameRef};

    // RFC 1035 §4.1.2: QDCOUNT describes both questions, regardless of the view's rewrite.
    let safe = b"\0\x01\x01\0\0\x02\0\0\0\0\0\0\0\0\x01\0\x01\xc0\x0c\0\x01\0\x01";
    // RFC 1035 §4.1.4: the second QNAME can point into the header.
    let unsafe_wire = b"\0\x01\x01\0\0\x02\0\0\0\0\0\0\0\0\x01\0\x01\xc0\x03\0\x01\0\x01";
    let name: Name = "a-much-longer-rewritten-name.example.".parse().unwrap();
    let name = NameRef::parse(name.as_wire(), 0).unwrap();
    assert!(
        Message::parse(safe)
            .unwrap()
            .with_question_name(name)
            .can_change_flags_in_wire()
    );
    assert!(
        !Message::parse(unsafe_wire)
            .unwrap()
            .with_question_name(name)
            .can_change_flags_in_wire()
    );
}

#[test]
fn reads_a_query_and_rejects_truncation() {
    let wire = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\0\x00\x01\x00\x01";
    let message = Message::parse(wire).unwrap();
    assert_eq!(message.id(), 0x1234);
    assert!(message.rd());
    assert_eq!(message.question_count(), 1);
    let question = message.questions().next().unwrap();
    assert_eq!(question.name.to_string(), "www.example.com.");
    for end in 0..wire.len() {
        assert!(Message::parse(&wire[..end]).is_err());
    }
}

#[test]
fn patches_header_and_record_ttls_without_touching_opt() {
    use pharos_proto::MessageMut;
    let mut wire = b"\x00\x01\x81\x80\x00\x00\x00\x01\x00\x00\x00\x01\0\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\0\0\x01\0\x00\x29\x04\xd0\x01\x00\x80\x00\x00\x00".to_vec();
    let mut message = MessageMut::parse(&mut wire).unwrap();
    message.set_id(99);
    message.set_flags(0x8200);
    message.rewrite_ttls(|ttl| ttl / 2);
    let parsed = Message::parse(&wire).unwrap();
    assert_eq!(parsed.id(), 99);
    assert!(parsed.tc());
    assert_eq!(parsed.answers().next().unwrap().ttl, 30);
    assert_eq!(parsed.additionals().next().unwrap().ttl, 0x01008000);
}

// RFC 8767 §4: a TTL with the high-order bit set is positive, not zero.
#[test]
fn high_bit_wire_ttl_stays_positive_through_rewrite() {
    use pharos_proto::MessageMut;

    let mut wire =
        b"\0\x01\0\0\0\0\0\x01\0\0\0\0\0\0\x01\0\x01\x80\0\0\x3c\0\x04\xc0\0\x02\x01".to_vec();
    let parsed = Message::parse(&wire).unwrap();
    assert_eq!(parsed.answers().next().unwrap().ttl, 0x8000_003c);

    let mut seen = None;
    MessageMut::parse(&mut wire).unwrap().rewrite_ttls(|ttl| {
        seen = Some(ttl);
        ttl + 1
    });
    assert_eq!(seen, Some(0x8000_003c));
    assert_eq!(
        Message::parse(&wire).unwrap().answers().next().unwrap().ttl,
        0x8000_003d
    );
}

#[test]
fn hostile_counts_and_compression_are_rejected() {
    for wire in [
        &b"\0\0\0\0\xff\xff\0\0\0\0\0\0"[..],
        &b"\0\0\0\0\0\x01\0\0\0\0\0\0\xc0\x0c\0\x01\0\x01"[..],
        &b"\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\x01\0\x01\0\0\0\0\0\x02\x01"[..],
    ] {
        assert!(Message::parse(wire).is_err());
    }
}

#[test]
fn sig0_is_last_after_opt_and_notify_ignores_trailing_sections() {
    use pharos_proto::{Class, MessageBuilder, Name, NameRef, Section, Type};
    let name: Name = ".".parse().unwrap();
    let root = NameRef::parse(name.as_wire(), 0).unwrap();
    let mut opt_then_sig0 = Vec::new();
    let mut builder = MessageBuilder::new(&mut opt_then_sig0, 512, 1, 0).unwrap();
    builder
        .record(Section::Additional, root, Type::OPT, Class(1232), 0, &[])
        .unwrap();
    builder
        .record(Section::Additional, root, Type::SIG, Class::IN, 0, &[0, 0])
        .unwrap();
    let opt_then_sig0 = builder.finish();
    assert!(Message::parse(opt_then_sig0).is_ok());

    let mut sig0_then_opt = Vec::new();
    let mut builder = MessageBuilder::new(&mut sig0_then_opt, 512, 1, 0).unwrap();
    builder
        .record(Section::Additional, root, Type::SIG, Class::IN, 0, &[0, 0])
        .unwrap();
    builder
        .record(Section::Additional, root, Type::OPT, Class(1232), 0, &[])
        .unwrap();
    assert!(Message::parse(builder.finish()).is_err());

    let notify = b"\0\x01\x20\0\0\x01\0\0\0\x01\0\x01\x01a\0\0\x06\0\x01\xff";
    assert_eq!(Message::parse(notify).unwrap().authority_count(), 0);

    let mut notify_response = Vec::new();
    let mut builder = MessageBuilder::new(&mut notify_response, 512, 1, 0xa000).unwrap();
    let a: Name = "a.".parse().unwrap();
    let a = NameRef::parse(a.as_wire(), 0).unwrap();
    builder.question(a, Type::SOA, Class::IN).unwrap();
    builder
        .record(Section::Authority, a, Type::NS, Class::IN, 0, &[0])
        .unwrap();
    assert_eq!(
        Message::parse(builder.finish()).unwrap().authority_count(),
        1
    );
}

#[test]
fn notify_requests_hide_valid_authority_and_additional_records() {
    use pharos_proto::{Class, MessageBuilder, Name, NameRef, Section, Type};

    let name: Name = "a.".parse().unwrap();
    let name = NameRef::parse(name.as_wire(), 0).unwrap();
    let mut wire = Vec::new();
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x2000).unwrap();
    builder.question(name, Type::SOA, Class::IN).unwrap();
    builder
        .record(
            Section::Authority,
            name,
            Type::A,
            Class::IN,
            0,
            &[192, 0, 2, 1],
        )
        .unwrap();
    builder
        .record(
            Section::Additional,
            name,
            Type::A,
            Class::IN,
            0,
            &[192, 0, 2, 2],
        )
        .unwrap();
    let message = Message::parse(builder.finish())
        .unwrap()
        .ignore_notify_sections();

    // RFC 1996 §3.9: NOTIFY requests ignore Authority and Additional records.
    assert_eq!(message.authority_count(), 0);
    assert_eq!(message.additional_count(), 0);
}

#[test]
fn notify_ignores_duplicate_tkeys_in_ignored_sections() {
    use pharos_proto::{Class, MessageBuilder, Name, NameRef, Section, Type};

    let name: Name = "a.".parse().unwrap();
    let name = NameRef::parse(name.as_wire(), 0).unwrap();
    let mut wire = Vec::new();
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x2000).unwrap();
    builder.question(name, Type::SOA, Class::IN).unwrap();
    for section in [
        Section::Authority,
        Section::Authority,
        Section::Additional,
        Section::Additional,
    ] {
        builder
            .record(section, name, Type::TKEY, Class::IN, 0, &[])
            .unwrap();
    }
    let message = Message::parse(builder.finish())
        .unwrap()
        .ignore_notify_sections();

    assert_eq!(message.authority_count(), 0);
    assert_eq!(message.additional_count(), 0);
}

#[test]
fn notify_request_view_retains_tsig_for_authentication() {
    use pharos_proto::{Class, MessageBuilder, Name, NameRef, Section, Type};

    let name: Name = ".".parse().unwrap();
    let name = NameRef::parse(name.as_wire(), 0).unwrap();
    let mut wire = Vec::new();
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x2000).unwrap();
    builder.question(name, Type::SOA, Class::IN).unwrap();
    builder
        .record(
            Section::Additional,
            name,
            Type::A,
            Class::IN,
            0,
            &[192, 0, 2, 1],
        )
        .unwrap();
    builder
        .record(Section::Additional, name, Type::OPT, Class(1232), 0, &[])
        .unwrap();
    builder
        .record(Section::Additional, name, Type::TSIG, Class::ANY, 0, &[0])
        .unwrap();
    let message = Message::parse(builder.finish())
        .unwrap()
        .ignore_notify_sections();

    assert_eq!(message.additional_count(), 1);
    assert_eq!(message.opt().unwrap().udp_payload_size(), 1232);
    assert_eq!(
        message
            .additionals()
            .map(|record| record.rtype)
            .collect::<Vec<_>>(),
        [Type::TSIG]
    );
    let unsigned = message.without_final_tsig().unwrap();
    assert_eq!(unsigned.additional_count(), 0);
    assert_eq!(unsigned.additionals().count(), 0);
}

#[test]
fn parses_large_pointer_compressed_response_within_budget() {
    use pharos_proto::{Class, MessageBuilder, Name, NameRef, Section, Type};

    let name: Name = "a.".parse().unwrap();
    let name = NameRef::parse(name.as_wire(), 0).unwrap();
    let mut wire = Vec::with_capacity(usize::from(u16::MAX));
    let mut builder = MessageBuilder::new(&mut wire, usize::from(u16::MAX), 1, 0x8180).unwrap();
    builder.question(name, Type::A, Class::IN).unwrap();
    for _ in 0..4000 {
        assert!(
            builder
                .record(
                    Section::Answer,
                    name,
                    Type::A,
                    Class::IN,
                    60,
                    &[192, 0, 2, 1],
                )
                .unwrap()
        );
    }
    let _ = builder.finish();
    let message = Message::parse(&wire).unwrap();
    assert_eq!(message.answer_count(), 4000);
    assert_eq!(message.answers().count(), 4000);
}

#[test]
fn reads_flags_counts_and_record_offsets() {
    let wire = b"\xab\xcd\xff\xff\x00\x01\x00\x01\x00\x01\x00\x01\x01x\0\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x78\x00\x04\x7f\x00\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x01\x00\x00\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x02\x00\x00";
    let message = Message::parse(wire).unwrap();
    assert_eq!(message.id(), 0xabcd);
    assert!(message.qr() && message.aa() && message.tc() && message.rd());
    assert!(message.ra() && message.z() && message.ad() && message.cd());
    assert_eq!(
        (
            message.question_count(),
            message.answer_count(),
            message.authority_count(),
            message.additional_count()
        ),
        (1, 1, 1, 1)
    );
    let answer = message.answers().next().unwrap();
    assert_eq!(answer.name.to_string(), "x.");
    assert_eq!(answer.ttl, 120);
    assert_eq!(answer.rdata, &[127, 0, 0, 1]);
    assert_eq!(
        &wire[answer.rdata_offset..answer.rdata_offset + 4],
        answer.rdata
    );
    assert_eq!(message.authorities().next().unwrap().ttl, 1);
    assert_eq!(message.additionals().next().unwrap().ttl, 2);
}

#[test]
fn message_parser_consumes_a_shared_pointer_budget() {
    let wire = [
        0x12, 0x34, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1,
    ];
    let mut budget = 1;
    let message = Message::parse_with_pointer_budget(&wire, &mut budget).unwrap();
    assert_eq!(message.question_count(), 2);
    assert_eq!(budget, 0);

    let mut exhausted = 0;
    assert!(matches!(
        Message::parse_with_pointer_budget(&wire, &mut exhausted),
        Err(pharos_proto::MessageError::Name(
            pharos_proto::NameError::PointerLimit
        ))
    ));
}

#[test]
fn rejects_backward_pointer_chains_over_255_hops() {
    let mut wire = vec![0; 12];
    wire[7] = 2; // Answer count
    wire.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 2, 0]); // root, RR header, 512-byte RDATA
    for n in 0..256 {
        let target: usize = if n == 0 { 12 } else { 23 + 2 * (n - 1) };
        wire.push(0xc0 | (target >> 8) as u8);
        wire.push(target as u8);
    }
    let target = 23 + 2 * 255;
    wire.extend_from_slice(&[0xc0 | (target >> 8) as u8, target as u8]);
    wire.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert!(matches!(
        Message::parse(&wire),
        Err(pharos_proto::MessageError::Name(
            pharos_proto::NameError::PointerLimit
        ))
    ));
}

#[test]
fn bounds_aggregate_pointer_work_in_large_messages() {
    let mut wire = vec![0; 12];
    wire[6..8].copy_from_slice(&1001_u16.to_be_bytes());
    wire.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0xc3, 0x50]);
    let chain_start = wire.len();
    wire.push(0);
    let mut last_pointer = chain_start;
    for _ in 0..200 {
        wire.extend_from_slice(&[0xc0 | ((last_pointer >> 8) as u8), last_pointer as u8]);
        last_pointer = wire.len() - 2;
    }
    wire.resize(chain_start + 50_000, 0);
    for _ in 0..1000 {
        wire.extend_from_slice(&[0xc0 | ((last_pointer >> 8) as u8), last_pointer as u8]);
        wire.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    assert!(wire.len() < 65_535);
    assert!(matches!(
        Message::parse(&wire),
        Err(pharos_proto::MessageError::Name(
            pharos_proto::NameError::PointerLimit
        ))
    ));
}

proptest::proptest! {
    #[test]
    fn arbitrary_messages_never_panic(wire in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
        if let Ok(message) = Message::parse(&wire) {
            let _ = message.can_set_ad_in_wire();
            for q in message.questions() { for _ in q.name.labels() {} }
            for r in message.answers().chain(message.authorities()).chain(message.additionals()) {
                for _ in r.name.labels() {}
                let _ = (r.rdata, r.ttl_offset);
            }
            let mut mutable = wire.clone();
            let mut editor = pharos_proto::MessageMut::parse(&mut mutable).unwrap();
            editor.rewrite_ttls(|ttl| ttl.saturating_sub(1));
        }
    }
}

#[test]
fn rewriting_ttl_does_not_panic_when_compression_points_into_a_ttl() {
    let mut wire =
        b"\0\0\0\0\0\0\0\x02\0\0\0\0\0\0\x01\0\x01\0\0\0\x01\0\0\xc0\x11\0\x01\0\x01\0\0\0\x02\0\0"
            .to_vec();
    let mut message = pharos_proto::MessageMut::parse(&mut wire).unwrap();
    message.rewrite_ttls(|_| 0xff000000);
}

#[test]
fn accepts_trailing_bytes_like_coredns() {
    let wire = b"\0\0\0\0\0\0\0\0\0\0\0\0\xff";
    let message = Message::parse(wire).unwrap();
    assert_eq!(message.question_count(), 0);
    assert_eq!(message.answer_count(), 0);
}

#[test]
fn rejects_multiple_tkey_records_in_one_message() {
    fn with_tkey_count(count: u16) -> Vec<u8> {
        let mut message = vec![0; 12];
        message[6..8].copy_from_slice(&count.to_be_bytes());
        for _ in 0..count {
            message.extend_from_slice(&[0, 0, 249, 0, 1, 0, 0, 0, 0, 0, 17]);
            message.extend([0; 17]);
        }
        message
    }
    assert!(Message::parse(&with_tkey_count(1)).is_ok());
    assert!(Message::parse(&with_tkey_count(2)).is_err());
}
