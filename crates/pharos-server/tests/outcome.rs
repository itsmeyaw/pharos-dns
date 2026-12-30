#![forbid(unsafe_code)]

use pharos_proto::{Class, Message, MessageBuilder, NameRef, Rcode, Section, Type};
use pharos_server::{Action, Error, Outcome, Protocol, finish_outcome, response_limit};

fn query(edns: bool) -> Vec<u8> {
    let mut wire = vec![
        0x12,
        0x34,
        1,
        0,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        u8::from(edns),
        1,
        b'a',
        0,
        0,
        1,
        0,
        1,
    ];
    if edns {
        wire.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
    }
    wire
}

fn response(count: usize) -> Vec<u8> {
    let mut wire = Vec::with_capacity(65535);
    let name = NameRef::parse(&[1, b'a', 0], 0).unwrap();
    let mut builder = MessageBuilder::new(&mut wire, 65535, 0x1234, 0x8180).unwrap();
    builder.question(name, Type::A, Class::IN).unwrap();
    for _ in 0..count {
        builder
            .record(Section::Answer, name, Type::TXT, Class::IN, 10, &[42; 150])
            .unwrap();
    }
    let _ = builder.finish();
    wire
}

fn response_with_two_rrsets() -> Vec<u8> {
    let mut wire = Vec::with_capacity(65535);
    let first = NameRef::parse(&[1, b'a', 0], 0).unwrap();
    let second = NameRef::parse(&[1, b'b', 0], 0).unwrap();
    let mut builder = MessageBuilder::new(&mut wire, 65535, 0x1234, 0x8180).unwrap();
    builder.question(first, Type::A, Class::IN).unwrap();
    builder
        .record(Section::Answer, first, Type::TXT, Class::IN, 10, &[1; 10])
        .unwrap();
    for _ in 0..8 {
        builder
            .record(
                Section::Answer,
                second,
                Type::TXT,
                Class::IN,
                10,
                &[42; 150],
            )
            .unwrap();
    }
    let _ = builder.finish();
    wire
}

#[test]
fn truncation_does_not_emit_a_partial_required_rrset() {
    let wire = query(false);
    let query = Message::parse(&wire).unwrap();
    let mut response = response(8);
    assert_eq!(
        finish_outcome(
            query,
            Protocol::Udp,
            Outcome::Response,
            &mut response,
            |_| panic!()
        ),
        Action::Respond
    );
    let message = Message::parse(&response).unwrap();
    assert!(response.len() <= 512);
    assert!(message.tc());
    assert_eq!(message.answer_count(), 0);
    assert_eq!(message.authority_count(), 0);
    assert_eq!(message.additional_count(), 0);
}

#[test]
fn truncation_keeps_earlier_complete_rrsets() {
    let mut response = response_with_two_rrsets();
    assert_eq!(
        finish_outcome(
            Message::parse(&query(false)).unwrap(),
            Protocol::Udp,
            Outcome::Response,
            &mut response,
            |_| panic!()
        ),
        Action::Respond
    );
    let message = Message::parse(&response).unwrap();
    assert!(message.tc());
    assert_eq!(message.answer_count(), 1);
    assert_eq!(message.answers().next().unwrap().name.to_string(), "a.");
}

fn truncated(sections: &[(Section, &[u8], usize)]) -> Message<'static> {
    let mut wire = Vec::with_capacity(65535);
    let question = NameRef::parse(&[1, b'q', 0], 0).unwrap();
    let mut builder = MessageBuilder::new(&mut wire, 65535, 0x1234, 0x8180).unwrap();
    builder.question(question, Type::A, Class::IN).unwrap();
    for (section, name, len) in sections {
        let name = NameRef::parse(name, 0).unwrap();
        builder
            .record(*section, name, Type::TXT, Class::IN, 10, &vec![7; *len])
            .unwrap();
    }
    let _ = builder.finish();
    let query = query(false);
    finish_outcome(
        Message::parse(&query).unwrap(),
        Protocol::Udp,
        Outcome::Response,
        &mut wire,
        |_| panic!(),
    );
    assert!(wire.len() <= 512);
    // Leak the small buffer so the parsed Message can outlive this helper.
    Message::parse(Box::leak(wire.into_boxed_slice())).unwrap()
}

const A: &[u8] = &[1, b'a', 0];
const B: &[u8] = &[1, b'b', 0];
const UPPER_A: &[u8] = &[1, b'A', 0];

// RFC 2181 §9: An RRset interleaved with another and split by the cutoff is dropped whole.
#[test]
fn truncation_drops_an_interleaved_rrset_split_by_the_cutoff() {
    let message = truncated(&[
        (Section::Answer, A, 200),
        (Section::Answer, B, 200),
        (Section::Answer, A, 200),
    ]);
    assert!(message.tc());
    assert_eq!(message.answer_count(), 0);
}

// RFC 2181 §9: An RRset repeated in Answer and Authority is one set for truncation.
#[test]
fn truncation_groups_an_rrset_across_answer_and_authority() {
    let message = truncated(&[
        (Section::Answer, A, 200),
        (Section::Answer, B, 200),
        (Section::Authority, A, 200),
    ]);
    assert!(message.tc());
    assert_eq!((message.answer_count(), message.authority_count()), (0, 0));
}

// RFC 4343 §3: Owner names that differ only in case belong to one RRset.
#[test]
fn truncation_groups_case_variant_owner_names() {
    let message = truncated(&[
        (Section::Answer, A, 200),
        (Section::Answer, B, 200),
        (Section::Answer, UPPER_A, 200),
    ]);
    assert!(message.tc());
    assert_eq!(message.answer_count(), 0);
}

// RFC 2181 §9: Truncation inside Authority keeps earlier complete Answer RRsets.
#[test]
fn authority_rrset_split_by_the_cutoff_is_dropped() {
    let message = truncated(&[
        (Section::Answer, A, 50),
        (Section::Authority, B, 200),
        (Section::Authority, B, 200),
        (Section::Authority, B, 200),
    ]);
    assert!(message.tc());
    assert_eq!((message.answer_count(), message.authority_count()), (1, 0));
}

#[test]
fn edns_response_opt_is_copied_and_small_response_is_unchanged() {
    let wire = query(true);
    let query = Message::parse(&wire).unwrap();
    let mut response = response(8);
    assert_eq!(
        finish_outcome(
            query,
            Protocol::Udp,
            Outcome::Response,
            &mut response,
            |_| panic!()
        ),
        Action::Respond
    );
    let message = Message::parse(&response).unwrap();
    assert!(response.len() <= 1232);
    assert!(message.tc());
    assert_eq!(message.opt().unwrap().udp_payload_size(), 4096);
    assert!(message.opt().unwrap().dnssec_ok());

    let wire = self::query(false);
    let mut small = self::response(1);
    let original = small.clone();
    finish_outcome(
        Message::parse(&wire).unwrap(),
        Protocol::Udp,
        Outcome::Response,
        &mut small,
        |_| panic!(),
    );
    assert_eq!(small, original);
}

#[test]
fn errors_are_logged_and_answered_and_other_codes_are_dropped() {
    let wire = query(false);
    let query = Message::parse(&wire).unwrap();
    let mut response = Vec::with_capacity(512);
    let mut logged = None;
    assert_eq!(
        finish_outcome(
            query,
            Protocol::Udp,
            Outcome::Error(Error::NoNextPlugin),
            &mut response,
            |e| logged = Some(e)
        ),
        Action::Respond
    );
    assert_eq!(logged, Some(Error::NoNextPlugin));
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::SERVFAIL);
    for code in [
        Rcode::SERVFAIL,
        Rcode::REFUSED,
        Rcode::FORMERR,
        Rcode::NOTIMP,
    ] {
        assert_eq!(
            finish_outcome(
                query,
                Protocol::Udp,
                Outcome::Unanswered(code),
                &mut response,
                |_| panic!()
            ),
            Action::Respond
        );
        assert_eq!(Message::parse(&response).unwrap().rcode(), code);
    }
    assert_eq!(
        finish_outcome(
            query,
            Protocol::Udp,
            Outcome::Unanswered(Rcode::NXDOMAIN),
            &mut response,
            |_| panic!()
        ),
        Action::Drop
    );
    assert_eq!(
        finish_outcome(
            query,
            Protocol::Udp,
            Outcome::Drop,
            &mut response,
            |_| panic!()
        ),
        Action::Drop
    );
}

// RFC 6891 §6.1.1: OPT may precede other Additional records. They stay while only the OPT's CLASS
// and TTL change; a change of its options would move the compression targets behind it.
#[test]
fn nonfinal_opt_keeps_following_records_unless_its_options_change() {
    let kept = [0, 3, 0, 1, b'x'];
    let keepalive = [0, 3, 0, 1, b'x', 0, 11, 0, 2, 0, 100];
    let glue = [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1];
    for (options, additionals) in [(&kept[..], 2), (&keepalive, 1)] {
        let mut upstream = response_with_options(1, options);
        upstream[11] += 1;
        upstream.extend_from_slice(&glue);
        let response = finished(&query(true), Protocol::Udp, upstream);
        let message = Message::parse(&response).unwrap();
        assert!(!message.tc());
        assert_eq!(message.additional_count(), additionals);
        assert_eq!(response.ends_with(&glue), additionals == 2);
        let opt = message.opt().unwrap();
        assert_eq!(opt.udp_payload_size(), 4096);
        assert!(opt.dnssec_ok());
        assert_eq!(opt.options().as_bytes(), &kept);
    }
}

#[test]
fn response_opt_is_removed_when_query_has_no_edns() {
    let wire = query(false);
    let mut response = response(1);
    response[11] = 1;
    response.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
    assert_eq!(
        finish_outcome(
            Message::parse(&wire).unwrap(),
            Protocol::Udp,
            Outcome::Response,
            &mut response,
            |_| panic!()
        ),
        Action::Respond
    );
    let result = Message::parse(&response).unwrap();
    assert!(result.opt().is_none());
    assert!(!result.tc());
}

#[test]
fn response_opt_advertises_server_capacity_and_respects_client_limit() {
    let mut wire = query(true);
    wire[22..24].copy_from_slice(&512_u16.to_be_bytes());
    let query = Message::parse(&wire).unwrap();
    let mut response = response(0);
    finish_outcome(
        query,
        Protocol::Udp,
        Outcome::Response,
        &mut response,
        |_| panic!(),
    );
    let message = Message::parse(&response).unwrap();
    assert!(response.len() <= 512);
    assert_eq!(message.opt().unwrap().udp_payload_size(), 4096);
}

#[test]
fn udp_response_limit_honors_client_and_server_caps() {
    for (edns, requested, expected) in [
        (false, 0, 512),
        (true, 128, 512),
        (true, 1232, 1232),
        (true, u16::MAX, 4096),
    ] {
        let mut wire = query(edns);
        if edns {
            wire[22..24].copy_from_slice(&requested.to_be_bytes());
        }
        assert_eq!(
            response_limit(Message::parse(&wire).unwrap(), Protocol::Udp),
            expected
        );
    }
}

#[test]
fn echoes_ecs_and_preserves_requested_upstream_ad() {
    let mut wire = query(true);
    let ecs = [0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2];
    wire[28..30].copy_from_slice(&(ecs.len() as u16).to_be_bytes());
    wire.extend_from_slice(&ecs);
    let query = Message::parse(&wire).unwrap();
    let mut response = response(0);
    response[3] |= 0x20;
    finish_outcome(
        query,
        Protocol::Udp,
        Outcome::Response,
        &mut response,
        |_| panic!(),
    );
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.opt().unwrap().options().as_bytes(), &ecs);
    assert!(message.ad());
}

// RFC 7871 §7.2.2: Include ECS if and only if the Query included it.
// RFC 1035 §4.1.3 and RFC 6891 §6.1.2: RDLENGTH counts the OPT RDATA octets.
#[test]
fn existing_opt_response_matches_query_ecs_and_wire_length() {
    let ecs = [0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2];
    let other = [0, 3, 0, 1, b'x'];
    for (query_ecs, upstream_ecs) in [(true, false), (false, true), (true, true), (false, false)] {
        let mut query_wire = query(true);
        if query_ecs {
            query_wire[28..30].copy_from_slice(&(ecs.len() as u16).to_be_bytes());
            query_wire.extend_from_slice(&ecs);
        }
        let mut response_wire = response(0);
        response_wire[11] = 1;
        let option_len = other.len() + if upstream_ecs { ecs.len() } else { 0 };
        response_wire.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x40, 0]);
        response_wire.extend_from_slice(&(option_len as u16).to_be_bytes());
        response_wire.extend_from_slice(&other);
        if upstream_ecs {
            response_wire.extend_from_slice(&ecs);
        }
        assert_eq!(
            finish_outcome(
                Message::parse(&query_wire).unwrap(),
                Protocol::Udp,
                Outcome::Response,
                &mut response_wire,
                |_| panic!("unexpected error"),
            ),
            Action::Respond
        );
        let message = Message::parse(&response_wire).unwrap();
        let record = message.additionals().next().unwrap();
        let opt = message.opt().unwrap();
        assert_eq!(
            record.rdata_offset + record.rdata.len(),
            response_wire.len()
        );
        assert_eq!(
            record.rdata.len(),
            other.len() + if query_ecs { ecs.len() } else { 0 }
        );
        assert_eq!(&record.rdata[..other.len()], &other);
        assert_eq!(
            &record.rdata[other.len()..],
            if query_ecs { &ecs[..] } else { &[] }
        );
        assert_eq!(opt.flags(), 0xc000);
        assert_eq!(opt.udp_payload_size(), 4096);
    }
}

#[test]
fn unanswered_tcp_response_can_append_edns_to_an_empty_buffer() {
    let mut wire = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 14];
    wire.extend_from_slice(b"abcdefghijklmn");
    wire.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
    let mut response = Vec::new();
    let mut logged = false;
    let action = finish_outcome(
        Message::parse(&wire).unwrap(),
        Protocol::Tcp,
        Outcome::Unanswered(Rcode::REFUSED),
        &mut response,
        |_| logged = true,
    );
    assert_eq!(action, Action::Respond);
    assert!(!logged);
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.rcode(), Rcode::REFUSED);
    assert_eq!(message.opt().unwrap().udp_payload_size(), 4096);
}

#[test]
fn signed_response_reserves_room_before_truncation() {
    use pharos_proto::{TsigAlgorithm, TsigKey};
    use pharos_server::{TsigSigning, finish_outcome_signed};
    use std::sync::Arc;
    let key = Arc::new(TsigKey::new(
        "key.".parse().unwrap(),
        TsigAlgorithm::Sha256,
        b"secret",
    ));
    let mut wire = query(false);
    key.sign(&mut wire, 1_000, 300, None).unwrap();
    let mac = key.verify(&wire, 1_000, None, 0).unwrap().mac;
    let query = Message::parse(&wire).unwrap();
    let mut response = response(8);
    response[3] |= 0x20;
    let signing = TsigSigning::Signed {
        key: Arc::clone(&key),
        time: 1_000,
        fudge: 300,
        reserved: 5 + 26 + 13 + 32,
    };
    assert_eq!(
        finish_outcome_signed(
            query,
            Protocol::Udp,
            Outcome::Response,
            &mut response,
            Some(signing),
            |e| panic!("{e}")
        ),
        Action::Respond
    );
    assert!(response.len() <= 512);
    assert!(Message::parse(&response).unwrap().tc());
    assert_eq!(Message::parse(&response).unwrap().answer_count(), 0);
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::NOERROR);
    assert!(Message::parse(&response).unwrap().ad());
    key.verify(&response, 1_000, Some(mac), 0).unwrap();
}

#[test]
fn signing_failure_never_emits_unsigned_response() {
    use pharos_proto::{TsigAlgorithm, TsigKey};
    use pharos_server::{TsigSigning, finish_outcome_signed};
    use std::sync::Arc;
    let mut wire = query(false);
    let key = Arc::new(TsigKey::new(
        "key.".parse().unwrap(),
        TsigAlgorithm::Sha256,
        b"secret",
    ));
    key.sign(&mut wire, 1_000, 300, None).unwrap();
    let mut response = response(1);
    let signing = TsigSigning::Signed {
        key,
        time: 1_000,
        fudge: 300,
        reserved: 513,
    };
    assert_eq!(
        finish_outcome_signed(
            Message::parse(&wire).unwrap(),
            Protocol::Udp,
            Outcome::Response,
            &mut response,
            Some(signing),
            |_| {}
        ),
        Action::Drop
    );
}

#[test]
fn unsigned_finalization_still_removes_tsig_following_opt() {
    let wire = query(true);
    let mut response = response(1);
    response[11] = 1;
    response.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    let key = pharos_proto::TsigKey::new(
        "key.".parse().unwrap(),
        pharos_proto::TsigAlgorithm::Sha256,
        b"secret",
    );
    key.sign(&mut response, 1_000, 300, Some(&[0; 32])).unwrap();
    finish_outcome(
        Message::parse(&wire).unwrap(),
        Protocol::Udp,
        Outcome::Response,
        &mut response,
        |e| panic!("{e}"),
    );
    let message = Message::parse(&response).unwrap();
    assert!(!message.tc());
    assert_eq!(message.additional_count(), 1);
    assert!(message.opt().is_some());
}

/// A 512-octet overflow: NS `ns.<server_zone>` in Authority when `referral`, else an Answer TXT,
/// followed by one A RRset at `first` and a second, oversized one at `ns.<server_zone>`.
fn response_with_glue(referral: bool, server_zone: &str) -> Vec<u8> {
    let name = |text: &str| text.parse::<pharos_proto::Name>().unwrap();
    let (question, cut) = (name("www.child.example."), name("child.example."));
    let first = name(&format!("ns1.{server_zone}"));
    let second = name(&format!("ns2.{server_zone}"));
    let mut wire = Vec::with_capacity(65535);
    let mut builder = MessageBuilder::new(&mut wire, 65535, 0x1234, 0x8000).unwrap();
    builder
        .question(question.as_name_ref(), Type::A, Class::IN)
        .unwrap();
    if referral {
        for server in [&first, &second] {
            builder
                .record_with(
                    Section::Authority,
                    cut.as_name_ref(),
                    Type::NS,
                    Class::IN,
                    10,
                    |writer| writer.write_name(server.as_name_ref()),
                )
                .unwrap();
        }
    } else {
        builder
            .record(
                Section::Answer,
                question.as_name_ref(),
                Type::TXT,
                Class::IN,
                10,
                &[1; 10],
            )
            .unwrap();
    }
    for (server, count) in [(&first, 2), (&second, 40)] {
        for octet in 0..count {
            builder
                .record(
                    Section::Additional,
                    server.as_name_ref(),
                    Type::A,
                    Class::IN,
                    10,
                    &[192, 0, 2, octet],
                )
                .unwrap();
        }
    }
    let _ = builder.finish();
    wire
}

fn scrubbed(mut response: Vec<u8>) -> Vec<u8> {
    let wire = query(false);
    let query = Message::parse(&wire).unwrap();
    finish_outcome(
        query,
        Protocol::Udp,
        Outcome::Response,
        &mut response,
        |_| panic!(),
    );
    assert!(response.len() <= 512);
    response
}

// RFC 2181 §9: an optional Additional RRset is omitted whole, without TC.
// RFC 9471 §3.1: a Referral sets TC when in-domain glue does not fit; sibling glue is optional.
#[test]
fn truncation_omits_whole_additional_rrsets_and_flags_missing_in_domain_glue() {
    for (referral, server_zone, tc) in [
        (false, "child.example.", false),
        (true, "child.example.", true),
        (true, "sibling.example.", false),
    ] {
        let response = scrubbed(response_with_glue(referral, server_zone));
        let message = Message::parse(&response).unwrap();
        assert_eq!(message.tc(), tc, "{referral} {server_zone}");
        assert_eq!(message.additional_count(), 2, "{referral} {server_zone}");
        assert!(
            message
                .additionals()
                .all(|rr| rr.name.to_string().starts_with("ns1.")),
            "{referral} {server_zone}"
        );
    }
}

// RFC 6891 §6.1.1: error Responses, including the fallback for a malformed Response, keep the OPT.
#[test]
fn error_responses_to_edns_queries_include_opt() {
    let wire = query(true);
    let query = Message::parse(&wire).unwrap();
    for outcome in [
        Outcome::Unanswered(Rcode::REFUSED),
        Outcome::Error(Error::NoNextPlugin),
        Outcome::Response,
    ] {
        let mut response = vec![0xff; 7];
        finish_outcome(query, Protocol::Udp, outcome, &mut response, |_| {});
        let message = Message::parse(&response).unwrap();
        assert!(message.opt().unwrap().dnssec_ok());
        assert_eq!(message.opt().unwrap().udp_payload_size(), 4096);
    }
}

const NOW: u64 = 1_000;

fn tsig_key() -> pharos_proto::TsigKey {
    pharos_proto::TsigKey::new(
        "key.".parse().unwrap(),
        pharos_proto::TsigAlgorithm::Sha256,
        b"secret",
    )
}

// RFC 6891 §7: a Response truncated for Pharos's own TSIG still includes the OPT.
#[test]
fn truncated_signed_response_keeps_the_opt() {
    use pharos_server::{TsigSigning, finish_outcome_signed};
    let key = std::sync::Arc::new(tsig_key());
    let mut wire = query(true);
    wire[22..24].copy_from_slice(&512_u16.to_be_bytes());
    key.sign(&mut wire, NOW, 300, None).unwrap();
    let mac = key.verify(&wire, NOW, None, 0).unwrap().mac;
    let mut response = response(8);
    finish_outcome_signed(
        Message::parse(&wire).unwrap(),
        Protocol::Udp,
        Outcome::Response,
        &mut response,
        Some(TsigSigning::Signed {
            key: std::sync::Arc::clone(&key),
            time: NOW,
            fudge: 300,
            reserved: 5 + 26 + 13 + 32,
        }),
        |e| panic!("{e}"),
    );
    let message = Message::parse(&response).unwrap();
    assert!(response.len() <= 512);
    assert!(message.tc());
    assert!(message.opt().is_some());
    key.verify(&response, NOW, Some(mac), 0).unwrap();
}

/// A Query for `a. IN A` with an OPT carrying `options`, advertising `size`.
fn edns_query_with(size: u16, options: &[u8]) -> Vec<u8> {
    let mut wire = query(true);
    wire[22..24].copy_from_slice(&size.to_be_bytes());
    wire[28..30].copy_from_slice(&(options.len() as u16).to_be_bytes());
    wire.extend_from_slice(options);
    wire
}

/// Append an OPT with `options` to `response`.
fn push_opt(response: &mut Vec<u8>, options: &[u8]) {
    response[11] += 1;
    response.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0]);
    response.extend_from_slice(&(options.len() as u16).to_be_bytes());
    response.extend_from_slice(options);
}

/// `count` 150-octet TXT Answers followed by an OPT with `options`.
fn response_with_options(count: usize, options: &[u8]) -> Vec<u8> {
    let mut wire = response(count);
    push_opt(&mut wire, options);
    wire
}

fn finished(query: &[u8], protocol: Protocol, mut response: Vec<u8>) -> Vec<u8> {
    let action = finish_outcome(
        Message::parse(query).unwrap(),
        protocol,
        Outcome::Response,
        &mut response,
        |e| panic!("{e}"),
    );
    assert_eq!(action, Action::Respond);
    response
}

fn options_of(response: &[u8]) -> &[u8] {
    Message::parse(response)
        .unwrap()
        .opt()
        .unwrap()
        .options()
        .as_bytes()
}

// RFC 7828 §3.3.2: the Upstream's keepalive timeout describes another session and is not relayed.
#[test]
fn upstream_tcp_keepalive_is_not_relayed() {
    let other = [0, 3, 0, 1, b'x'];
    let keepalive = [0, 11, 0, 2, 0, 100];
    let upstream = [&keepalive[..], &other].concat();
    for (query_options, protocol) in [
        (&[][..], Protocol::Udp),
        (&[0, 11, 0, 0][..], Protocol::Tcp),
    ] {
        let response = finished(
            &edns_query_with(1232, query_options),
            protocol,
            response_with_options(1, &upstream),
        );
        assert_eq!(options_of(&response), &other);
    }
}

// RFC 7871 §6: SCOPE PREFIX-LENGTH is 0 in Queries; an echo of the Query's option carries 0.
#[test]
fn echoed_client_subnet_has_scope_zero() {
    let scoped = [0, 8, 0, 7, 0, 1, 24, 24, 192, 0, 2];
    let zeroed = [0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2];
    let tailored = [0, 8, 0, 7, 0, 1, 24, 16, 192, 0, 2];
    let query = edns_query_with(1232, &scoped);
    for upstream in [
        response(1),
        response_with_options(1, &[]),
        response_with_options(1, &scoped),
    ] {
        let response = finished(&query, Protocol::Udp, upstream);
        assert_eq!(options_of(&response), &zeroed);
    }
    // RFC 7871 §7.3.1: the Upstream's own scope is relayed to a valid Query.
    let response = finished(
        &edns_query_with(1232, &zeroed),
        Protocol::Udp,
        response_with_options(1, &tailored),
    );
    assert_eq!(options_of(&response), &tailored);
    let mut error = Vec::with_capacity(512);
    finish_outcome(
        Message::parse(&query).unwrap(),
        Protocol::Udp,
        Outcome::Unanswered(Rcode::REFUSED),
        &mut error,
        |_| panic!(),
    );
    assert_eq!(options_of(&error), &zeroed);
}

fn ede(text_len: usize) -> Vec<u8> {
    let mut option = vec![0, 15];
    option.extend_from_slice(&(text_len as u16 + 2).to_be_bytes());
    option.extend_from_slice(&[0, 6]);
    option.extend(std::iter::repeat_n(b'e', text_len));
    option
}

// RFC 8914 §3: EDE is dropped, EXTRA-TEXT first, before other data.
#[test]
fn oversized_ede_loses_its_text_before_any_answer() {
    let query = edns_query_with(512, &[]);
    let response = finished(&query, Protocol::Udp, response_with_options(2, &ede(200)));
    let message = Message::parse(&response).unwrap();
    assert!(response.len() <= 512);
    assert!(!message.tc());
    assert_eq!(message.answer_count(), 2);
    assert_eq!(options_of(&response), &[0, 15, 0, 2, 0, 6]);
}

// RFC 8914 §3: dropping the EDE option itself sets TC.
#[test]
fn ede_that_does_not_fit_without_text_is_dropped_and_sets_tc() {
    // Three answers take 512 - 19 - 3 * 162 = 7 octets short of room for an OPT with a bare EDE.
    let mut upstream = response(2);
    let name = NameRef::parse(&[1, b'a', 0], 0).unwrap();
    let used = upstream.len();
    let rdata = vec![42; 512 - 11 - used - name.wire_len() - 10 - 3];
    upstream[7] = 3;
    upstream.extend_from_slice(&[1, b'a', 0, 0, 16, 0, 1, 0, 0, 0, 10]);
    upstream.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    upstream.extend_from_slice(&rdata);
    push_opt(&mut upstream, &ede(4));
    let response = finished(&edns_query_with(512, &[]), Protocol::Udp, upstream);
    let message = Message::parse(&response).unwrap();
    assert!(response.len() <= 512);
    assert_eq!(message.answer_count(), 3);
    assert!(options_of(&response).is_empty());
    assert!(message.tc());
}

// RFC 8914 §3: an EDE larger than the whole UDP budget never turns into SERVFAIL.
#[test]
fn ede_larger_than_the_udp_limit_does_not_fail_the_response() {
    let response = finished(
        &edns_query_with(512, &[]),
        Protocol::Udp,
        response_with_options(1, &ede(600)),
    );
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.answer_count(), 1);
}

/// A signed Query and the Upstream's Response signed for it, with an OPT and `count` Answers.
fn signed_exchange(qtype: u8, sign_query: bool, count: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let key = tsig_key();
    let mut query = query(true);
    query[16] = qtype;
    let mac = if sign_query {
        key.sign(&mut query, NOW, 300, None).unwrap();
        key.verify(&query, NOW, None, 0).unwrap().mac.to_vec()
    } else {
        vec![0; 32]
    };
    let mut upstream = response_with_options(count, &[0, 11, 0, 2, 0, 100]);
    upstream[3] |= 0x20;
    key.sign(&mut upstream, NOW, 300, Some(&mac)).unwrap();
    (query, upstream, mac)
}

// RFC 8945 §5.5: a signed Response relayed to a signed Query is passed on unchanged.
#[test]
fn relayed_signed_response_is_unchanged() {
    for (qtype, sign_query) in [(1, true), (249, false)] {
        let (query, upstream, mac) = signed_exchange(qtype, sign_query, 1);
        let response = finished(&query, Protocol::Udp, upstream.clone());
        assert_eq!(response, upstream, "{qtype}");
        tsig_key().verify(&response, NOW, Some(&mac), 0).unwrap();
    }
}

// RFC 8945 §5.3: a forwarder without the key answers an oversized signed Response with TC so the
// client retries over TCP, where the signed Response fits.
#[test]
fn oversized_relayed_signed_response_is_truncated_to_the_question_and_opt() {
    let (query, upstream, _) = signed_exchange(1, true, 8);
    let response = finished(&query, Protocol::Udp, upstream.clone());
    let message = Message::parse(&response).unwrap();
    assert!(response.len() <= 1232);
    assert!(message.tc());
    assert!(!message.ad());
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(message.question_count(), 1);
    assert_eq!(message.answer_count(), 0);
    assert_eq!(message.additional_count(), 1);
    assert!(message.opt().is_some());
    assert_eq!(finished(&query, Protocol::Tcp, upstream.clone()), upstream);
}
