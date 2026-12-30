#![forbid(unsafe_code)]

use pharos_proto::{Message, Rcode};
use pharos_server::{Admission, admit, admit_with_update};

fn valid() -> Vec<u8> {
    vec![
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
    ]
}

#[test]
fn rejects_invalid_queries_and_honors_class_flag() {
    let mut response = Vec::with_capacity(512);
    // RFC 5625 §6.3: packets shorter than a DNS header are dropped, never answered.
    for len in 0..12 {
        assert!(matches!(
            admit(&[0xff; 12][..len], false, &mut response),
            Admission::Drop
        ));
    }
    let mut wire = valid();
    wire[2] = 0x10;
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    assert_eq!(&response[..2], &[0x12, 0x34]);
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::NOTIMP);
    wire = valid();
    wire.truncate(15);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    assert_eq!(&response[..2], &[0x12, 0x34]);
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::FORMERR);
    wire = valid();
    *wire.last_mut().unwrap() = 3;
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    assert_eq!(&response[..2], &[0x12, 0x34]);
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::REFUSED);
    assert!(matches!(
        admit(&wire, true, &mut response),
        Admission::Query(_)
    ));
}

// RFC 5936 §2.1.1: an AXFR Query has one Question; more than one never reaches a Plugin.
#[test]
fn axfr_query_with_two_questions_is_formerr_before_chain() {
    let mut wire = valid();
    wire[5] = 2;
    wire[16] = 252;
    wire.extend_from_slice(&[1, b'a', 0, 0, 252, 0, 1]);
    let mut response = Vec::with_capacity(512);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::FORMERR);
}

#[test]
fn bad_edns_version_is_answered_before_chain() {
    let mut wire = valid();
    wire[11] = 1;
    wire.extend_from_slice(&[0, 0, 41, 4, 208, 0, 1, 0x80, 0, 0, 0]);
    let mut response = Vec::with_capacity(512);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::BADVERS);
}

#[test]
fn accepts_zero_question_queries_and_ignores_reserved_z() {
    let mut wire = valid();
    wire[5] = 0;
    let mut response = Vec::with_capacity(512);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Query(_)
    ));

    let mut wire = valid();
    wire[3] |= 0x40;
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Query(_)
    ));
}

#[test]
fn error_responses_copy_only_rd_cd_and_keep_opcode() {
    let mut wire = valid();
    wire[2..4].copy_from_slice(&0x03b0_u16.to_be_bytes());
    wire[5] = 2;
    let mut response = Vec::with_capacity(512);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.flags() & 0x03b0, 0x0110);

    let mut wire = valid();
    wire[2] = 0x10;
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.opcode().0, 2);
}

#[test]
fn error_response_includes_opt_for_unsupported_opcode_and_bad_options() {
    let mut wire = valid();
    wire[2] = 0x18;
    wire[11] = 1;
    wire.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    let mut response = Vec::with_capacity(512);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.rcode(), Rcode::NOTIMP);
    assert!(message.opt().is_some());
    assert_eq!(message.question_count(), 1);

    let mut wire = valid();
    wire[11] = 1;
    wire.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 1, 0xff]);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.rcode(), Rcode::FORMERR);
    assert!(message.opt().is_some());
}

#[test]
fn notify_ignores_authority_and_additional_sections() {
    let mut wire = valid();
    wire[2..4].copy_from_slice(&0x2000_u16.to_be_bytes());
    wire[7] = 2;
    wire[9] = 20;
    wire[11] = 20;
    for _ in 0..2 {
        wire.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1]);
    }
    wire.push(0xff);
    let mut response = Vec::with_capacity(512);
    let Admission::Query(query) = admit(&wire, false, &mut response) else {
        panic!("valid NOTIFY must reach the handler")
    };
    assert_eq!(query.answer_count(), 2);
    assert_eq!(query.authority_count(), 0);
    assert_eq!(query.additional_count(), 0);
}

#[test]
fn notify_ignores_valid_authority_and_additional_records() {
    let mut wire = valid();
    wire[2..4].copy_from_slice(&0x2000_u16.to_be_bytes());
    wire[8..12].copy_from_slice(&[0, 1, 0, 1]);
    for address in [[192, 0, 2, 1], [192, 0, 2, 2]] {
        wire.extend_from_slice(&[
            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, address[0], address[1], address[2],
            address[3],
        ]);
    }
    let mut response = Vec::with_capacity(512);
    let Admission::Query(query) = admit(&wire, false, &mut response) else {
        panic!("valid NOTIFY must reach the handler")
    };
    assert_eq!(query.authority_count(), 0);
    assert_eq!(query.additional_count(), 0);
    assert_eq!(query.authorities().count(), 0);
    assert_eq!(query.additionals().count(), 0);
}

// RFC 6891 §6.1.1: more than one OPT is FORMERR; RFC 1996 §3.9 does not exempt NOTIFY.
#[test]
fn notify_with_two_opt_records_is_a_format_error() {
    let mut wire = valid();
    wire[2..4].copy_from_slice(&0x2000_u16.to_be_bytes());
    wire[11] = 2;
    for _ in 0..2 {
        wire.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    }
    let mut response = Vec::with_capacity(512);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.rcode(), Rcode::FORMERR);
    assert!(message.opt().is_some());
}

#[test]
fn notify_requires_a_question_but_allows_multiple_questions() {
    let mut response = Vec::with_capacity(512);
    let mut wire = valid();
    wire[2..4].copy_from_slice(&0x2000_u16.to_be_bytes());
    wire[4..6].copy_from_slice(&0_u16.to_be_bytes());
    wire.truncate(12);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::FORMERR);

    wire = valid();
    wire[2..4].copy_from_slice(&0x2000_u16.to_be_bytes());
    wire[4..6].copy_from_slice(&2_u16.to_be_bytes());
    let question = wire[12..].to_vec();
    wire.extend_from_slice(&question);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Query(_)
    ));
}

#[test]
fn rejects_tsig_before_final_additional_record() {
    let mut wire = valid();
    wire[10..12].copy_from_slice(&2_u16.to_be_bytes());
    wire.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
    wire.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1]);
    let mut response = Vec::with_capacity(512);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::FORMERR);
}

#[test]
fn dso_unidirectional_messages_are_suppressed_and_dso_errors_clear_reserved_bits() {
    let mut wire = [0, 0, 0x30, 0x30, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut response = Vec::with_capacity(512);
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Drop
    ));

    wire[1] = 1;
    wire[5] = 1;
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.id(), 1);
    assert_eq!(message.flags(), 0xb001);

    wire[5] = 0;
    assert!(matches!(
        admit(&wire, false, &mut response),
        Admission::Respond
    ));
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.rcode(), Rcode::NOTIMP);
    assert_eq!(message.flags(), 0xb004);
}

#[test]
fn malformed_update_formerr_preserves_opcode() {
    let mut wire = valid();
    wire[2] = 0x28;
    wire[5] = 2;
    let mut response = Vec::with_capacity(512);
    assert!(matches!(
        admit_with_update(&wire, false, true, &mut response),
        Admission::Respond
    ));
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.opcode().0, 5);
    assert_eq!(message.rcode(), Rcode::FORMERR);
}

#[test]
fn malformed_update_without_enabled_handler_returns_notimp() {
    let mut wire = valid();
    wire[2] = 0x28;
    wire[5] = 2;
    let mut response = Vec::with_capacity(512);
    assert!(matches!(
        admit_with_update(&wire, false, false, &mut response),
        Admission::Respond
    ));
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.opcode().0, 5);
    assert_eq!(message.rcode(), Rcode::NOTIMP);
}

const OPT: [u8; 11] = [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0];

/// `valid()` with opcode, QCLASS, Question count and an OPT of the given version.
fn edns_query(opcode: u8, qtype: u8, qclass: u8, questions: u8, version: u8) -> Vec<u8> {
    let mut wire = valid();
    wire[2] = opcode << 3;
    wire[16] = qtype;
    wire[18] = qclass;
    wire[5] = questions;
    wire[11] = 1;
    let question = wire[12..].to_vec();
    for _ in 1..questions {
        wire.extend_from_slice(&question);
    }
    wire.extend_from_slice(&OPT);
    let version_offset = wire.len() - 5;
    wire[version_offset] = version;
    wire
}

fn rejection(wire: &[u8]) -> Vec<u8> {
    let mut response = Vec::with_capacity(512);
    assert!(matches!(
        admit(wire, false, &mut response),
        Admission::Respond
    ));
    response
}

// RFC 6891 §6.1.1: every Response to a Query with OPT includes an OPT.
#[test]
fn admission_errors_to_edns_queries_include_opt() {
    for (label, wire, rcode) in [
        ("class", edns_query(0, 1, 3, 1, 0), Rcode::REFUSED),
        ("opcode", edns_query(2, 1, 1, 1, 0), Rcode::NOTIMP),
        ("update", edns_query(5, 6, 1, 1, 0), Rcode::NOTIMP),
        ("questions", edns_query(0, 1, 1, 2, 0), Rcode::FORMERR),
    ] {
        let response = rejection(&wire);
        let message = Message::parse(&response).unwrap();
        assert_eq!(message.rcode(), rcode, "{label}");
        assert!(message.opt().is_some(), "{label}");
    }
}

// RFC 6891 §6.1.3: an unsupported EDNS version gets BADVERS before any other check.
#[test]
fn unsupported_edns_version_gets_badvers_before_other_checks() {
    for (label, wire) in [
        ("class", edns_query(0, 1, 3, 1, 1)),
        ("tkey", edns_query(0, 249, 255, 1, 1)),
        ("opcode", edns_query(2, 1, 1, 1, 1)),
        ("update", edns_query(5, 6, 1, 1, 1)),
        ("notify", edns_query(4, 6, 1, 1, 1)),
        ("notify class", edns_query(4, 6, 3, 1, 1)),
        ("questions", edns_query(0, 1, 1, 2, 1)),
    ] {
        let response = rejection(&wire);
        let message = Message::parse(&response).unwrap();
        assert_eq!(message.rcode(), Rcode::BADVERS, "{label}");
        assert_eq!(message.opt().unwrap().version(), 0, "{label}");
        assert!(message.question_count() <= 1, "{label}");
    }
}

// RFC 6891 §7: an OPT that cannot be processed is FORMERR, and the Response includes an OPT.
#[test]
fn malformed_opt_is_formerr_with_opt_for_every_opcode() {
    for opcode in [0, 4, 5] {
        // An option whose length runs past the RDATA.
        let mut bad_option = edns_query(opcode, 6, 1, 1, 0);
        *bad_option.last_mut().unwrap() = 4;
        bad_option.extend_from_slice(&[0, 3, 0, 9]);
        // An OPT whose RDLENGTH runs past the Message.
        let mut truncated = edns_query(opcode, 6, 1, 1, 0);
        *truncated.last_mut().unwrap() = 4;
        // RFC 1996 §3.9: a NOTIFY's unreadable Additional record is ignored, OPT or not.
        let readable = if opcode == 4 { 1 } else { 2 };
        for wire in [bad_option, truncated].into_iter().take(readable) {
            let mut response = Vec::with_capacity(512);
            assert!(matches!(
                admit_with_update(&wire, false, true, &mut response),
                Admission::Respond
            ));
            let message = Message::parse(&response).unwrap();
            assert_eq!(message.rcode(), Rcode::FORMERR, "opcode {opcode}");
            assert!(message.opt().is_some(), "opcode {opcode}");
        }
    }
}

// RFC 9619 §4: QDCOUNT above one is FORMERR; no Question is echoed, as in BIND and CoreDNS.
#[test]
fn over_count_query_is_formerr_without_a_question() {
    let mut wire = valid();
    wire[5] = 2;
    wire.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
    for wire in [wire, edns_query(0, 1, 1, 2, 0)] {
        let response = rejection(&wire);
        let message = Message::parse(&response).unwrap();
        assert_eq!(message.rcode(), Rcode::FORMERR);
        assert_eq!(message.question_count(), 0);
    }
}
