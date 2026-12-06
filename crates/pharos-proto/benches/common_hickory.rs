// Shared fixtures for the pharos-proto vs hickory-proto comparison.
use hickory_proto::op::{Message as HMessage, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name as HName, RData, Record, RecordType};
use pharos_proto::{Class, MessageBuilder, NameRef, Section, Type};

// RFC 1035 §4.1.1: The DNS header carries identifier, flags, and section counts.
// RFC 1035 §4.1.2: A Question carries QNAME, QTYPE, and QCLASS.
pub const QUERY: &[u8] =
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\0\x00\x01\x00\x01";

pub fn pharos_response() -> Vec<u8> {
    let name = NameRef::parse(QUERY, 12).unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 0x1234, 0x8180).unwrap();
    // RFC 1035 §3.2.5: QCLASS value 1 selects the Internet class.
    // RFC 1035 §§3.2.2-3.2.3: QTYPE value 1 identifies the A record type.
    builder.question(name, Type(1), Class(1)).unwrap();
    for i in 0..5 {
        // RFC 1035 §3.2.2: TYPE value 1 identifies an A record.
        builder
            // RFC 1035 §4.1.3: An RR carries NAME, TYPE, CLASS, TTL, RDLENGTH, and RDATA.
            .record(
                Section::Answer,
                name,
                Type(1),
                // RFC 1035 §3.2.4: CLASS value 1 identifies the Internet class.
                Class(1),
                60,
                // RFC 1035 §3.4.1: A record RDATA carries one 32-bit Internet address.
                &[192, 0, 2, i],
            )
            .unwrap();
    }
    let _ = builder.finish();
    wire
}

pub fn hickory_name() -> HName {
    HName::from_ascii("www.example.com.").unwrap()
}

// RFC 1035 §§4.1.1-4.1.2: A response header precedes its Question section.
pub fn hickory_response(name: &HName) -> HMessage {
    let mut msg = HMessage::response(0x1234, OpCode::Query);
    msg.add_query(Query::query(name.clone(), RecordType::A));
    for i in 0..5 {
        // RFC 1035 §§3.4.1,4.1.3: Each Answer is an A record with 32-bit address RDATA.
        msg.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A::new(192, 0, 2, i)),
        ));
    }
    msg
}
