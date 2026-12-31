//! A TSIG exchange with OPT between a client and an Upstream that share a key Pharos does not have.

use std::net::Ipv4Addr;

use pharos_proto::{
    Class, Message, MessageBuilder, Name, NameRef, Section, TsigAlgorithm, TsigKey, Type,
};
use pharos_server::{Handler, Listener};
use tokio::net::UdpSocket;

// Unlike what Pharos advertises, so a rewritten OPT shows.
const UPSTREAM_PAYLOAD_SIZE: u16 = 1400;

fn key() -> TsigKey {
    TsigKey::new(
        "key.example.".parse().unwrap(),
        TsigAlgorithm::Sha256,
        b"secret",
    )
}

fn now() -> u64 {
    std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()
}

fn message(id: u16, flags: u16, payload_size: u16, answer: Option<Ipv4Addr>) -> Vec<u8> {
    let name: Name = "www.example.org.".parse().unwrap();
    let name = NameRef::parse(name.as_wire(), 0).unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, id, flags).unwrap();
    builder.question(name, Type::A, Class::IN).unwrap();
    if let Some(address) = answer {
        builder
            .record(
                Section::Answer,
                name,
                Type::A,
                Class::IN,
                30,
                &address.octets(),
            )
            .unwrap();
    }
    builder
        .record(
            Section::Additional,
            NameRef::parse(&[0], 0).unwrap(),
            Type::OPT,
            Class(payload_size),
            0,
            &[],
        )
        .unwrap();
    let _ = builder.finish();
    wire
}

/// The Upstream: verifies the Query's MAC and signs a Response with OPT.
pub(crate) fn respond(query: &[u8]) -> Vec<u8> {
    let mac = key().verify(query, now(), None, 0).unwrap().mac.to_vec();
    let id = Message::parse(query).unwrap().id();
    let mut wire = message(
        id,
        0x8180,
        UPSTREAM_PAYLOAD_SIZE,
        Some(Ipv4Addr::new(192, 0, 2, 1)),
    );
    key().sign(&mut wire, now(), 300, Some(&mac)).unwrap();
    wire
}

/// The client: a signed Query through a Pharos Listener, then a check of the Response's MAC.
// RFC 8945 §5.5: the client of a forwarder can verify the Upstream's MAC.
pub(crate) async fn verify_through_listener(server: impl Handler) {
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), server)
        .await
        .unwrap();
    let mut query = message(0x4242, 0x0100, 1232, None);
    key().sign(&mut query, now(), 300, None).unwrap();
    let mac = key().verify(&query, now(), None, 0).unwrap().mac.to_vec();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&query, listener.local_addr()).await.unwrap();
    let mut response = vec![0; 1232];
    let len = socket.recv(&mut response).await.unwrap();
    response.truncate(len);

    key().verify(&response, now(), Some(&mac), 0).unwrap();
    let response = Message::parse(&response).unwrap();
    assert_eq!(response.id(), 0x4242);
    assert_eq!(response.answer_count(), 1);
    assert_eq!(
        response.opt().unwrap().udp_payload_size(),
        UPSTREAM_PAYLOAD_SIZE
    );
}
