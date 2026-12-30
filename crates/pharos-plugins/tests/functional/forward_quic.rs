#![forbid(unsafe_code)]
#![cfg(feature = "plugin-forward")]

use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives};
use pharos_proto::{Message, Name, Rcode, TsigAlgorithm, TsigKey};
use pharos_server::{
    Action, Context, Handler, ListenerKey, ListenerRegistry, Metadata, Outcome, Protocol,
    Transport,
    tls::{ClientAuth, ServerOptions, ServerTls},
};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const QUERY: &[u8] = b"\x12\x34\x01\x00\x00\x01\0\0\0\0\0\0\x03www\x07example\x03com\0\0\x01\0\x01";
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/tls");

/// Answers every Query with itself, flagged as a Response that claims authenticated data.
struct Answer {
    tls: ServerTls,
    served: Arc<AtomicUsize>,
}

impl Handler for Answer {
    fn tls(&self) -> Option<ServerTls> {
        Some(self.tls.clone())
    }

    async fn handle(
        &self,
        query: &[u8],
        _: SocketAddr,
        _: Protocol,
        response: &mut Vec<u8>,
    ) -> Action {
        // RFC 9250 §4.2.1: a DoQ Query reaches the server with Message ID zero.
        assert_eq!(&query[..2], &[0, 0]);
        self.served.fetch_add(1, Ordering::SeqCst);
        response.extend_from_slice(query);
        response[2] |= 0x80;
        // RFC 4035 §3.2.3: an upstream sets AD on validated data.
        response[3] |= 0x20;
        Action::Respond
    }
}

// RFC 9250 §5.3: the Pharos `quic://` Listener is the DoQ Upstream.
// RFC 9250 §§4.1–4.2: DoQ negotiates "doq" and uses one QUIC stream per DNS transaction.
async fn doq_server() -> (SocketAddr, Arc<AtomicUsize>, ListenerRegistry) {
    let tls = ServerTls::load(&ServerOptions {
        cert: format!("{FIXTURES}/server.pem").into(),
        key: format!("{FIXTURES}/server.key.pem").into(),
        ca: None,
        client_auth: ClientAuth::NoCert,
        keylog: None,
    })
    .unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let key = || ListenerKey {
        transport: pharos_server::Transport::Quic,
        address: "127.0.0.1:0".parse().unwrap(),
    };
    let mut listeners = ListenerRegistry::default();
    listeners
        .apply(HashMap::from([(
            key(),
            Answer {
                tls,
                served: Arc::clone(&served),
            },
        )]))
        .await
        .unwrap();
    let address = listeners.get(&key()).unwrap().local_addr();
    (address, served, listeners)
}

fn chain(text: &str) -> Chain {
    let blocks = parse("Corefile", text).unwrap();
    configure::<Chain>(&blocks, directives())
        .unwrap()
        .remove(0)
        .config
}

async fn run(chain: &Chain) -> (Outcome, Vec<u8>) {
    run_query(chain, QUERY).await
}

async fn run_query(chain: &Chain, query: &[u8]) -> (Outcome, Vec<u8>) {
    let domain: Name = ".".parse().unwrap();
    let mut response = Vec::with_capacity(65535);
    let mut slots = [];
    let mut context = Context {
        query: Message::parse(query).unwrap(),
        client: "127.0.0.1:1000".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    let outcome = chain.serve(&mut context).await;
    (outcome, response)
}

// RFC 9250 §5.5.1: clients SHOULD reuse a persistent QUIC connection for many transactions.
#[tokio::test]
async fn forwards_over_quic_and_reuses_the_connection() {
    let (address, served, listeners) = doq_server().await;
    let chain = chain(&format!(
        ".:0 {{\n forward . quic://{address} {{\n  tls {FIXTURES}/ca.pem\n  tls_servername localhost\n }}\n}}"
    ));
    for _ in 0..3 {
        let (outcome, response) = run(&chain).await;
        assert_eq!(outcome, Outcome::Response);
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.rcode(), Rcode::NOERROR);
        // RFC 9250 §4.2.1: the client's own Message ID returns.
        assert_eq!(response.id(), 0x1234);
        // Issue #110: AD from an upstream is dropped even over an authenticated channel.
        assert!(!response.ad());
    }
    assert_eq!(served.load(Ordering::SeqCst), 3);
    listeners.shutdown().await.unwrap();
}

// CoreDNS v1.15.0 plugin/forward/README: `force_tcp` and `prefer_udp` do not change a DoQ upstream.
#[tokio::test]
async fn force_tcp_does_not_change_a_quic_upstream() {
    let (address, served, listeners) = doq_server().await;
    let chain = chain(&format!(
        ".:0 {{\n forward . quic://{address}%localhost {{\n  tls {FIXTURES}/ca.pem\n  force_tcp\n }}\n}}"
    ));
    let (outcome, _) = run(&chain).await;
    assert_eq!(outcome, Outcome::Response);
    assert_eq!(served.load(Ordering::SeqCst), 1);
    listeners.shutdown().await.unwrap();
}

// CoreDNS v1.15.0 plugin/forward/setup.go: the endpoint zone and `tls_servername` select the verified name.
// RFC 9525 §§6.1.1, 6.3, 6.6: verify the DNS reference identifier against the certificate.
#[tokio::test]
async fn quic_server_name_selects_the_verified_name() {
    let (address, served, listeners) = doq_server().await;
    let ip = address.ip();
    let port = address.port();
    for (name, ok) in [("localhost", true), ("wrong.example", false)] {
        for forward in [
            format!("forward . quic://{ip}%{name}:{port} {{\n  tls {FIXTURES}/ca.pem\n }}"),
            format!(
                "forward . quic://{address} {{\n  tls {FIXTURES}/ca.pem\n  tls_servername {name}\n }}"
            ),
        ] {
            let chain = chain(&format!(".:0 {{\n {forward}\n}}"));
            let (outcome, response) = run(&chain).await;
            let rcode =
                (outcome == Outcome::Response).then(|| Message::parse(&response).unwrap().rcode());
            assert_eq!(
                rcode == Some(Rcode::NOERROR),
                ok,
                "{name}: {outcome:?} {rcode:?}"
            );
        }
    }
    assert_eq!(served.load(Ordering::SeqCst), 2);
    listeners.shutdown().await.unwrap();
}

// Two signed Queries DoQ cannot carry: TSIG with edns-tcp-keepalive (RFC 9250 §5.5.2) and SIG(0) (§4.2.1).
fn uncarriable() -> [Vec<u8>; 2] {
    // OPT with an empty edns-tcp-keepalive option.
    let mut tsig = QUERY.to_vec();
    tsig[11] = 1;
    tsig.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 4, 0, 11, 0, 0]);
    let key = TsigKey::new(
        "key.example.".parse().unwrap(),
        TsigAlgorithm::Sha256,
        b"secret",
    );
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    key.sign(&mut tsig, now, 300, None).unwrap();
    // RFC 2931 §3.1: a root SIG RR with Type Covered 0, a root signer and four signature octets.
    let mut sig0 = QUERY.to_vec();
    sig0[11] = 1;
    sig0.extend_from_slice(&[0, 0, 24, 0, 255, 0, 0, 0, 0, 0, 23]);
    sig0.extend_from_slice(&[0; 19]);
    sig0.extend_from_slice(&[1; 4]);
    [tsig, sig0]
}

// A TCP Upstream that counts how often it gets `expected`, and echoes it or hangs up.
async fn tcp_upstream(expected: Vec<u8>, answers: bool) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut wire = vec![0; usize::from(stream.read_u16().await.unwrap())];
            stream.read_exact(&mut wire).await.unwrap();
            // Health probes are not counted.
            if wire != expected {
                continue;
            }
            count.fetch_add(1, Ordering::SeqCst);
            if answers {
                wire[2] |= 0x80;
                stream.write_u16(wire.len() as u16).await.unwrap();
                stream.write_all(&wire).await.unwrap();
            }
        }
    });
    (address, seen)
}

fn mixed(upstreams: &str) -> Chain {
    chain(&format!(
        ".:0 {{\n forward . {upstreams} {{\n  tls {FIXTURES}/ca.pem\n  tls_servername localhost\n  policy sequential\n  force_tcp\n }}\n}}"
    ))
}

#[tokio::test]
async fn a_query_doq_cannot_carry_goes_to_the_next_upstream() {
    for query in uncarriable() {
        for doq_first in [true, false] {
            for answers in [true, false] {
                let (doq, served, listeners) = doq_server().await;
                let (tcp, seen) = tcp_upstream(query.clone(), answers).await;
                let chain = mixed(&if doq_first {
                    format!("quic://{doq} {tcp}")
                } else {
                    format!("{tcp} quic://{doq}")
                });
                let (outcome, response) = run_query(&chain, &query).await;
                if answers {
                    assert_eq!(outcome, Outcome::Response, "doq_first: {doq_first}");
                    assert_eq!(response[4..], query[4..]);
                } else {
                    // The error of the Upstream that was tried wins over NOTIMP.
                    assert_eq!(outcome, Outcome::Unanswered(Rcode::SERVFAIL));
                }
                assert_eq!(seen.load(Ordering::SeqCst), 1, "doq_first: {doq_first}");
                assert_eq!(served.load(Ordering::SeqCst), 0);
                // The DoQ Upstream was not marked as failed: it still takes a plain Query.
                if doq_first {
                    assert_eq!(run(&chain).await.0, Outcome::Response);
                    assert_eq!(served.load(Ordering::SeqCst), 1);
                }
                listeners.shutdown().await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn a_query_no_upstream_can_carry_is_notimp() {
    for query in uncarriable() {
        let (doq, served, listeners) = doq_server().await;
        let chain = mixed(&format!("quic://{doq}"));
        let (outcome, _) = run_query(&chain, &query).await;
        assert_eq!(outcome, Outcome::Unanswered(Rcode::NOTIMP));
        assert_eq!(served.load(Ordering::SeqCst), 0);
        listeners.shutdown().await.unwrap();
    }
}

// RFC 5936 §2.2: a transfer is several Messages and `forward` relays one, so DoQ's NOTIMP stands.
#[tokio::test]
async fn a_zone_transfer_does_not_move_past_a_doq_upstream() {
    // AXFR and IXFR, plain and with a SIG(0) that DoQ cannot carry either.
    for qtype in [252_u16, 251] {
        for sig0 in [false, true] {
            let mut query = QUERY.to_vec();
            let end = query.len();
            query[end - 4..end - 2].copy_from_slice(&qtype.to_be_bytes());
            if sig0 {
                query = uncarriable()[1].clone();
                query[end - 4..end - 2].copy_from_slice(&qtype.to_be_bytes());
            }
            let (doq, served, listeners) = doq_server().await;
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let chain = mixed(&format!("quic://{doq} {}", tcp.local_addr().unwrap()));
            let (outcome, _) = run_query(&chain, &query).await;
            assert_eq!(
                outcome,
                Outcome::Unanswered(Rcode::NOTIMP),
                "{qtype} sig0: {sig0}"
            );
            let dialled = tokio::time::timeout(Duration::from_millis(100), tcp.accept()).await;
            assert!(dialled.is_err(), "{qtype} sig0: {sig0}");
            assert_eq!(served.load(Ordering::SeqCst), 0);
            listeners.shutdown().await.unwrap();
        }
    }
}
