#![forbid(unsafe_code)]
#![cfg(all(
    feature = "plugin-file",
    feature = "plugin-tls",
    feature = "plugin-transfer"
))]

use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives, servers};
use pharos_proto::{Class, EdnsOption, Message, MessageBuilder, Name, NameRef, Rcode, Type};
use pharos_server::{
    Action, Handler, Listener, Protocol,
    tls::{ClientOptions, ClientStream, ServerName, ServerTls, TlsConnector, client_config},
};
#[cfg(feature = "plugin-forward")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{io, net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{Duration, timeout},
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/tls");
const ZONE: &str = "$ORIGIN example.org.\n\
    @ 60 IN SOA ns.example.org. admin.example.org. 2 3600 600 86400 60\n\
    @ 60 IN NS ns.example.org.\n\
    ns 60 IN A 192.0.2.53\n";

// The `tls://example.org` Server of a Server Block with these Directives next to `tls`.
fn server(directives_text: &str) -> impl Handler {
    let text = format!(
        "tls://example.org:0 {{\n tls {FIXTURES}/server.pem {FIXTURES}/server.key.pem\n \
         {directives_text}\n}}"
    );
    let blocks = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let (mut servers, _) = servers(blocks).unwrap();
    servers.drain().next().unwrap().1
}

async fn listen(handler: impl Handler) -> Listener {
    Listener::bind_tls("127.0.0.1:0".parse().unwrap(), handler)
        .await
        .unwrap()
}

fn zone_file() -> tempfile::NamedTempFile {
    let zone = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(zone.path(), ZONE).unwrap();
    zone
}

fn transfer_directives(zone: &tempfile::NamedTempFile) -> String {
    format!("file {}\n transfer {{\n to *\n }}", zone.path().display())
}

async fn primary() -> (Listener, tempfile::NamedTempFile) {
    let zone = zone_file();
    (listen(server(&transfer_directives(&zone))).await, zone)
}

// A transfer is relayed or served over XoT and refused on the same Listener without ALPN "dot".
async fn assert_transfer_needs_xot(address: SocketAddr) {
    let (rcode, _, ede) = ask(address, &[b"dot"], Type::AXFR, true).await;
    assert_eq!((rcode, ede), (Rcode::NOERROR, None));
    assert_eq!(
        ask(address, &[], Type::AXFR, true).await,
        (Rcode::REFUSED, 0, Some(21))
    );
}

async fn connect(address: SocketAddr, alpn: &[&[u8]]) -> io::Result<ClientStream<TcpStream>> {
    let mut config = (*client_config(&ClientOptions {
        ca: Some(format!("{FIXTURES}/ca.pem").into()),
        identity: None,
    })
    .unwrap())
    .clone();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(address).await?,
        )
        .await
}

fn query(qtype: Type, edns: bool) -> Vec<u8> {
    let name: Name = "example.org.".parse().unwrap();
    let mut wire = Vec::new();
    let mut builder = MessageBuilder::new(&mut wire, 512, 7, 0).unwrap();
    builder
        .question(NameRef::parse(name.as_wire(), 0).unwrap(), qtype, Class::IN)
        .unwrap();
    let _ = builder.finish();
    if qtype == Type::IXFR {
        // RFC 1995 §3: the client's SOA, serial 1, in Authority.
        wire[9] = 1;
        wire.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 0, 0, 22, 0, 0]);
        for field in [1_u32, 0, 0, 0, 0] {
            wire.extend_from_slice(&field.to_be_bytes());
        }
    }
    if edns {
        wire[11] = 1;
        wire.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
    }
    wire
}

async fn exchange(stream: &mut ClientStream<TcpStream>, query: &[u8]) -> Vec<u8> {
    stream.write_u16(query.len() as u16).await.unwrap();
    stream.write_all(query).await.unwrap();
    stream.flush().await.unwrap();
    let length = timeout(Duration::from_secs(3), stream.read_u16())
        .await
        .unwrap()
        .unwrap();
    let mut response = vec![0; length.into()];
    stream.read_exact(&mut response).await.unwrap();
    response
}

// RCODE, Answer count and EDE INFO-CODE of one exchange on a new connection.
async fn ask(
    address: SocketAddr,
    alpn: &[&[u8]],
    qtype: Type,
    edns: bool,
) -> (Rcode, u16, Option<u16>) {
    let mut stream = connect(address, alpn).await.unwrap();
    let wire = exchange(&mut stream, &query(qtype, edns)).await;
    let message = Message::parse(&wire).unwrap();
    let ede = message.opt().and_then(|opt| {
        opt.options().iter().find_map(|option| match option {
            EdnsOption::ExtendedError { info_code, .. } => Some(info_code),
            _ => None,
        })
    });
    (message.rcode(), message.answer_count(), ede)
}

// RFC 9103 §7.1, §7.8: a transfer needs ALPN "dot"; other TLS traffic refused gets EDE 21.
#[tokio::test]
async fn transfer_over_tls_without_alpn_dot_is_refused() {
    let (listener, _zone) = primary().await;
    let address = listener.local_addr();
    for qtype in [Type::AXFR, Type::IXFR] {
        let (rcode, answers, ede) = ask(address, &[b"dot"], qtype, true).await;
        assert_eq!((rcode, ede), (Rcode::NOERROR, None), "{qtype:?}");
        assert!(answers > 0, "{qtype:?}");
        assert_eq!(
            ask(address, &[], qtype, true).await,
            (Rcode::REFUSED, 0, Some(21)),
            "{qtype:?}"
        );
    }
    // RFC 6891 §7: no OPT in the Query, so no EDE.
    assert_eq!(
        ask(address, &[], Type::AXFR, false).await,
        (Rcode::REFUSED, 0, None)
    );
    // Ordinary DoT clients send no ALPN and keep working.
    assert_eq!(
        ask(address, &[], Type::SOA, true).await,
        (Rcode::NOERROR, 1, None)
    );
    listener.shutdown().await.unwrap();
}

// RFC 7301 §3.2: the Listener selects "dot" and refuses an offer it shares nothing with.
#[tokio::test]
async fn tls_listener_negotiates_alpn_dot() {
    let (listener, _zone) = primary().await;
    let address = listener.local_addr();
    let stream = connect(address, &[b"foo", b"dot"]).await.unwrap();
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"dot"[..]));
    let error = connect(address, &[b"h2"]).await.err().unwrap();
    assert!(
        error.to_string().contains("NoApplicationProtocol"),
        "{error}"
    );
    listener.shutdown().await.unwrap();
}

// A Handler that forwards only what answering a Query needs, and so none of the optional hooks.
struct Wrapped<H>(H);

impl<H: Handler> Handler for Wrapped<H> {
    fn tls(&self) -> Option<ServerTls> {
        self.0.tls()
    }
    async fn handle(
        &self,
        query: &[u8],
        peer: SocketAddr,
        protocol: Protocol,
        response: &mut Vec<u8>,
    ) -> Action {
        self.0.handle(query, peer, protocol, response).await
    }
}

#[tokio::test]
async fn a_wrapped_server_refuses_transfers_without_xot() {
    let zone = zone_file();
    let listener = listen(Wrapped(server(&transfer_directives(&zone)))).await;
    assert_transfer_needs_xot(listener.local_addr()).await;
    listener.shutdown().await.unwrap();
}

#[cfg(feature = "plugin-erratic")]
#[tokio::test]
async fn erratic_does_not_stream_a_transfer_without_xot() {
    let listener = listen(server("erratic {\n drop 0\n }")).await;
    assert_transfer_needs_xot(listener.local_addr()).await;
    listener.shutdown().await.unwrap();
}

#[cfg(feature = "plugin-forward")]
#[tokio::test]
async fn forward_does_not_relay_a_transfer_without_xot() {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = upstream.local_addr().unwrap();
    let transfers = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&transfers);
    // Echoes every Query as its Response and counts the AXFR Queries.
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let count = Arc::clone(&count);
            tokio::spawn(async move {
                let mut wire = [0; 512];
                while let Ok(len) = stream.read_u16().await {
                    let query = &mut wire[..usize::from(len)];
                    stream.read_exact(query).await.unwrap();
                    let parsed = Message::parse(query).unwrap();
                    if parsed.questions().any(|q| q.qtype == Type::AXFR) {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    query[2] |= 0x80;
                    stream.write_u16(len).await.unwrap();
                    stream.write_all(query).await.unwrap();
                }
            });
        }
    });
    let listener = listen(server(&format!("forward . {address}"))).await;
    assert_transfer_needs_xot(listener.local_addr()).await;
    assert_eq!(transfers.load(Ordering::SeqCst), 1);
    listener.shutdown().await.unwrap();
}

// The refusal counts like the other Responses sent before Plugin dispatch.
#[cfg(feature = "plugin-prometheus")]
#[tokio::test]
async fn a_refused_transfer_is_counted_as_dropped() {
    let zone = zone_file();
    let text = format!(
        "tls://example.org:0 {{\n tls {FIXTURES}/server.pem {FIXTURES}/server.key.pem\n \
         prometheus 127.0.0.1:0\n {}\n}}",
        transfer_directives(&zone)
    );
    let blocks = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let (mut servers, _) = servers(blocks).unwrap();
    let server = servers.drain().next().unwrap().1;
    let registry = server.metrics().clone();
    let listener = listen(server).await;
    let refused = ask(listener.local_addr(), &[], Type::AXFR, true).await;
    assert_eq!(refused, (Rcode::REFUSED, 0, Some(21)));
    let mut metrics = String::new();
    registry.encode(&mut metrics);
    assert!(
        metrics.lines().any(|line| {
            line.contains("dns_responses_total")
                && line.contains("rcode=\"REFUSED\"")
                && line.contains("zone=\"dropped\"")
        }),
        "{metrics}"
    );
    listener.shutdown().await.unwrap();
}
