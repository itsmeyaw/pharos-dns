#![forbid(unsafe_code)]

use std::{
    alloc::System,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};

use pharos_server::{
    Action, Handler, ListenerKey, ListenerRegistry, Protocol, Transport,
    tls::{ClientAuth, ClientOptions, ServerOptions, ServerTls, client_config},
};
use quinn::{ClientConfig, Connection, Endpoint, crypto::rustls::QuicClientConfig};
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

const AT_ONCE: u8 = 0;
const AFTER_WAITING: u8 = 1;

struct Doq {
    tls: ServerTls,
    mode: Arc<AtomicU8>,
}

impl Handler for Doq {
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
        if self.mode.load(Ordering::Relaxed) == AFTER_WAITING {
            tokio::task::yield_now().await;
        }
        response.extend_from_slice(query);
        Action::Respond
    }
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/tls")
        .join(name)
}

async fn connect(address: SocketAddr) -> (Endpoint, Connection) {
    let tls = client_config(&ClientOptions {
        ca: Some(fixture("ca.pem")),
        identity: None,
    })
    .unwrap();
    let mut tls = (*tls).clone();
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    let connection = endpoint
        .connect(address, "localhost")
        .unwrap()
        .await
        .unwrap();
    (endpoint, connection)
}

/// The allocations per Query of `count` Queries sent one after another.
async fn measure(connection: &Connection, count: u32) -> f64 {
    // RFC 9250 §4.2: a two-octet length, then `. NS` with Message ID zero.
    const QUERY: &[u8] = b"\0\x11\0\0\x01\0\0\x01\0\0\0\0\0\0\0\0\x02\0\x01";
    let before = GLOBAL.stats();
    for _ in 0..count {
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        send.write_all(QUERY).await.unwrap();
        send.finish().unwrap();
        let _ = recv.read_to_end(64).await;
    }
    let after = GLOBAL.stats();
    (after.allocations - before.allocations) as f64 / f64::from(count)
}

// A separate test process and one runtime thread isolate allocation counts.
// RFC 9250 §4.4: watching a waiting Query for a failed connection costs no allocation.
#[tokio::test(flavor = "current_thread")]
async fn a_waiting_query_costs_no_extra_allocation() {
    let mode = Arc::new(AtomicU8::new(AT_ONCE));
    let key = ListenerKey {
        transport: Transport::Quic,
        address: "127.0.0.1:0".parse().unwrap(),
    };
    let tls = ServerTls::load(&ServerOptions {
        cert: fixture("server.pem"),
        key: fixture("server.key.pem"),
        ca: None,
        client_auth: ClientAuth::NoCert,
        keylog: None,
    })
    .unwrap();
    let mut listeners = ListenerRegistry::default();
    let handler = Doq {
        tls,
        mode: Arc::clone(&mode),
    };
    listeners
        .apply(std::collections::HashMap::from([(key, handler)]))
        .await
        .unwrap();
    let address = listeners.get(&key).unwrap().local_addr();
    let (_endpoint, connection) = connect(address).await;
    measure(&connection, 2000).await;
    let at_once = measure(&connection, 2000).await;
    mode.store(AFTER_WAITING, Ordering::Relaxed);
    measure(&connection, 500).await;
    let waiting = measure(&connection, 2000).await;
    // quinn's own count per Query is not ours to fix; only the difference is.
    assert_eq!((waiting - at_once).round(), 0.0, "{at_once} then {waiting}");
    listeners.shutdown().await.unwrap();
}
