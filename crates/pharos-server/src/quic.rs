//! DNS over QUIC (RFC 9250) Listener: one quinn endpoint per `quic://` Listener key.
//!
//! The endpoint and accept loop are generic over [`Handler`] and serve either DoQ or, through
//! [`Kind::Doh3`], the HTTP/3 connections of [`crate::https3`]; DoQ upstream forwarding shares
//! [`bind`] and [`QuicOptions`].

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use pharos_proto::{EdnsOption, Message};
use quinn::{
    AsyncUdpSocket, Connecting, Connection, Endpoint, EndpointConfig, IdleTimeout, ReadError,
    ReadExactError, RecvStream, Runtime, SendStream, ServerConfig, TokioRuntime, TransportConfig,
    VarInt,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use crate::{
    Action, Handler, TcpOptions,
    conn::Pool,
    metrics::TransportStatus,
    pool::{MESSAGE_CAPACITY, Stash},
    proxyproto::quic::Socket,
    tls::ServerTls,
};

// RFC 9250 §4.1: the ALPN token of DoQ is "doq".
pub(crate) const ALPN: &[u8] = b"doq";

// RFC 9250 §4.3: DOQ_NO_ERROR, DOQ_INTERNAL_ERROR and DOQ_PROTOCOL_ERROR are DoQ error codes.
// RFC 9000 §20.2: application error codes are 62-bit integers; DoQ uses 0, 1 and 2.
pub(crate) const NO_ERROR: VarInt = VarInt::from_u32(0);
const INTERNAL_ERROR: VarInt = VarInt::from_u32(1);
pub(crate) const PROTOCOL_ERROR: VarInt = VarInt::from_u32(2);
// RFC 9114 §8.1: H3_EXCESSIVE_LOAD.
const H3_EXCESSIVE_LOAD: VarInt = VarInt::from_u32(0x107);

/// The application protocol a QUIC Listener serves.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Kind {
    /// DNS over QUIC (RFC 9250): one Query per bidirectional stream.
    Doq,
    /// DNS over HTTPS over HTTP/3 (RFC 8484, RFC 9114).
    Doh3,
}

/// Keep at most this many scratch buffer pairs, in at most `MAX_POOLED_BYTES`; a pair may hold a whole
/// 65,535-octet Query and Response.
const MAX_POOLED: usize = 64;
const MAX_POOLED_BYTES: usize = MAX_POOLED * 16 * 1024;

/// quinn reserves state for every stream a peer may open when it accepts a connection.
const MAX_STREAMS: u64 = u16::MAX as u64;

/// RFC 9114 §6.2.1, RFC 9204 §4.2: the control stream and the QPACK encoder and decoder streams.
const MIN_UNI_STREAMS: u64 = 3;

/// One DoQ Message is at most 65535 octets plus its two-octet length (RFC 9250 §4.2).
pub(crate) const STREAM_WINDOW: u32 = 66 * 1024;

/// The most data one connection's streams may hold together: what the default `max_streams` of 256 gets.
const MAX_WINDOW: u64 = 256 * STREAM_WINDOW as u64;

/// Resource limits of a `quic://` Listener; defaults match CoreDNS v1.15.0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuicOptions {
    /// Concurrent bidirectional streams per connection.
    pub max_streams: usize,
    /// Concurrent connections; zero removes the limit.
    pub max_connections: usize,
    /// Streams handled at once across every connection.
    pub worker_pool_size: usize,
}

impl Default for QuicOptions {
    fn default() -> Self {
        Self {
            max_streams: 256,
            max_connections: 200,
            worker_pool_size: 1024,
        }
    }
}

/// Response counters of one `quic://` Listener, labelled by DoQ error code.
#[derive(Clone)]
pub struct QuicMetrics {
    no_error: TransportStatus,
    internal_error: TransportStatus,
    protocol_error: TransportStatus,
}

impl QuicMetrics {
    /// Resolve the three counters of `server` (for example `quic://:853`).
    #[must_use]
    pub fn new(registry: &crate::metrics::Registry, server: &str) -> Self {
        Self {
            no_error: registry.transport_status("quic", server, "0x0"),
            internal_error: registry.transport_status("quic", server, "0x1"),
            protocol_error: registry.transport_status("quic", server, "0x2"),
        }
    }
}

/// Bind the Listener's UDP socket, dual-stack for an IPv6 wildcard.
pub fn bind(address: SocketAddr) -> io::Result<std::net::UdpSocket> {
    fn socket(address: SocketAddr, dual: bool) -> io::Result<std::net::UdpSocket> {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(address),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if address.is_ipv6() {
            socket.set_only_v6(!dual)?;
        }
        // No SO_REUSEPORT: the kernel would split one connection's datagrams across sockets.
        socket.set_nonblocking(true)?;
        socket.bind(&address.into())?;
        Ok(socket.into())
    }
    if address.is_ipv6() && address.ip().is_unspecified() {
        // A wildcard falls back to IPv4 where the host has no IPv6.
        if let Some(socket) = crate::optional_ipv6(socket(address, true))? {
            return Ok(socket);
        }
        return socket((Ipv4Addr::UNSPECIFIED, address.port()).into(), false);
    }
    socket(address, false)
}

/// The limits `handler` sets for a Listener of `kind`.
fn limits<H: Handler>(kind: Kind, handler: &H) -> QuicOptions {
    match kind {
        Kind::Doq => handler.quic_options(),
        Kind::Doh3 => {
            // CoreDNS v1.15.0 core/dnsserver/server_https3.go: the https3 limits are streams and connections.
            let https = handler.https();
            QuicOptions {
                max_streams: https.max_streams as usize,
                max_connections: https.max_connections,
                ..QuicOptions::default()
            }
        }
    }
}

/// Build the QUIC server configuration for `tls` and the limits in force.
fn server_config(
    kind: Kind,
    tls: &ServerTls,
    options: &QuicOptions,
    idle: Duration,
) -> ServerConfig {
    // RFC 9000 §9.6.3: quinn keeps server migration enabled and validates a client's new address.
    let mut config = ServerConfig::with_crypto(tls.quic());
    // RFC 9000 §13.2: the default TransportConfig keeps quinn's ACK generation unchanged.
    let mut transport = TransportConfig::default();
    // RFC 9250 §4.4: Advertise the configured QUIC idle timeout.
    transport.max_idle_timeout(IdleTimeout::try_from(idle).ok());
    // Zero keeps quinn's own stream credit (100), which CoreDNS calls the QUIC transport default.
    // RFC 9114 §6.1: permit at least 100 request streams, as a zero limit would leave none.
    let streams = if options.max_streams == 0 {
        100
    } else {
        // RFC 9000 §4.6: the MAX_STREAMS credit is the server's to choose; bound what one connection costs.
        (options.max_streams as u64).min(MAX_STREAMS)
    };
    // RFC 9114 §10.5: bound the state a connection commits with stream credit and flow control.
    // RFC 9250 §5.8: bound what a connection can make the server buffer to its stream credit times one Message.
    // RFC 9000 §4.1: advertise stream and connection receive limits (MAX_STREAM_DATA, MAX_DATA).
    let window = (u64::from(STREAM_WINDOW) * streams).min(MAX_WINDOW);
    // RFC 9000 §21.7: cap stream and aggregate receive credit at one 66 KiB Message per stream.
    transport.stream_receive_window(VarInt::from_u32(STREAM_WINDOW));
    // RFC 9000 §16: VarInt tops out at 2^62-1; larger values fall back to VarInt::MAX.
    transport.receive_window(VarInt::from_u64(window).unwrap_or(VarInt::MAX));
    transport.send_window(window);
    // RFC 9250 §4.2, RFC 9114 §6.1: each Query or request uses its own client-initiated bidirectional stream.
    // RFC 9000 §4.6: MAX_STREAMS credit limits incoming bidirectional streams.
    transport.max_concurrent_bidi_streams(VarInt::from_u64(streams).unwrap_or(VarInt::MAX));
    match kind {
        Kind::Doq => {
            // RFC 9250 §4.2: DoQ does not use unidirectional streams.
            transport.max_concurrent_uni_streams(VarInt::from_u32(0));
            // RFC 9250 §5.4: pad QUIC packets to the MTU against traffic analysis; quinn exposes this policy.
            // RFC 9000 §19.1: pad datagrams to the MTU with PADDING frames.
            transport.pad_to_mtu(true);
        }
        Kind::Doh3 => {
            // RFC 9114 §6.2: a client opens a control stream and two QPACK streams (RFC 9204 §4.2),
            // so fewer than three unidirectional streams would break every connection.
            transport.max_concurrent_uni_streams(
                VarInt::from_u64(streams.max(MIN_UNI_STREAMS)).unwrap_or(VarInt::MAX),
            );
        }
    }
    // RFC 9000 §7.4: quinn sends and validates transport parameters from this config.
    config.transport_config(Arc::new(transport));
    config
}

/// Open the endpoint of a `quic://` Listener; returns it with its bound address.
pub(crate) fn endpoint<H: Handler>(
    kind: Kind,
    address: SocketAddr,
    handler: &Arc<H>,
) -> io::Result<(Endpoint, SocketAddr, Arc<Socket<H>>)> {
    // RFC 9250 §5.1: Require a TLS identity for each DoQ server.
    let tls = handler.tls().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC Listener has no TLS identity",
        )
    })?;
    let config = server_config(
        kind,
        &tls,
        &limits(kind, &**handler),
        handler.tcp_options().idle,
    );
    // PROXY protocol: the wrapper strips headers from datagrams before quinn reads them.
    let socket = Socket::new(
        // RFC 9114 §2: HTTP/3 maps HTTP semantics over QUIC, not TCP.
        TokioRuntime.wrap_udp_socket(bind(address)?)?,
        Arc::clone(handler),
    );
    // RFC 9000 §19.7: quinn rejects a client-sent NEW_TOKEN frame as a PROTOCOL_VIOLATION.
    let endpoint = Endpoint::new_with_abstract_socket(
        // RFC 9114 §3.2: HTTP/3 runs over QUIC version 1, which quinn's endpoint offers.
        EndpointConfig::default(),
        Some(config),
        Arc::clone(&socket) as Arc<dyn AsyncUdpSocket>,
        Arc::new(TokioRuntime),
    )?;
    let address = endpoint.local_addr()?;
    Ok((endpoint, address, socket))
}

/// What a connection task needs, rebuilt when a Reload changes any input.
struct Shared {
    tls: Arc<crate::tls::QuicServerConfig>,
    options: QuicOptions,
    tcp: TcpOptions,
    config: ServerConfig,
    pool: Arc<Semaphore>,
}

/// Scratch buffers for a Query and its Response, reused across streams.
struct Buffers(Stash<(Vec<u8>, Vec<u8>)>);

impl Buffers {
    fn new() -> Self {
        Self(Stash::new(
            MAX_POOLED,
            2 * MESSAGE_CAPACITY,
            MAX_POOLED_BYTES,
        ))
    }

    fn take(&self) -> (Vec<u8>, Vec<u8>) {
        self.0.take().unwrap_or_default()
    }

    fn put(&self, mut pair: (Vec<u8>, Vec<u8>)) {
        pair.0.clear();
        pair.1.clear();
        let size = pair.0.capacity() + pair.1.capacity();
        self.0.put(pair, size);
    }
}

struct Connections {
    active: AtomicUsize,
    buffers: Buffers,
    /// Query and Response buffers of HTTP/3 requests.
    pool: Arc<Pool>,
}

struct ActiveGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) fn spawn<H: Handler>(
    kind: Kind,
    endpoint: Endpoint,
    handler: Arc<H>,
    socket: Arc<Socket<H>>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<io::Result<()>> {
    tokio::spawn(async move {
        let state = Arc::new(Connections {
            active: AtomicUsize::new(0),
            buffers: Buffers::new(),
            pool: Arc::default(),
        });
        let mut connections = JoinSet::new();
        let mut shared: Option<Arc<Shared>> = None;
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                _ = connections.join_next(), if !connections.is_empty() => {},
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    let Some(tls) = handler.tls() else {
                        incoming.refuse();
                        continue;
                    };
                    let (quic, options, tcp) =
                        (tls.quic(), limits(kind, &*handler), handler.tcp_options());
                    let current = match &shared {
                        Some(current)
                            if Arc::ptr_eq(&current.tls, &quic)
                                && current.options == options
                                && current.tcp == tcp => Arc::clone(current),
                        _ => {
                            let current = Arc::new(Shared {
                                config: server_config(kind, &tls, &options, tcp.idle),
                                // One pool per size, so a Reload that keeps it does not double the workers.
                                pool: match &shared {
                                    Some(old) if old.options.worker_pool_size == options.worker_pool_size => {
                                        Arc::clone(&old.pool)
                                    }
                                    _ => Arc::new(Semaphore::new(
                                        options.worker_pool_size.min(Semaphore::MAX_PERMITS),
                                    )),
                                },
                                tls: quic,
                                options,
                                tcp,
                            });
                            shared = Some(Arc::clone(&current));
                            current
                        }
                    };
                    let max = current.options.max_connections;
                    if max != 0 {
                        // Each handshake and connection is one task that only this loop adds and reaps,
                        // so the length misses none, as two counters read one after the other could.
                        let held = connections.len();
                        // RFC 9250 §5.3, RFC 9000 §8.1.2: from half the limit, make a client prove its
                        // address with Retry before it holds a slot, so spoofed sources cannot fill it.
                        if !incoming.remote_address_validated() && held >= max / 2 {
                            // RFC 9001 §4.7: use QUIC Retry, not TLS HelloRetryRequest.
                            // RFC 9000 §8.1.1: Retry tokens are marked, unlike NEW_TOKEN.
                            let _ = incoming.retry();
                            continue;
                        }
                        // RFC 9250 §5.5.2: handshakes share the limit with open connections; one more
                        // is let through, to be closed with the reason.
                        if held > max {
                            // RFC 9000 §5.2.2: refuse() closes with CONNECTION_REFUSED.
                            incoming.refuse();
                            continue;
                        }
                    }
                    // The identity is chosen per connection so a Reload applies to new connections.
                    // RFC 9250 §4.1: accept DoQ connections through QUIC.
                    let Ok(connecting) = incoming.accept_with(Arc::new(current.config.clone())) else {
                        continue;
                    };
                    connections.spawn(serve_connection(
                        kind,
                        connecting,
                        (Arc::clone(&handler), Arc::clone(&socket)),
                        current,
                        Arc::clone(&state),
                        shutdown.clone(),
                    ));
                }
            }
        }
        // Connections finish their in-flight streams and close; the Listener caps the wait.
        while connections.join_next().await.is_some() {}
        endpoint.close(NO_ERROR, b"");
        endpoint.wait_idle().await;
        Ok(())
    })
}

async fn serve_connection<H: Handler>(
    kind: Kind,
    connecting: Connecting,
    (handler, socket): (Arc<H>, Arc<Socket<H>>),
    shared: Arc<Shared>,
    state: Arc<Connections>,
    mut shutdown: watch::Receiver<bool>,
) {
    let connection = tokio::select! {
        biased;
        _ = shutdown.changed() => return,
        connection = connecting => match connection {
            Ok(connection) => connection,
            Err(_) => return,
        },
    };
    // CoreDNS v1.15.0 core/dnsserver/server_quic.go ServeQUIC: a connection over the limit is closed with code 0.
    // CoreDNS server_https3.go limitQUICListener.Accept: HTTP/3 closes it with H3_EXCESSIVE_LOAD instead.
    let count = state.active.fetch_add(1, Ordering::Relaxed) + 1;
    let _active = ActiveGuard(&state.active);
    // RFC 9250 §5.5.2: Limit concurrent connections to manage server resources.
    if shared.options.max_connections != 0 && count > shared.options.max_connections {
        let code = match kind {
            Kind::Doq => NO_ERROR,
            Kind::Doh3 => H3_EXCESSIVE_LOAD,
        };
        // RFC 9114 §5.3: an immediate close is a CONNECTION_CLOSE with an HTTP/3 code, no GOAWAY.
        connection.close(code, b"too many connections");
        return;
    }
    let tlv = socket.tlv(connection.remote_address());
    if kind == Kind::Doh3 {
        crate::https3::serve(
            connection,
            (handler, tlv),
            Arc::clone(&state.pool),
            shared.tcp,
            shutdown,
        )
        .await;
        return;
    }
    let peer = crate::canonical_peer(connection.remote_address());
    let metrics = handler.quic_metrics();
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = streams.join_next(), if !streams.is_empty() => {},
            // RFC 9250 §5.5.1: Keep accepting Query streams on the persistent QUIC connection.
            accepted = connection.accept_bi() => {
                // A closed connection has nothing left to answer.
                let Ok((send, recv)) = accepted else { break };
                // CoreDNS: one pool bounds streams across connections; a full pool stalls this accept loop.
                let permit = tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    _ = connection.closed() => break,
                    permit = Arc::clone(&shared.pool).acquire_owned() => permit.expect("pool is never closed"),
                };
                // RFC 9250 §4.2: Process each Query as it arrives to avoid unnecessary delays.
                streams.spawn(serve_stream(Stream {
                    handler: Arc::clone(&handler),
                    connection: connection.clone(),
                    send,
                    recv,
                    peer,
                    tlv: tlv.clone(),
                    tcp: shared.tcp,
                    metrics: metrics.clone(),
                    state: Arc::clone(&state),
                    stop: shutdown.clone(),
                    _permit: permit,
                }));
            }
        }
    }
    while streams.join_next().await.is_some() {}
    // RFC 9000 §10.2: CONNECTION_CLOSE ends the connection; quinn then drains for at least 3 PTO.
    connection.close(NO_ERROR, b"");
}

struct Stream<H> {
    handler: Arc<H>,
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
    peer: SocketAddr,
    tlv: Option<Arc<str>>,
    tcp: TcpOptions,
    metrics: Option<QuicMetrics>,
    state: Arc<Connections>,
    stop: watch::Receiver<bool>,
    _permit: OwnedSemaphorePermit,
}

enum Failure {
    /// Only this stream is abandoned.
    Stream,
    /// The peer violated DoQ and the connection is aborted.
    Protocol,
    /// The connection is already gone.
    Lost,
}

fn classify(error: &ReadError) -> Failure {
    // RFC 9250 §4.3.4: Treat unknown DoQ reset codes like any other stream reset.
    match error {
        // RFC 9250 §4.3.1: a peer RESET_STREAM abandons only that transaction.
        // RFC 9000 §19.4: a peer RESET_STREAM surfaces as ReadError::Reset; only that stream ends.
        ReadError::Reset(_) => Failure::Stream,
        _ => Failure::Lost,
    }
}

// RFC 9250 §4.2: a Query is a two-octet length and a Message, followed by STREAM FIN.
async fn read_query(recv: &mut RecvStream, query: &mut Vec<u8>) -> Result<(), Failure> {
    let early = |error: ReadExactError| match error {
        // RFC 9250 §4.3.3: STREAM FIN before the whole Message arrived is a protocol error.
        ReadExactError::FinishedEarly(_) => Failure::Protocol,
        ReadExactError::ReadError(error) => classify(&error),
    };
    let mut length = [0; 2];
    recv.read_exact(&mut length).await.map_err(early)?;
    let size = usize::from(u16::from_be_bytes(length));
    // RFC 9250 §4.2: DoQ v1 requires the length prefix; a zero length is a draft-version peer.
    if size == 0 {
        return Err(Failure::Protocol);
    }
    query.resize(size, 0);
    recv.read_exact(query).await.map_err(early)?;
    // RFC 9000 §19.5: reading the stream to its end keeps quinn from sending STOP_SENDING.
    // RFC 9250 §4.2: the client indicates STREAM FIN after its Query; more data is a protocol error.
    // Reading to the end also keeps quinn from sending STOP_SENDING, which RFC 9250 §4.3.3 treats as a client error.
    // RFC 9000 §3.2: reading to the final size moves the receive stream to Data Read.
    match recv.read(&mut [0]).await {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(Failure::Protocol),
        Err(error) => Err(classify(&error)),
    }
}

// RFC 9250 §4.3.3: a non-zero Message ID or an edns-tcp-keepalive option is a protocol error.
fn valid_request(query: &Message<'_>) -> bool {
    query.id() == 0
        && !query.opt().is_some_and(|opt| {
            opt.options()
                .iter()
                .any(|option| matches!(option, EdnsOption::TcpKeepalive(_)))
        })
}

fn count(metrics: Option<&QuicMetrics>, code: VarInt) {
    if let Some(metrics) = metrics {
        match code.into_inner() {
            0 => metrics.no_error.increment(),
            1 => metrics.internal_error.increment(),
            _ => metrics.protocol_error.increment(),
        }
    }
}

fn abort(connection: &Connection, metrics: Option<&QuicMetrics>) {
    // RFC 9250 §4.3.3: a protocol error SHOULD close the connection with DOQ_PROTOCOL_ERROR.
    // RFC 9000 §11.1: a connection-wide error is a CONNECTION_CLOSE with an error code.
    connection.close(PROTOCOL_ERROR, b"");
    count(metrics, PROTOCOL_ERROR);
}

fn fail(send: &mut SendStream, metrics: Option<&QuicMetrics>) {
    // RFC 9250 §4.3.2: DOQ_INTERNAL_ERROR abandons the transaction with RESET_STREAM.
    // RFC 9000 §19.4: send.reset sends RESET_STREAM with the application error code.
    let _ = send.reset(INTERNAL_ERROR);
    count(metrics, INTERNAL_ERROR);
}

async fn serve_stream<H: Handler>(mut stream: Stream<H>) {
    let mut buffers = stream.state.buffers.take();
    answer(&mut stream, &mut buffers).await;
    stream.state.buffers.put(buffers);
}

async fn answer<H: Handler>(stream: &mut Stream<H>, buffers: &mut (Vec<u8>, Vec<u8>)) {
    let metrics = stream.metrics.as_ref();
    // CoreDNS: the read timeout bounds a stalled stream so it cannot hold a worker.
    let read = timeout(
        stream.tcp.read,
        read_query(&mut stream.recv, &mut buffers.0),
    )
    .await
    .unwrap_or(Err(Failure::Stream));
    match read {
        Ok(()) => {}
        Err(Failure::Stream) => return fail(&mut stream.send, metrics),
        Err(Failure::Protocol) => return abort(&stream.connection, metrics),
        Err(Failure::Lost) => return,
    }
    // CoreDNS: an unparseable Message aborts the connection like any other protocol error.
    match Message::parse(&buffers.0) {
        Ok(query) if valid_request(&query) => {}
        _ => return abort(&stream.connection, metrics),
    }
    let (query, response) = buffers;
    response.clear();
    // RFC 9250 §4.6: EDNS UDP message size is ignored; DoQ messages allow up to 65,535 octets.
    let chain = crate::conn::handle(
        &stream.handler,
        stream.tlv.as_deref(),
        query,
        stream.peer,
        response,
    );
    // RFC 9250 §4.4: a failed connection's transactions are abandoned; the Chain is dropped where it waits.
    // shortcut: RFC 9250 §4.3.1 STOP_SENDING is noticed only by the write below, as quinn's watch for
    // it allocates per Query; watch it here once quinn offers one that does not.
    let action = tokio::select! {
        biased;
        action = chain => action,
        _ = stream.connection.closed() => return,
    };
    // A dropped Query or a Zone Transfer has no DoQ Response here.
    let (Action::Respond, Ok(length)) = (action, u16::try_from(response.len())) else {
        return fail(&mut stream.send, metrics);
    };
    // RFC 9250 §4.2: Responses carry the same two-octet length prefix.
    response.extend_from_slice(&[0, 0]);
    response.rotate_right(2);
    response[..2].copy_from_slice(&length.to_be_bytes());
    // RFC 9000 §2.4: write the Response, then finish the send stream to signal FIN.
    let written = timeout(stream.tcp.write, async {
        stream.send.write_all(response).await.ok()?;
        // RFC 9250 §4.2: the server indicates STREAM FIN after the Response.
        // RFC 9000 §3.1: finish queues STREAM FIN, moving the send stream to Data Sent.
        stream.send.finish().ok()
    })
    .await;
    if !matches!(written, Ok(Some(()))) {
        return fail(&mut stream.send, metrics);
    }
    // A closing connection discards unacknowledged data, so a draining Listener waits for the ACK.
    if *stream.stop.borrow() {
        let _ = timeout(stream.tcp.write, stream.send.stopped()).await;
    }
    count(metrics, NO_ERROR);
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 9250 §4.6: A DoQ DNS Message is at most 65,535 octets.
    #[test]
    fn buffers_keep_the_pair_of_a_maximum_size_message() {
        let buffers = Buffers::new();
        let mut pair = buffers.take();
        pair.0.resize(usize::from(u16::MAX), 0);
        pair.1.resize(usize::from(u16::MAX) + 2, 0);
        buffers.put(pair);
        let again = buffers.take();
        assert!(again.0.capacity() >= usize::from(u16::MAX));
        assert!(again.1.capacity() >= usize::from(u16::MAX) + 2);
        assert!(again.0.is_empty() && again.1.is_empty());
    }
}
