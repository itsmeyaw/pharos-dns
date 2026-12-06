//! Connection lifecycle shared by the Listeners that run HTTP over TLS (`https://` and `grpc://`).
//!
//! The module owns what does not depend on the application protocol: the connection limit and
//! accept loop, the TLS handshake, idle detection with graceful close, and reusable buffers.

use std::{
    io,
    net::SocketAddr,
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Buf;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep_until, timeout},
};
use tokio_rustls::server::TlsStream;

use crate::{
    Action, Handler, Protocol, TcpOptions,
    pool::{MESSAGE_CAPACITY, Stash},
    proxyproto::Prefixed,
};

// Buffers kept for reuse are bounded in count and in total size, so a burst of large Responses cannot
// pin memory; each may hold a whole 65,535-octet Message.
const POOL_BUFFERS: usize = 128;
const POOL_BYTES: usize = POOL_BUFFERS * 16 * 1024;

/// Reusable Query and Response buffers, so a Query allocates only while the pool is still filling.
pub(crate) struct Pool(Stash<Vec<u8>>);

impl Default for Pool {
    fn default() -> Self {
        Self(Stash::new(POOL_BUFFERS, MESSAGE_CAPACITY, POOL_BYTES))
    }
}

impl Pool {
    pub(crate) fn take(self: &Arc<Self>) -> Pooled {
        let buffer = self.0.take().unwrap_or_default();
        Pooled {
            buffer,
            position: 0,
            pool: Arc::clone(self),
        }
    }
}

/// A pooled buffer that returns itself on drop; as a [`Buf`] it reads from its first octet.
pub(crate) struct Pooled {
    buffer: Vec<u8>,
    position: usize,
    pool: Arc<Pool>,
}

impl Deref for Pooled {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.buffer
    }
}

impl DerefMut for Pooled {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.buffer
    }
}

impl Buf for Pooled {
    fn remaining(&self) -> usize {
        self.buffer.len() - self.position
    }
    fn chunk(&self) -> &[u8] {
        &self.buffer[self.position..]
    }
    fn advance(&mut self, count: usize) {
        assert!(count <= self.remaining(), "advance past the buffer");
        self.position += count;
    }
}

impl Drop for Pooled {
    fn drop(&mut self) {
        let mut buffer = std::mem::take(&mut self.buffer);
        buffer.clear();
        let size = buffer.capacity();
        self.pool.0.put(buffer, size);
    }
}

/// Connection activity, so a connection with no request in flight can be closed after `idle`.
pub(crate) struct Activity {
    epoch: Instant,
    in_flight: AtomicUsize,
    last_millis: AtomicU64,
}

impl Activity {
    pub(crate) fn new() -> Self {
        Self {
            epoch: Instant::now(),
            in_flight: AtomicUsize::new(0),
            last_millis: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let millis = self.epoch.elapsed().as_millis() as u64;
        self.last_millis.store(millis, Ordering::Relaxed);
    }

    /// When the connection becomes idle for `idle`, assuming no request starts before then.
    fn idle_deadline(&self, idle: Duration) -> Instant {
        if self.in_flight.load(Ordering::Acquire) > 0 {
            return Instant::now() + idle;
        }
        self.epoch + Duration::from_millis(self.last_millis.load(Ordering::Relaxed)) + idle
    }
}

/// Marks one request in flight until dropped.
pub(crate) struct InFlight<'a>(&'a Activity);

impl<'a> InFlight<'a> {
    pub(crate) fn new(activity: &'a Activity) -> Self {
        activity.in_flight.fetch_add(1, Ordering::AcqRel);
        Self(activity)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.touch();
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A freshly accepted TCP connection and the state its task needs.
pub(crate) struct Accepted<H> {
    pub(crate) stream: TcpStream,
    pub(crate) peer: SocketAddr,
    pub(crate) handler: Arc<H>,
    pub(crate) pool: Arc<Pool>,
    pub(crate) stopped: watch::Receiver<bool>,
    /// Holds the connection's slot of the limit until the connection ends.
    pub(crate) permit: Option<OwnedSemaphorePermit>,
}

// RFC 1034 §2.4: Name servers concurrently process resolver queries.
pub(crate) fn spawn<H, F, Fut>(
    listener: TcpListener,
    handler: Arc<H>,
    mut shutdown: watch::Receiver<bool>,
    max_connections: fn(&H) -> usize,
    serve: F,
) -> JoinHandle<io::Result<()>>
where
    H: Handler,
    F: Fn(Accepted<H>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let pool = Arc::new(Pool::default());
        let mut connections = JoinSet::new();
        let mut limiter: Option<(usize, Arc<Semaphore>)> = None;
        let result = loop {
            if *shutdown.borrow() {
                break Ok(());
            }
            // RFC 9112 §9.4: A server limits open connections because each consumes resources.
            let limit = max_connections(&handler);
            // CoreDNS v1.15.0 server_https.go and server_grpc.go Serve: netutil.LimitListener takes a
            // slot before Accept, so connections over the limit wait in the kernel backlog.
            let permit = if limit == 0 {
                limiter = None;
                None
            } else {
                let semaphore = match &limiter {
                    Some((current, semaphore)) if *current == limit => Arc::clone(semaphore),
                    _ => {
                        let semaphore = Arc::new(Semaphore::new(limit));
                        limiter = Some((limit, Arc::clone(&semaphore)));
                        semaphore
                    }
                };
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break Ok(()),
                    _ = connections.join_next(), if !connections.is_empty() => continue,
                    permit = semaphore.acquire_owned() => permit.ok(),
                }
            };
            tokio::select! {
                biased;
                _ = shutdown.changed() => break Ok(()),
                _ = connections.join_next(), if !connections.is_empty() => {},
                accepted = listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        connections.spawn(serve(Accepted {
                            stream,
                            peer: crate::canonical_peer(peer),
                            handler: Arc::clone(&handler),
                            pool: Arc::clone(&pool),
                            stopped: shutdown.clone(),
                            permit,
                        }));
                    }
                    Err(error) => {
                        crate::logging::log("ERROR", "server", &format!("TCP accept failed: {error}"));
                        tokio::select! {
                            _ = shutdown.changed() => break Ok(()),
                            _ = tokio::time::sleep(Duration::from_millis(100)) => {},
                        }
                    }
                },
            }
        };
        drop(listener);
        // Connections watch the same shutdown signal and finish their in-flight requests.
        while connections.join_next().await.is_some() {}
        result
    })
}

/// A connection whose PROXY header, if any, was consumed and whose TLS handshake completed.
pub(crate) struct Secured {
    pub(crate) stream: TlsStream<Prefixed<TcpStream>>,
    /// The client address: the PROXY header's source when the Listener uses one, else the TCP peer.
    pub(crate) peer: SocketAddr,
    /// The PROXY v2 TLV vector, hex-encoded, for every Query of the connection.
    pub(crate) tlv: Option<Arc<str>>,
}

/// Read the PROXY header, then complete the TLS handshake within the read timeout, or give up when the Listener stops.
pub(crate) async fn handshake<H: Handler>(
    stream: TcpStream,
    peer: SocketAddr,
    handler: &H,
    limits: TcpOptions,
    stopped: &mut watch::Receiver<bool>,
) -> Option<Secured> {
    crate::tcp::disable_nagle(&stream);
    // RFC 9113 §10.2: HTTP Listeners require TLS, so there is no cleartext HTTP/2.
    let Some(tls) = handler.tls() else {
        crate::logging::log("ERROR", "server", "HTTP Listener has no TLS identity");
        return None;
    };
    let (stream, peer, tlv) = match handler.proxyproto() {
        // PROXY protocol §2: the header precedes the TLS ClientHello.
        Some(proxy) => tokio::select! {
            biased;
            _ = stopped.changed() => return None,
            accepted = proxy.accept_stream(stream, peer) => match accepted {
                Ok(accepted) => (accepted.stream, accepted.peer, accepted.tlv),
                Err(error) => {
                    crate::logging::log("DEBUG", "proxyproto", &format!("closing connection from {peer}: {error}"));
                    return None;
                }
            },
        },
        None => (Prefixed::new(stream), peer, None),
    };
    // CoreDNS v1.15.0 server_https.go: net/http's ReadTimeout bounds the handshake as well.
    // RFC 9112 §9.7: Complete TLS handshake before HTTP application data is exchanged.
    let stream = tokio::select! {
        biased;
        _ = stopped.changed() => return None,
        // RFC 9112 §9.7: HTTP data travels as TLS application data after the handshake.
        result = timeout(limits.read, tls.acceptor().accept(stream)) => result.ok()?.ok()?,
    };
    Some(Secured { stream, peer, tlv })
}

/// Run a Query through the Plugin Chain, with the PROXY TLVs of its connection when it has any.
pub(crate) async fn handle<H: Handler>(
    handler: &Arc<H>,
    tlv: Option<&str>,
    query: &[u8],
    peer: SocketAddr,
    response: &mut Vec<u8>,
) -> Action {
    // RFC 8484 §6: Handle DoH requests with TCP response semantics, not EDNS UDP payload size.
    match tlv {
        Some(tlv) => H::handle_proxied(handler, query, peer, Protocol::Tcp, tlv, response).await,
        None => H::handle_shared(handler, query, peer, Protocol::Tcp, response).await,
    }
}

/// Run a connection until it ends, goes idle for `limits.idle` or the Listener stops.
// RFC 9113 §8.7: GOAWAY from graceful shutdown covers every stream already passed to the app.
pub(crate) async fn drive<C: Future<Output = hyper::Result<()>>>(
    mut connection: Pin<&mut C>,
    graceful: impl Fn(Pin<&mut C>),
    activity: &Activity,
    mut stopped: watch::Receiver<bool>,
    limits: TcpOptions,
) {
    let mut closing: Option<Instant> = None;
    loop {
        let wake = closing.unwrap_or_else(|| activity.idle_deadline(limits.idle));
        // RFC 9113 §5.2.2: Poll the connection every pass so WINDOW_UPDATE is read at once.
        tokio::select! {
            _ = connection.as_mut() => return,
            _ = stopped.changed(), if closing.is_none() => {
                // RFC 9113 §9.1: Graceful shutdown sends GOAWAY before the TCP connection closes.
                graceful(connection.as_mut());
                closing = Some(Instant::now() + limits.write);
            }
            _ = sleep_until(wake) => {
                if closing.is_some() {
                    // The grace period ended; dropping the connection closes the socket.
                    return;
                }
                // A request that started after `wake` was computed keeps the connection open.
                if activity.idle_deadline(limits.idle) <= Instant::now() {
                    // RFC 9112 §9.5: Start graceful shutdown when the idle timeout expires.
                    graceful(connection.as_mut());
                    closing = Some(Instant::now() + limits.write);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 1035 §4.2.2: a Message of 65,535 octets must not allocate again on the next Query.
    #[test]
    fn pool_keeps_the_buffer_of_a_maximum_size_message() {
        let pool = Arc::new(Pool::default());
        let mut buffer = pool.take();
        buffer.resize(usize::from(u16::MAX), 0);
        drop(buffer);
        let again = pool.take();
        assert!(again.capacity() >= usize::from(u16::MAX));
        assert!(again.is_empty());
    }
}
