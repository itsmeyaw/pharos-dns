use std::{
    io::{self, IoSlice},
    net::SocketAddr,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Poll,
    time::Duration,
};

use pharos_proto::{NameRef, Rcode, Type};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout},
};

use crate::{Action, Admission, Handler, Outcome, Protocol, TcpOptions, admit, outcome::finish};

// CoreDNS has no default connection limit; cap ours to bound resource use.
// RFC 7766 §10: Bound concurrent connections and idle sessions to mitigate denial of service.
// RFC 7858 §3.4: Bound concurrent DoT connections to manage server resources.
const MAX_CONNECTIONS: usize = 1024;
// RFC 7766 §10: Control request queues to mitigate denial-of-service risk.
const MAX_IN_FLIGHT_PER_CONNECTION: usize = 16;

// RFC 1034 §2.4: Name servers concurrently process resolver queries.
pub(crate) fn spawn<H: Handler>(
    listener: TcpListener,
    handler: Arc<H>,
    mut shutdown: watch::Receiver<bool>,
    encrypted: bool,
) -> JoinHandle<io::Result<()>> {
    tokio::spawn(async move {
        let mut connections = JoinSet::new();
        // One stop channel per connection: a shared watch's Notify mutex is locked on every poll by every connection.
        let mut stops: Vec<watch::Sender<bool>> = Vec::new();
        let result = loop {
            if *shutdown.borrow() {
                break Ok(());
            }
            // RFC 1035 §4.2.2: Accept multiple TCP connections without blocking other work.
            tokio::select! {
                biased;
                _ = shutdown.changed() => break Ok(()),
                _ = connections.join_next(), if !connections.is_empty() => {},
                // RFC 8490 §9.3: accept several connections from one client IP on different ports.
                accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                    match accepted {
                        Ok((stream, peer)) => {
                            stops.retain(|stop| !stop.is_closed());
                            let (stop, stopped) = watch::channel(false);
                            stops.push(stop.clone());
                            let (peer, handler) = (crate::canonical_peer(peer), Arc::clone(&handler));
                            let options = handler.tcp_options();
                            // RFC 1996 §3.5: Keep serving DNS during TCP NOTIFY transactions.
                            if let Some(proxy) = handler.proxyproto() {
                                connections.spawn(serve_proxied(stream, peer, (proxy, encrypted), handler, (stop, stopped), options));
                            } else if encrypted {
                                connections.spawn(serve_tls(stream, peer, handler, (stop, stopped), options));
                            } else {
                                connections.spawn(serve_plain(stream, peer, handler, (stop, stopped), options));
                            }
                        }
                        Err(error) => {
                            crate::logging::log("ERROR", "server", &format!("TCP accept failed: {error}"));
                            tokio::select! {
                                _ = shutdown.changed() => break Ok(()),
                                _ = tokio::time::sleep(Duration::from_millis(100)) => {},
                            }
                        }
                    }
                }
            }
        };
        for stop in &stops {
            stop.send_replace(true);
        }
        drop(listener);
        while connections.join_next().await.is_some() {}
        result
    })
}

/// Writes one length-prefixed DNS Message. `wire` must not exceed 65,535 octets.
pub async fn write_tcp_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    wire: &[u8],
) -> io::Result<()> {
    // RFC 7766 §8: pass the two-octet length and the Message to TCP in one write.
    // RFC 1035 §4.2.2: Reject Messages that exceed the 16-bit length field.
    let length = u16::try_from(wire.len())
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS Message exceeds 65,535 octets",
            )
        })?
        .to_be_bytes();
    let mut written = 0;
    // RFC 7858 §3.3: offer the two-octet length and DNS Message together in a vectored write.
    while written < length.len() + wire.len() {
        let buffers = [
            IoSlice::new(&length[written.min(length.len())..]),
            IoSlice::new(&wire[written.saturating_sub(length.len())..]),
        ];
        let n = stream.write_vectored(&buffers).await?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        written += n;
    }
    // RFC 9846 §5.1: TLS may split Application Data across records or coalesce it into one.
    // RFC 8446 §5.1: a TLS stream may hold the written record until flushed.
    stream.flush().await
}

async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    // RFC 1035 §4.2.2: TCP DNS messages have a two-octet length prefix.
    // RFC 7858 §3.3: Read each DoT DNS Message using its two-octet length.
    let mut length = [0; 2];
    reader.read_exact(&mut length).await?;
    let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
    // RFC 7766 §8: Do not close when one read lacks the complete DNS Message.
    reader.read_exact(&mut query).await?;
    Ok(query)
}

pub(crate) fn disable_nagle(stream: &TcpStream) {
    // RFC 7766 §7: send each Response as soon as it is available.
    // RFC 9293 §3.7.4: Nagle would hold it until the previous segment is ACKed.
    if let Err(error) = stream.set_nodelay(true) {
        crate::logging::log(
            "WARN",
            "server",
            &format!("failed to disable Nagle on TCP connection: {error}"),
        );
    }
}

type Stop = (watch::Sender<bool>, watch::Receiver<bool>);

async fn serve_plain<H: Handler>(
    stream: TcpStream,
    peer: SocketAddr,
    handler: Arc<H>,
    stop: Stop,
    options: TcpOptions,
) {
    disable_nagle(&stream);
    let (reader, writer) = stream.into_split();
    serve(reader, writer, peer, handler, stop, options, (None, false)).await;
}

// PROXY protocol §2: the header precedes any other bytes, so it is read before the TLS handshake or first frame.
async fn serve_proxied<H: Handler>(
    stream: TcpStream,
    peer: SocketAddr,
    (proxy, encrypted): (Arc<crate::proxyproto::Config>, bool),
    handler: Arc<H>,
    (stop, mut stopped): Stop,
    options: TcpOptions,
) {
    disable_nagle(&stream);
    let accepted = tokio::select! {
        biased;
        _ = stopped.changed() => return,
        accepted = proxy.accept_stream(stream, peer) => match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                crate::logging::log("DEBUG", "proxyproto", &format!("closing connection from {peer}: {error}"));
                return;
            }
        },
    };
    let (peer, tlv) = (accepted.peer, accepted.tlv);
    if encrypted {
        serve_tls_stream(
            accepted.stream,
            peer,
            tlv,
            handler,
            (stop, stopped),
            options,
        )
        .await;
    } else {
        let (reader, writer) = tokio::io::split(accepted.stream);
        serve(
            reader,
            writer,
            peer,
            handler,
            (stop, stopped),
            options,
            (tlv, false),
        )
        .await;
    }
}

async fn serve_tls<H: Handler>(
    stream: TcpStream,
    peer: SocketAddr,
    handler: Arc<H>,
    stop: Stop,
    options: TcpOptions,
) {
    disable_nagle(&stream);
    serve_tls_stream(stream, peer, None, handler, stop, options).await;
}

async fn serve_tls_stream<H: Handler>(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    peer: SocketAddr,
    tlv: Option<Arc<str>>,
    handler: Arc<H>,
    (stop, mut stopped): Stop,
    options: TcpOptions,
) {
    let Some(tls) = handler.tls() else {
        crate::logging::log("ERROR", "server", "TLS Listener has no TLS identity");
        return;
    };
    // RFC 7858 §3.4: a server bounds the handshake like any idle connection phase; the read timeout covers it.
    // RFC 7858 §3.1: A DNS-over-TLS connection starts with a TLS handshake.
    let handshake = timeout(options.read, tls.acceptor().accept(stream));
    let stream = tokio::select! {
        biased;
        _ = stopped.changed() => return,
        result = handshake => match result {
            Ok(Ok(stream)) => stream,
            _ => return,
        },
    };
    // RFC 9103 §7.1, §7.2: decided once per connection: XoT needs TLS 1.3 or later and ALPN "dot".
    let (_, session) = stream.get_ref();
    let non_xot = session.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || session.alpn_protocol() != Some(crate::tls::DOT_ALPN);
    // RFC 5246 §10: DNS messages on this TLS stream use the record layer as application data.
    let (reader, writer) = tokio::io::split(stream);
    // RFC 8490 §11: Do not process DNS messages before the TLS handshake completes.
    serve(
        reader,
        writer,
        peer,
        handler,
        (stop, stopped),
        options,
        (tlv, non_xot),
    )
    .await;
}

async fn serve<H, R, W>(
    mut reader: R,
    writer: W,
    peer: SocketAddr,
    handler: Arc<H>,
    (stop, mut stopped): Stop,
    options: TcpOptions,
    (tlv, non_xot): (Option<Arc<str>>, bool),
) where
    H: Handler,
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let writer = Arc::new(Mutex::new(Some(writer)));
    let mut queries: JoinSet<Vec<u8>> = JoinSet::new();
    let mut responses = Vec::with_capacity(MAX_IN_FLIGHT_PER_CONNECTION);
    // Set when the peer half-closes its send direction (FIN), as opposed to a reset.
    let fin = Arc::new(AtomicBool::new(false));
    let mut count = 0usize;
    // One long-lived timer, re-armed only when it fires early: a timer per frame locks the time driver per Query.
    let idle = tokio::time::sleep(options.read);
    tokio::pin!(idle);

    // RFC 5936 §4.1: AXFR sessions and other DNS transactions may share a TCP connection.
    // RFC 7766 §6.2.1: Serve multiple queries on one TCP connection.
    // RFC 9103 §7.6: XoT connections use the persistent TCP query handler.
    'read: loop {
        while let Some(result) = queries.try_join_next() {
            if let Ok(response) = result {
                responses.push(response);
            }
        }
        if *stopped.borrow() {
            break;
        }
        // RFC 7766 §6.2.3: a server may close a connection at any time and clients must cope.
        // RFC 7766 §6.2.4: A server may close a connection after its query limit.
        // RFC 5936 §4.1.2: Close connections in response to configured limits.
        if options.max_queries.is_some_and(|max| count >= max) {
            break;
        }
        while queries.len() >= MAX_IN_FLIGHT_PER_CONNECTION {
            tokio::select! {
                biased;
                _ = stopped.changed() => break 'read,
                result = queries.join_next() => {
                    if let Some(Ok(response)) = result {
                        responses.push(response);
                    }
                },
            }
        }
        // RFC 7766 §6.2.3: servers close idle connections after a timeout; idle starts once no Query is in flight.
        // RFC 7828 §3: Idle time resets when session activity resumes.
        // RFC 7858 §3.4: Close idle DoT connections after the configured timeout.
        let query = {
            // RFC 7766 §6.2.3: a partial read does not renew the idle timeout.
            let frame = read_frame(&mut reader);
            tokio::pin!(frame);
            let mut deadline = None;
            loop {
                let result = if queries.is_empty() {
                    let duration = if count == 0 {
                        options.read
                    } else {
                        options.idle
                    };
                    let until = *deadline.get_or_insert_with(|| Instant::now() + duration);
                    if idle.deadline() > until {
                        idle.as_mut().reset(until);
                    }
                    tokio::select! {
                        biased;
                        _ = stopped.changed() => break 'read,
                        result = &mut frame => result,
                        _ = &mut idle => {
                            if Instant::now() >= until {
                                break 'read;
                            }
                            idle.as_mut().reset(until);
                            continue;
                        },
                    }
                } else {
                    deadline = None;
                    tokio::select! {
                        biased;
                        _ = stopped.changed() => break 'read,
                        result = &mut frame => result,
                        result = queries.join_next() => {
                            if let Some(Ok(response)) = result { responses.push(response); }
                            continue;
                        },
                    }
                };
                match result {
                    Ok(query) => break query,
                    Err(error) => {
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                        ) {
                            // RFC 7766 §6.2.4; RFC 5936 §4.1.2: A reset peer abandoned active Responses and Transfers.
                            queries.abort_all();
                        } else if error.kind() == io::ErrorKind::UnexpectedEof {
                            fin.store(true, Ordering::Relaxed);
                        }
                        break 'read;
                    }
                }
            }
        };
        if crate::admission::is_dso_unidirectional(&query) {
            // RFC 8490 §5.4.1: a DSO protocol error forcibly aborts the connection.
            queries.abort_all();
            *writer.lock().await = None;
            let _ = stop.send(true);
            break;
        }
        count += 1;

        while let Some(result) = queries.try_join_next() {
            if let Ok(response) = result {
                responses.push(response);
            }
        }

        // A complete frame is accepted work and must finish even during shutdown.
        // RFC 9103 §6.1: Process concurrent IXFR requests on one TCP connection.
        // RFC 7766 §6.2.1.1: servers should process pipelined TCP queries concurrently.
        // RFC 9103 §6.1: Send IXFR responses as soon as they are available.
        // RFC 7766 §7: Prepare responses in parallel and send them as soon as available.
        let handler = Arc::clone(&handler);
        let writer = Arc::clone(&writer);
        let stop = stop.clone();
        let fin = Arc::clone(&fin);
        let tlv = tlv.clone();
        let mut response = responses.pop().unwrap_or_default();
        response.clear();
        let mut task = Box::pin(async move {
            // RFC 9103 §6.4: Handle regular queries and zone transfers on the same TCP connection.
            let refused = if non_xot {
                refuse_transfer(&query, &mut response)
            } else {
                None
            };
            let action = match (refused, &tlv) {
                (Some(start), _) => {
                    handler.record_unhandled(&query, peer, Protocol::Tcp, &response, start);
                    Action::Respond
                }
                (_, Some(tlv)) => {
                    // RFC 2136 §2.1: Accept UPDATE requests over TCP using DNS length framing.
                    H::handle_proxied(&handler, &query, peer, Protocol::Tcp, tlv, &mut response)
                        .await
                }
                (_, None) => {
                    H::handle_shared(&handler, &query, peer, Protocol::Tcp, &mut response).await
                }
            };
            let mut transfer = match action {
                Action::Drop => return response,
                Action::Respond => None,
                Action::Stream(transfer) => Some(transfer),
            };
            let signing = transfer.as_ref().and_then(|stream| stream.signing.clone());
            let edns = transfer.as_ref().and_then(|stream| stream.edns);
            let mut signer = match signing.as_ref() {
                Some(signing) => match pharos_proto::TsigRecord::parse(&query) {
                    Ok(record) => Some(pharos_proto::TsigStream::new(&signing.key, record.mac)),
                    Err(_) => {
                        *writer.lock().await = None;
                        let _ = stop.send(true);
                        return response;
                    }
                },
                None => None,
            };
            loop {
                // RFC 5936 §4.1.2: a connection can serve concurrent Transfer sessions.
                // RFC 9103 §6.2: AXFR sessions may run concurrently on one TCP connection.
                let mut writer = writer.lock().await;
                if writer.is_none() {
                    break;
                }
                // RFC 5936 §4.1.2: A remotely closed connection MUST cancel its AXFR sessions.
                if transfer.is_some() && fin.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(stream) = transfer.as_mut() {
                    response.clear();
                    match stream.next(&mut response) {
                        Ok(true) => {}
                        // RFC 5936 §4.1.2: Completed AXFR leaves the connection open for reuse.
                        Ok(false) => break,
                        Err(failure) => {
                            crate::logging::log(
                                "ERROR",
                                "server",
                                &format!("Zone Transfer producer failed: {failure:?}"),
                            );
                            let Ok(query) = pharos_proto::Message::parse(&query) else {
                                *writer = None;
                                let _ = stop.send(true);
                                break;
                            };
                            // RFC 5936 §2.2: one error Message with the Question ends the session.
                            response.clear();
                            crate::admission::write_error_without_opt(
                                query,
                                &mut response,
                                pharos_proto::Rcode::SERVFAIL,
                            );
                            // RFC 5936 §2.2.1: AD and CD are zero in AXFR Responses.
                            response[3] &= !0x30;
                            transfer = None;
                        }
                    }
                }
                // RFC 9103 §6.3.4: every Response to an AXFR Query with OPT includes an OPT.
                if let Some(dnssec_ok) = edns {
                    append_opt(&mut response, dnssec_ok);
                }
                // RFC 6891 §6.1.1: TSIG stays the last record, so it is appended after the OPT.
                if let (Some(signer), Some(signing)) = (signer.as_mut(), signing.as_ref()) {
                    // RFC 8945 §5.3.1: sign every stream Message with the preceding MAC.
                    // RFC 5936 §2.2.1: Include appended TSIG records in ARCOUNT.
                    let signing_failed =
                        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                            Ok(now) => signer
                                .sign(&mut response, now.as_secs(), signing.fudge)
                                .is_err(),
                            Err(_) => true,
                        };
                    if signing_failed {
                        crate::logging::log("ERROR", "server", "Zone Transfer TSIG signing failed");
                        *writer = None;
                        let _ = stop.send(true);
                        break;
                    }
                }
                // RFC 5936 §2: TCP framing limits each AXFR Message to 65535 octets.
                if u16::try_from(response.len()).is_err() {
                    if transfer.is_some() {
                        // RFC 1035 §4.2.2: TCP Message lengths must fit in two octets.
                        crate::logging::log(
                            "ERROR",
                            "server",
                            "Zone Transfer Message exceeds 65535 octets",
                        );
                        *writer = None;
                        let _ = stop.send(true);
                    }
                    break;
                }
                // RFC 1035 §4.2.2: Prefix each DNS Message over TCP with a two-octet length.
                // RFC 5936 §2.2: every Transfer Message is separately framed on the connection.
                // RFC 2136 §3.8: Send the TCP response on the requestor's open connection.
                // RFC 2181 §4.2: Send each TCP reply on the Query's connection.
                if let Some(stream) = writer.as_mut() {
                    // RFC 7766 §5: Send responses on the same TCP connection as queries.
                    // RFC 9103 §6.1: Send IXFR responses as soon as they are available.
                    let result = timeout(options.write, write_tcp_frame(stream, &response)).await;
                    if !matches!(result, Ok(Ok(()))) {
                        *writer = None;
                        let _ = stop.send(true);
                        break;
                    }
                } else {
                    break;
                }
                if transfer.is_none() {
                    break;
                }
            }
            response
        });
        // Like CoreDNS and Hickory, answer a ready Query inline; spawn only one that waits.
        // A panic loses only this Query, as it would in a spawned task.
        let poll = std::future::poll_fn(|cx| {
            Poll::Ready(catch_unwind(AssertUnwindSafe(|| task.as_mut().poll(cx))))
        });
        match poll.await {
            Ok(Poll::Ready(response)) => responses.push(response),
            Ok(Poll::Pending) => {
                // RFC 9103 §6.1: Handle multiple concurrent IXFR requests on one TCP connection.
                queries.spawn(task);
            }
            Err(_) => {}
        }
    }
    if writer.lock().await.is_none() {
        // RFC 7766 §6.2.4; RFC 5936 §4.1.2: A dead write half cannot serve active Queries or Transfers.
        queries.abort_all();
    }
    // RFC 9293 §3.6.1: A peer FIN closes only its send direction; finish accepted Responses.
    // RFC 7766 §6.2.4 says a server MUST NOT send pending Responses once the client has closed;
    // we deliberately deviate for FIN (as miekg/dns does for read Queries): a failed write after
    // RST aborts them, and `options.idle` bounds a stuck handler.
    let drain = async { while queries.join_next().await.is_some() {} };
    if fin.load(Ordering::Relaxed) {
        if timeout(options.idle, drain).await.is_err() {
            queries.abort_all();
        }
    } else {
        drain.await;
    }
    // RFC 9846 §6.1: the listener sends close_notify on normal TLS shutdown.
    // RFC 8446 §6.1: send close_notify before closing a TLS connection.
    if let Some(mut writer) = writer.lock().await.take() {
        // RFC 7858 §3.4: Use rustls shutdown so DoT connections send TLS close_notify.
        let _ = timeout(options.write, writer.shutdown()).await;
    }
}

// RFC 9103 §7.1, §7.2, §7.8: a transfer Query on a non-XoT connection gets REFUSED with EDE 21
// (Not Supported) here, before any Handler or Plugin can answer or relay it.
/// Answer a transfer Query and return when that began; `None` leaves other Queries to the Handler.
fn refuse_transfer(query: &[u8], response: &mut Vec<u8>) -> Option<std::time::Instant> {
    // Peek at QR, OPCODE, QDCOUNT and QTYPE first, so that other Queries are not parsed twice.
    if query.len() < 12 || query[2] & 0xf8 != 0 || query[4..6] != [0, 1] {
        return None;
    }
    let transfer = NameRef::parse(query, 12)
        .ok()
        .and_then(|name| query.get(12 + name.wire_len()..)?.first_chunk())
        .is_some_and(|qtype| matches!(Type(u16::from_be_bytes(*qtype)), Type::AXFR | Type::IXFR));
    if !transfer {
        return None;
    }
    let start = std::time::Instant::now();
    // Admission still answers a malformed Query or an unknown EDNS version, without dispatching it.
    let Admission::Query(message) = admit(query, true, response) else {
        response.clear();
        return None;
    };
    finish(
        message,
        Protocol::Tcp,
        Outcome::Unanswered(Rcode::REFUSED),
        response,
        (None, Some(21)),
        |error| crate::logging::log("ERROR", "server", &format!("transfer refusal: {error}")),
    );
    Some(start)
}

// RFC 6891 §6.1.2: an option-free OPT with a root name, counted in ARCOUNT.
// RFC 3225 §3: the Response copies the Query's DO bit.
fn append_opt(wire: &mut Vec<u8>, dnssec_ok: bool) {
    let Some(count) = wire.get_mut(10..12) else {
        return;
    };
    let additional = u16::from_be_bytes([count[0], count[1]]).saturating_add(1);
    count.copy_from_slice(&additional.to_be_bytes());
    let [high, low] = pharos_proto::Opt::RESPONSE_UDP_PAYLOAD_SIZE.to_be_bytes();
    let flags = if dnssec_ok { 0x80 } else { 0 };
    wire.extend_from_slice(&[0, 0, 41, high, low, 0, 0, flags, 0, 0, 0]);
}

#[cfg(test)]
mod tests;
