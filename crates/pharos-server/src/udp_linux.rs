use std::{
    cell::RefCell,
    io::{self, IoSlice, IoSliceMut},
    net::IpAddr,
    os::fd::{AsRawFd, RawFd},
    sync::Arc,
};

use nix::{
    cmsg_space,
    sys::socket::{ControlMessage, MsgFlags, MultiHeaders, SockaddrStorage, recvmmsg, sendmmsg},
};
use tokio::{io::Interest, net::UdpSocket, sync::watch, task::JoinHandle};

use crate::{
    Handler,
    udp_source::{Reply, destination, socket_address},
};

const BATCH: usize = 16;
// RFC 5625 §4.4.3: Receive up to 65,535 octets, exceeding the 4,096-octet requirement.
const MAX_MESSAGE: usize = 65535;

type Headers<const KINDS: usize> = RefCell<[Option<MultiHeaders<SockaddrStorage>>; KINDS]>;

// recvmmsg(2) writes the name and control lengths back into each header, and nix does not reset
// them: a header set serves one socket shape (address family, wildcard or bound) only.
thread_local! {
    static RECEIVE: Headers<4> = const { RefCell::new([const { None }; 4]) };
    static SEND: Headers<3> = const { RefCell::new([const { None }; 3]) };
}

fn receive(
    socket: &UdpSocket,
    (ipv6, wildcard): (bool, bool),
    buffers: &mut [Vec<u8>; BATCH],
    peers: &mut [Option<(usize, Reply)>; BATCH],
) -> io::Result<usize> {
    RECEIVE.with_borrow_mut(|headers| {
        let headers =
            headers[usize::from(ipv6) * 2 + usize::from(wildcard)].get_or_insert_with(|| {
                let control = wildcard.then(|| {
                    if ipv6 {
                        cmsg_space!(libc::in6_pktinfo)
                    } else {
                        cmsg_space!(libc::in_pktinfo)
                    }
                });
                MultiHeaders::preallocate(BATCH, control)
            });
        let mut slices = buffers.each_mut().map(|buffer| [IoSliceMut::new(buffer)]);
        let messages = recvmmsg(
            socket.as_raw_fd(),
            headers,
            &mut slices,
            MsgFlags::MSG_DONTWAIT,
            None,
        )
        .map_err(io::Error::from)?;
        let mut count = 0;
        for message in messages {
            let address = message.address.and_then(socket_address);
            // MSG_CTRUNC cannot happen: one fixed-size message is enabled and the buffer fits it.
            let source = wildcard
                .then(|| message.cmsgs().ok()?.find_map(destination))
                .flatten();
            // POSIX.1-2024 recvmsg: MSG_TRUNC indicates discarded message data.
            peers[count] = if message.flags.contains(MsgFlags::MSG_TRUNC) {
                None
            } else {
                address.map(|peer| (message.bytes, Reply { peer, source }))
            };
            count += 1;
        }
        Ok(count)
    })
}

// RFC 2181 §4.2: Send UDP replies to the source port of the query.
pub(crate) fn send(socket: &UdpSocket, response: &[u8], reply: Reply) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let slices = [[IoSlice::new(response)]];
    let peers = [Some(SockaddrStorage::from(reply.peer))];
    // ip(7), RFC 3542 §6: name the source only; interface 0 leaves the route to the kernel.
    match reply.source {
        None => send_one(fd, &slices, peers, 0, || None, &[]),
        Some(IpAddr::V4(ip)) => {
            let info = libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from_ne_bytes(ip.octets()),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            let control = || Some(cmsg_space!(libc::in_pktinfo));
            let messages = [ControlMessage::Ipv4PacketInfo(&info)];
            send_one(fd, &slices, peers, 1, control, &messages)
        }
        Some(IpAddr::V6(ip)) => {
            let info = libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: ip.octets(),
                },
                // RFC 4007 §6: a link-local peer's sin6_scope_id already names the interface.
                ipi6_ifindex: 0,
            };
            let control = || Some(cmsg_space!(libc::in6_pktinfo));
            let messages = [ControlMessage::Ipv6PacketInfo(&info)];
            send_one(fd, &slices, peers, 2, control, &messages)
        }
    }
}

// sendmmsg(2) sends the whole control buffer, so each control message size has its own header.
fn send_one(
    fd: RawFd,
    slices: &[[IoSlice; 1]; 1],
    peers: [Option<SockaddrStorage>; 1],
    kind: usize,
    control: fn() -> Option<Vec<u8>>,
    messages: &[ControlMessage],
) -> io::Result<()> {
    SEND.with_borrow_mut(|headers| {
        let headers = headers[kind].get_or_insert_with(|| MultiHeaders::preallocate(1, control()));
        // One message avoids iterating nix's uninitialized send-address results.
        sendmmsg(fd, headers, slices, peers, messages, MsgFlags::MSG_DONTWAIT)
            .map_err(io::Error::from)?;
        Ok(())
    })
}

// RFC 1035 §4.2.1: Serve standard DNS queries over UDP.
pub(crate) fn spawn<H: Handler>(
    socket: UdpSocket,
    handler: Arc<H>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<io::Result<()>> {
    tokio::spawn(async move {
        let socket = Arc::new(socket);
        // Zeroed on the first readable event, not at startup: 64 workers' buffers took ~30 ms to fault in.
        let mut buffers: Option<[Vec<u8>; BATCH]> = None;
        let mut peers = [None; BATCH];
        let local = socket.local_addr()?;
        let shape = (local.is_ipv6(), local.ip().is_unspecified());
        let mut slot = None;
        let mut pending = tokio::task::JoinSet::new();
        let mut free = Vec::new();
        let mut scratch = None;
        let mut proxy = crate::proxyproto::UdpState::default();
        'read: loop {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                result = pending.join_next(), if !pending.is_empty() => { crate::udp::recycle(result, &mut free); continue; },
                ready = socket.readable() => match ready {
                    Ok(()) => {}
                    Err(error) => {
                        crate::logging::log("ERROR", "server", &format!("UDP receive failed: {error}"));
                        tokio::select! {
                            _ = shutdown.changed() => break 'read,
                            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {},
                        }
                        continue;
                    }
                },
            }
            let buffers =
                buffers.get_or_insert_with(|| std::array::from_fn(|_| vec![0; MAX_MESSAGE]));
            let count = match socket.try_io(Interest::READABLE, || {
                receive(&socket, shape, buffers, &mut peers)
            }) {
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    crate::logging::log("ERROR", "server", &format!("UDP receive failed: {error}"));
                    tokio::select! {
                        _ = shutdown.changed() => break 'read,
                        _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {},
                    }
                    continue;
                }
            };
            for index in 0..count {
                if let Some((length, reply)) = peers[index] {
                    let Some((start, client)) = crate::udp::proxied(
                        &*handler,
                        &mut proxy,
                        &buffers[index][..length],
                        reply.peer,
                    ) else {
                        continue;
                    };
                    if let Some(cancelled) =
                        handler.parallel_query(&buffers[index][start..length], client)
                    {
                        crate::udp::spawn_parallel(
                            Arc::clone(&socket),
                            Arc::clone(&handler),
                            &buffers[index][start..length],
                            reply,
                            shutdown.clone(),
                            cancelled,
                            None,
                        );
                        continue;
                    }
                    // recvmmsg(2): inspect already-received probes before waiting for capacity.
                    if pending.len() >= crate::udp::MAX_IN_FLIGHT {
                        for (later, buffer) in peers[index + 1..count]
                            .iter_mut()
                            .zip(&buffers[index + 1..count])
                        {
                            if let Some((size, reply)) = *later
                                && let Some(cancelled) = handler.parallel_query(
                                    &buffer[..size],
                                    crate::canonical_peer(reply.peer),
                                )
                            {
                                crate::udp::spawn_parallel(
                                    Arc::clone(&socket),
                                    Arc::clone(&handler),
                                    &buffer[..size],
                                    reply,
                                    shutdown.clone(),
                                    cancelled,
                                    None,
                                );
                                *later = None;
                            }
                        }
                    }
                    if !crate::udp::capacity(
                        &mut pending,
                        &mut free,
                        &mut shutdown,
                        &socket,
                        &handler,
                        None,
                        &mut scratch,
                    )
                    .await
                    {
                        break 'read;
                    }
                    crate::udp::take_slot(&mut slot, &mut free, &handler, &socket, None);
                    slot.as_mut().unwrap().prepare(
                        &buffers[index][start..length],
                        (reply, client),
                        &proxy.tlv,
                        None,
                    );
                    crate::udp::dispatch(
                        &mut slot,
                        &mut pending,
                        &mut free,
                        &handler,
                        &socket,
                        None,
                    )
                    .await;
                }
            }
        }
        // Tokio JoinSet::abort_all: release pending sockets before the Listener is replaced.
        crate::udp::shutdown_pending(&mut pending).await;
        Ok(())
    })
}

#[cfg(test)]
mod tests;
