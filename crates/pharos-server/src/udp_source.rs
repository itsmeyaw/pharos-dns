//! Source address selection for UDP replies from wildcard sockets.
//!
//! Linux and Apple platforms report each datagram's destination address as packet information
//! (ip(7), RFC 3542 §6). Other targets let the kernel choose the reply's source address.

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
};

use tokio::net::UdpSocket;

/// Where the reply to one datagram goes.
#[derive(Clone, Copy)]
pub(crate) struct Reply {
    pub(crate) peer: SocketAddr,
    /// The datagram's destination address; known on wildcard sockets only.
    pub(crate) source: Option<IpAddr>,
}

impl From<SocketAddr> for Reply {
    fn from(peer: SocketAddr) -> Self {
        Self { peer, source: None }
    }
}

// RFC 2181 §4.2: Send each UDP reply to the Query's source port.
// RFC 7766 §5: Send DNS responses over UDP when queries arrive over UDP.
pub(crate) async fn send(socket: &UdpSocket, response: &[u8], reply: Reply) -> io::Result<()> {
    send_with_fallback(reply, |reply| send_once(socket, response, reply)).await
}

async fn send_with_fallback<F: Future<Output = io::Result<()>>>(
    reply: Reply,
    send_once: impl Fn(Reply) -> F,
) -> io::Result<()> {
    if reply.source.is_some() {
        match send_once(reply).await {
            // RFC 2181 §4.1: a destination that cannot be a source (broadcast, multicast, removed
            // address) gets its reply from an address the kernel chooses.
            Err(error) if source_refused(&error) => {}
            sent => return sent,
        }
    }
    send_once(reply.peer.into()).await
}

// Linux 6.1 refuses a source with EINVAL (ip6_datagram_send_ctl; IPv4 route lookup of a multicast
// or limited broadcast address) or ENETUNREACH (IPv4 address that is not local); Darwin with
// EADDRNOTAVAIL.
fn source_refused(error: &io::Error) -> bool {
    #[cfg(target_vendor = "apple")]
    let refused = [libc::EADDRNOTAVAIL];
    #[cfg(not(target_vendor = "apple"))]
    let refused = [libc::EINVAL, libc::ENETUNREACH];
    error
        .raw_os_error()
        .is_some_and(|errno| refused.contains(&errno))
}

#[cfg(target_os = "linux")]
async fn send_once(socket: &UdpSocket, response: &[u8], reply: Reply) -> io::Result<()> {
    socket
        .async_io(tokio::io::Interest::WRITABLE, || {
            crate::udp_linux::send(socket, response, reply)
        })
        .await
}

#[cfg(target_vendor = "apple")]
async fn send_once(socket: &UdpSocket, response: &[u8], reply: Reply) -> io::Result<()> {
    let Some(source) = reply.source else {
        return socket.send_to(response, reply.peer).await.map(|_| ());
    };
    // cmsg(3), Darwin: a 12-octet header (length, level, type), then data aligned to 4 octets.
    // Written by hand because nix's `sendmsg` allocates a control buffer per datagram.
    let mut buffer = pktinfo::Control([0; 64]);
    let control = &mut buffer.0;
    // Darwin ignores a v4-mapped IPV6_PKTINFO source: a dual-stack socket needs IP_PKTINFO for IPv4.
    let (length, level, kind) = match source.to_canonical() {
        IpAddr::V4(ip) => {
            // in_pktinfo: interface index, then ipi_spec_dst, the source.
            control[16..20].copy_from_slice(&ip.octets());
            (24, libc::IPPROTO_IP, libc::IP_PKTINFO)
        }
        IpAddr::V6(ip) => {
            // RFC 3542 §6.1: in6_pktinfo is the source address, then the interface index.
            control[12..28].copy_from_slice(&ip.octets());
            (32, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
        }
    };
    control[..4].copy_from_slice(&(length as u32).to_ne_bytes());
    control[4..8].copy_from_slice(&level.to_ne_bytes());
    control[8..12].copy_from_slice(&kind.to_ne_bytes());
    let peer = socket2::SockAddr::from(reply.peer);
    let buffers = [io::IoSlice::new(response)];
    socket
        .async_io(tokio::io::Interest::WRITABLE, || {
            // `MsgHdr` holds raw pointers; built here, it does not make this future `!Send`.
            let message = socket2::MsgHdr::new()
                .with_addr(&peer)
                .with_buffers(&buffers)
                .with_control(&control[..length]);
            socket2::SockRef::from(socket).sendmsg(&message, 0)
        })
        .await
        .map(|_| ())
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
async fn send_once(socket: &UdpSocket, response: &[u8], reply: Reply) -> io::Result<()> {
    socket.send_to(response, reply.peer).await.map(|_| ())
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub(crate) use pktinfo::*;

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod pktinfo {
    use std::{
        io::{self, IoSliceMut},
        net::{IpAddr, SocketAddr},
        os::fd::AsRawFd,
    };

    use nix::sys::socket::{
        ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, setsockopt, sockopt,
    };
    use tokio::{io::Interest, net::UdpSocket};

    use super::Reply;

    // cmsg(3): control headers need the alignment of `cmsghdr`; 64 octets hold either pktinfo.
    #[repr(align(8))]
    pub(super) struct Control(pub(super) [u8; 64]);

    /// Ask for each datagram's destination address. A dual-stack socket reports IPv4 ones as mapped.
    pub(crate) fn enable(socket: &socket2::Socket, ipv6: bool) -> io::Result<()> {
        if ipv6 {
            // RFC 3542 §4: deliver IPV6_PKTINFO with each datagram.
            setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)
        } else {
            // ip(7): deliver IP_PKTINFO with each datagram.
            setsockopt(socket, sockopt::Ipv4PacketInfo, &true)
        }
        .map_err(io::Error::from)
    }

    pub(crate) fn socket_address(address: SockaddrStorage) -> Option<SocketAddr> {
        // RFC 4007 §8: Keep the sockaddr_in6 scope ID of the arrival interface with the peer.
        address
            .as_sockaddr_in()
            .map(|v| SocketAddr::from(*v))
            .or_else(|| address.as_sockaddr_in6().map(|v| SocketAddr::from(*v)))
    }

    // RFC 2181 §4.1: the reply's source is the Query's destination address.
    pub(crate) fn destination(message: ControlMessageOwned) -> Option<IpAddr> {
        match message {
            ControlMessageOwned::Ipv4PacketInfo(info) => {
                // ip(7): Linux's ipi_spec_dst is the local address, also for broadcast datagrams.
                #[cfg(target_os = "linux")]
                let address = info.ipi_spec_dst;
                #[cfg(target_vendor = "apple")]
                let address = info.ipi_addr;
                Some(IpAddr::from(address.s_addr.to_ne_bytes()))
            }
            ControlMessageOwned::Ipv6PacketInfo(info) => Some(IpAddr::from(info.ipi6_addr.s6_addr)),
            _ => None,
        }
    }

    /// Receive one datagram and, on a wildcard socket, its destination address.
    pub(crate) async fn recv(
        socket: &UdpSocket,
        wildcard: bool,
        buffer: &mut [u8],
    ) -> io::Result<(usize, Reply)> {
        if !wildcard {
            let (length, peer) = socket.recv_from(buffer).await?;
            return Ok((length, peer.into()));
        }
        socket
            .async_io(Interest::READABLE, || {
                let mut control = Control([0; 64]);
                let mut slices = [IoSliceMut::new(buffer)];
                let message = recvmsg::<SockaddrStorage>(
                    socket.as_raw_fd(),
                    &mut slices,
                    Some(&mut control.0),
                    MsgFlags::MSG_DONTWAIT,
                )?;
                let peer = message
                    .address
                    .and_then(socket_address)
                    .ok_or(io::ErrorKind::InvalidData)?;
                let source = message
                    .cmsgs()
                    .ok()
                    .and_then(|mut messages| messages.find_map(destination));
                Ok((message.bytes, Reply { peer, source }))
            })
            .await
    }
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
pub(crate) fn enable(_: &socket2::Socket, _: bool) -> io::Result<()> {
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
pub(crate) async fn recv(
    socket: &UdpSocket,
    _: bool,
    buffer: &mut [u8],
) -> io::Result<(usize, Reply)> {
    let (length, peer) = socket.recv_from(buffer).await?;
    Ok((length, peer.into()))
}

#[cfg(all(test, any(target_os = "linux", target_vendor = "apple")))]
mod tests;
