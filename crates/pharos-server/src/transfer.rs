//! Zone Transfer client helpers.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use pharos_proto::{
    Class, Message, MessageBuilder, Name, NameRef, Rcode, TsigKey, TsigRecord, TsigStream, Type,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpSocket, TcpStream, UdpSocket},
    time::timeout,
};

// Bind the configured source address, else the unspecified address of the target's family.
fn source_or_any(source: Option<IpAddr>, target: SocketAddr) -> IpAddr {
    source.unwrap_or(if target.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    })
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Send an unsigned NOTIFY, retrying up to three times as CoreDNS does.
pub async fn notify(
    address: SocketAddr,
    zone: &Name,
    id: u16,
    deadline: Duration,
) -> io::Result<()> {
    notify_from(address, None, zone, id, deadline).await
}

/// Send a NOTIFY from an optional local address.
pub async fn notify_from(
    address: SocketAddr,
    source: Option<IpAddr>,
    zone: &Name,
    id: u16,
    deadline: Duration,
) -> io::Result<()> {
    // shortcut: one Query buffer allocation per NOTIFY; reuse it when callers batch Zones.
    let mut query = Vec::with_capacity(512);
    // RFC 1996 §4.5: NOTIFY has opcode 4, AA set, and an SOA Question.
    // RFC 1996 §3.9: Leave NOTIFY Answer, Authority, and Additional sections empty.
    let mut builder = MessageBuilder::new(&mut query, 512, id, 0x2400).map_err(io::Error::other)?;
    builder
        .question(
            NameRef::parse(zone.as_wire(), 0).map_err(io::Error::other)?,
            Type::SOA,
            Class::IN,
        )
        .map_err(io::Error::other)?;
    let _ = builder.finish();
    let bind = SocketAddr::new(source_or_any(source, address), 0);
    // RFC 1996 §3.4: Try UDP first and use TCP if UDP cannot complete NOTIFY.
    let socket = UdpSocket::bind(bind).await?;
    // RFC 1996 §3.6: Accept UDP responses only from the notified server's address and port.
    socket.connect(address).await?;
    // A NOTIFY Response echoes one Question, so a 1232-octet buffer (RFC 6891 §6.2.5) is ample.
    let mut wire = [0; 1232];
    let mut last_error = invalid("NOTIFY was not accepted");
    // RFC 1996 §3.6: a master retransmits NOTIFY until a matching Response or the retry limit.
    for _ in 0..3 {
        let result = timeout(deadline, async {
            socket.send(&query).await?;
            let len = socket.recv(&mut wire).await?;
            let response = notify_response(&wire[..len], id, zone)?;
            if response == Rcode::NOTIMP {
                // RFC 1996 §3.12: NOTIMP completes the NOTIFY transaction.
                return Ok(());
            }
            if response != Rcode::NOERROR {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("NOTIFY returned {response}"),
                ));
            }
            Ok(())
        })
        .await;
        match result {
            // RFC 1996 §3.3: A matching NOTIFY Response completes this notification attempt.
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => last_error = error,
            Err(error) => last_error = io::Error::new(io::ErrorKind::TimedOut, error),
        }
    }
    notify_tcp(address, source, zone, id, deadline, &query)
        .await
        .map_err(|tcp_error| {
            io::Error::new(
                tcp_error.kind(),
                format!(
                    "TCP NOTIFY fallback failed ({tcp_error}); UDP retries failed ({last_error})"
                ),
            )
        })
}

fn notify_response(wire: &[u8], id: u16, zone: &Name) -> io::Result<Rcode> {
    let response = Message::parse(wire).map_err(|_| invalid("invalid NOTIFY Response"))?;
    // RFC 1996 §3.3: Verify that a NOTIFY Response has QR set.
    if response.id() != id
        || response.flags() & 0xf800 != 0xa000
        || response.question_count() != 1
        || response.questions().next().is_none_or(|question| {
            question.name != *zone || question.qtype != Type::SOA || question.qclass != Class::IN
        })
    {
        return Err(invalid("NOTIFY Response does not match Query"));
    }
    Ok(response.rcode())
}

async fn notify_tcp(
    address: SocketAddr,
    source: Option<IpAddr>,
    zone: &Name,
    id: u16,
    deadline: Duration,
    query: &[u8],
) -> io::Result<()> {
    // RFC 1996 §3.4: Use TCP when UDP cannot complete the NOTIFY transaction.
    // RFC 1996 §3.5: Send one TCP NOTIFY and time out if no Response arrives by the deadline.
    timeout(deadline, async {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        let source = source_or_any(source, address);
        // RFC 1996 §3.4: Preserve configured source address on TCP fallback.
        socket.bind(SocketAddr::new(source, 0))?;
        let mut socket = socket.connect(address).await?;
        crate::write_tcp_frame(&mut socket, query).await?;
        let len = socket.read_u16().await?;
        let mut wire = vec![0; usize::from(len)];
        socket.read_exact(&mut wire).await?;
        match notify_response(&wire, id, zone)? {
            Rcode::NOERROR | Rcode::NOTIMP => Ok(()),
            rcode => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("NOTIFY returned {rcode}"),
            )),
        }
    })
    .await
    .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error))?
}

/// Receive an AXFR incrementally. The callback must discard partial data on error.
pub async fn axfr(
    address: SocketAddr,
    zone: &Name,
    id: u16,
    deadline: Duration,
    on_message: impl FnMut(Message<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut connection = AxfrConnection {
        socket: None,
        fallback_address: address,
        received_bytes: false,
    };
    axfr_inner(&mut connection, zone, id, deadline, None, on_message).await
}

/// Receive an AXFR over an existing TCP connection.
/// RFC 9103 §6.3.1: Reuse the connection that performed the SOA check.
// RFC 5936 §4.1.1: Prefer an already open TCP connection when starting AXFR.
pub async fn axfr_on_connection(
    socket: TcpStream,
    fallback_address: SocketAddr,
    zone: &Name,
    id: u16,
    deadline: Duration,
    on_message: impl FnMut(Message<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut connection = AxfrConnection {
        socket: Some(socket),
        fallback_address,
        received_bytes: false,
    };
    let mut on_message = on_message;
    match axfr_inner(&mut connection, zone, id, deadline, None, &mut on_message).await {
        Err(error) if !connection.received_bytes && stale_connection(&error) => {
            // RFC 9103 §6.3.1: Retry once if the reused connection closed before AXFR data arrived.
            // RFC 5936 §2.3: Keep recovery from a closed AXFR connection bounded.
            axfr_inner(&mut connection, zone, id, deadline, None, &mut on_message).await
        }
        result => result,
    }
}

/// Compatibility alias for [`axfr`] that retains the legacy public name.
pub async fn axfr_coredns(
    address: SocketAddr,
    zone: &Name,
    id: u16,
    deadline: Duration,
    on_message: impl FnMut(Message<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut connection = AxfrConnection {
        socket: None,
        fallback_address: address,
        received_bytes: false,
    };
    axfr_inner(&mut connection, zone, id, deadline, None, on_message).await
}

/// Receive an authenticated AXFR incrementally. Discard partial data on error;
/// unsigned intermediate Messages are not authenticated until the next TSIG.
// RFC 5936 §6: AXFR clients can authenticate transferred Messages with TSIG.
pub async fn axfr_signed(
    address: SocketAddr,
    zone: &Name,
    id: u16,
    deadline: Duration,
    key: &TsigKey,
    on_message: impl FnMut(Message<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut connection = AxfrConnection {
        socket: None,
        fallback_address: address,
        received_bytes: false,
    };
    axfr_inner(&mut connection, zone, id, deadline, Some(key), on_message).await
}

fn stale_connection(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
    )
}

async fn read_axfr_frame(
    socket: &mut TcpStream,
    wire: &mut Vec<u8>,
    received_bytes: &mut bool,
) -> io::Result<()> {
    let mut length = [0; 2];
    let mut offset = 0;
    while offset < length.len() {
        let count = socket.read(&mut length[offset..]).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "closed before AXFR response",
            ));
        }
        *received_bytes = true;
        offset += count;
    }
    wire.resize(usize::from(u16::from_be_bytes(length)), 0);
    socket.read_exact(wire).await?;
    Ok(())
}

struct AxfrConnection {
    socket: Option<TcpStream>,
    fallback_address: SocketAddr,
    received_bytes: bool,
}

async fn axfr_inner(
    connection: &mut AxfrConnection,
    zone: &Name,
    id: u16,
    deadline: Duration,
    key: Option<&TsigKey>,
    mut on_message: impl FnMut(Message<'_>) -> io::Result<()>,
) -> io::Result<()> {
    // shortcut: buffers are allocated once per Zone Transfer; reuse across transfers when needed.
    let mut query = Vec::with_capacity(512);
    // RFC 5936 §2.1.4: AXFR queries leave the Authority section empty.
    // RFC 5936 §2.1.1: AXFR queries use zero flags and required header counts.
    let mut builder = MessageBuilder::new(&mut query, 512, id, 0).map_err(io::Error::other)?;
    // RFC 5936 §2.1.2: The AXFR Question names the zone and uses QTYPE AXFR and class IN.
    builder
        .question(
            NameRef::parse(zone.as_wire(), 0).map_err(io::Error::other)?,
            Type::AXFR,
            Class::IN,
        )
        .map_err(io::Error::other)?;
    // RFC 5936 §2.1.3: The AXFR Query Answer section is empty.
    let _ = builder.finish();
    // RFC 5936 §2.1.5: AXFR queries may carry one transaction-authentication record.
    if let Some(key) = key {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        // RFC 8945 §4.3: authenticate the complete AXFR Query.
        // RFC 8945 §5.1: Append the request TSIG last and keep its MAC for the response.
        key.sign(&mut query, now, 300, None)
            .map_err(io::Error::other)?;
    }
    let mut verifier = if let Some(key) = key {
        let mac = TsigRecord::parse(&query).map_err(io::Error::other)?.mac;
        Some(TsigStream::new(key, mac))
    } else {
        None
    };
    // RFC 5936 §2: AXFR sessions use TCP.
    let mut socket = match connection.socket.take() {
        Some(socket) => socket,
        None => timeout(deadline, TcpStream::connect(connection.fallback_address)).await??,
    };
    // RFC 1035 §4.2.2: TCP Messages are prefixed with a two-octet length.
    timeout(deadline, crate::write_tcp_frame(&mut socket, &query)).await??;
    let mut wire = Vec::new();
    let mut opening = None;
    loop {
        // RFC 5936 §4.1.1: A remotely closed TCP connection cancels the client's AXFR session.
        timeout(
            deadline,
            read_axfr_frame(&mut socket, &mut wire, &mut connection.received_bytes),
        )
        .await??;
        // RFC 8945 §5.4: Verify expected Response TSIGs before passing Messages to the callback.
        if let Some(verifier) = verifier.as_mut() {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_secs();
            // RFC 8945 §5.3.1: authenticate each Message and chain its MAC.
            verifier
                .verify(&wire, now, 0)
                .map_err(|_| invalid("invalid AXFR TSIG"))?;
        }
        let message = Message::parse(&wire).map_err(|_| invalid("invalid AXFR Message"))?;
        // RFC 5936 §2.2: every Response belongs to the Query and carries its ID.
        // RFC 5936 §2: AXFR clients do not use the TC bit.
        // RFC 5936 §2.2.1: Stop the AXFR when a Response indicates an error.
        if message.id() != id || message.flags() & 0x8000 == 0 || message.rcode() != Rcode::NOERROR
        {
            return Err(invalid("invalid AXFR Response header"));
        }
        // RFC 5936 §2.2.2: Use a repeated response Question to verify the Zone when present.
        for question in message.questions() {
            if question.name != *zone
                || question.qtype != Type::AXFR
                || question.qclass != Class::IN
            {
                return Err(invalid("invalid AXFR Question"));
            }
        }
        if message.answer_count() == 0 {
            return Err(invalid("empty AXFR Response"));
        }
        let first_message = opening.is_none();
        if first_message {
            opening = Some(wire.clone());
        }
        let original = Message::parse(
            opening
                .as_deref()
                .ok_or_else(|| invalid("missing opening AXFR Message"))?,
        )
        .map_err(|_| invalid("invalid opening AXFR Message"))?;
        let first = original
            .answers()
            .next()
            .filter(|record| {
                record.rtype == Type::SOA && record.name == *zone && record.class == Class::IN
            })
            .ok_or_else(|| invalid("AXFR must begin with apex SOA"))?;
        let first_data = first.data().map_err(|_| invalid("invalid AXFR SOA"))?;
        let mut done = false;
        for (index, record) in message.answers().enumerate() {
            if record.rtype == Type::SOA && (!first_message || index > 0) {
                // RFC 5936 §2.2: the final RR must be the same SOA that opened the transfer.
                if record.name != first.name
                    || record.class != first.class
                    || record.ttl != first.ttl
                    || record.data().ok() != Some(first_data)
                    || index + 1 != usize::from(message.answer_count())
                {
                    return Err(invalid("invalid closing AXFR SOA"));
                }
                done = true;
            }
        }
        if done {
            // RFC 8945 §5.3.1: the final stream Message must be signed.
            if let Some(verifier) = &verifier {
                verifier
                    .finish()
                    .map_err(|_| invalid("unsigned final AXFR Message"))?;
            }
        }
        on_message(message)?;
        if done {
            // RFC 5936 §4.1.1: Close the idle TCP connection after AXFR completes.
            return Ok(());
        }
    }
}
