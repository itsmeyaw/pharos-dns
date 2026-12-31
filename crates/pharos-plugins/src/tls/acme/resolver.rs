//! The `resolver` option: wait until a DNS server shows the challenge TXT record before the CA is asked to validate it.

use std::{io, net::SocketAddr, time::Duration};

use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Rdata, Type};
use tokio::{
    net::{UdpSocket, lookup_host},
    time::{Instant, sleep_until, timeout_at},
};

use crate::proxy::same_questions;

/// How long the record may take to appear; certmagic waits up to 2 minutes (`DefaultPropagationTimeout`).
const PROPAGATION: Duration = Duration::from_secs(120);
const INTERVAL: Duration = Duration::from_secs(2);
const EXCHANGE: Duration = Duration::from_secs(3);

/// Poll `resolver` (`HOST:PORT`) until `record` has a TXT string equal to `value`.
// certmagic v0.25 DNS01Solver.Present: wait for propagation by asking the configured resolvers.
pub(crate) async fn wait(resolver: &str, record: &str, value: &str) -> io::Result<()> {
    let address = lookup_host(resolver)
        .await?
        .next()
        .ok_or_else(|| io::Error::other(format!("ACME resolver {resolver} has no address")))?;
    let deadline = Instant::now() + PROPAGATION;
    loop {
        // A lost or malformed answer is the same as an absent record: ask again until the deadline.
        let until = deadline.min(Instant::now() + EXCHANGE);
        if let Ok(Ok(true)) = timeout_at(until, visible(address, record, value, until)).await {
            return Ok(());
        }
        sleep_until(deadline.min(Instant::now() + INTERVAL)).await;
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{record} TXT did not appear at resolver {resolver}"),
            ));
        }
    }
}

async fn visible(
    resolver: SocketAddr,
    record: &str,
    value: &str,
    until: Instant,
) -> io::Result<bool> {
    let name: Name = record
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid challenge name"))?;
    let mut id = [0; 2];
    // RFC 5452 §9.2: use an unpredictable 16-bit Query ID.
    aws_lc_rs::rand::fill(&mut id).map_err(|_| io::Error::other("no random bytes"))?;
    let id = u16::from_be_bytes(id);
    // RFC 1035 §4.1.1: a standard Query with RD set asks the resolver to recurse.
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, id, 0x0100).map_err(io::Error::other)?;
    // RFC 1035 §4.1.2: encode QNAME, QTYPE, and QCLASS in each DNS question.
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).map_err(io::Error::other)?,
            Type::TXT,
            Class::IN,
        )
        .map_err(io::Error::other)?;
    let _ = builder.finish();
    // RFC 5452 §9.2: bind port 0 so the OS picks an ephemeral UDP source port.
    let socket = UdpSocket::bind(if resolver.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(resolver).await?;
    socket.send(&wire).await?;
    let query = Message::parse(&wire).map_err(io::Error::other)?;
    let mut response = vec![0; 4096];
    loop {
        // A flood keeps `recv` ready, so the caller's timer alone may not end this loop in time.
        if Instant::now() >= until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let len = socket.recv(&mut response).await?;
        let Ok(message) = Message::parse(&response[..len]) else {
            continue;
        };
        // RFC 5452 §9.1: ID, QR, opcode, name, class and type match, else keep waiting.
        if message.id() != id
            || !message.qr()
            || message.opcode() != query.opcode()
            || !same_questions(&query, &message)
        {
            continue;
        }
        return Ok(message.answers().any(|record| {
            matches!(record.data(), Ok(Rdata::Txt(txt)) if strings(txt) == value.as_bytes())
        }));
    }
}

// RFC 1035 §3.3.14: TXT RDATA is a sequence of length-prefixed character-strings, read as one value.
fn strings(mut rdata: &[u8]) -> Vec<u8> {
    let mut joined = Vec::new();
    while let Some((&len, rest)) = rdata.split_first() {
        let (text, rest) = rest.split_at(rest.len().min(usize::from(len)));
        joined.extend_from_slice(text);
        rdata = rest;
    }
    joined
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Section, Type};
    use tokio::{net::UdpSocket, time::Instant};

    use super::{EXCHANGE, PROPAGATION, strings, visible, wait};

    type Questions = &'static [(&'static str, Type, Class)];

    // A Response to `query` whose Answer is the awaited TXT record, with one field replaced.
    fn response(
        query: &[u8],
        flags: u16,
        questions: &[(&str, Type, Class)],
        value: &[u8],
    ) -> Vec<u8> {
        let id = Message::parse(query).unwrap().id();
        let mut wire = Vec::new();
        let mut builder = MessageBuilder::new(&mut wire, 512, id, flags).unwrap();
        for &(name, qtype, qclass) in questions {
            let name: Name = name.parse().unwrap();
            let name = NameRef::parse(name.as_wire(), 0).unwrap();
            builder.question(name, qtype, qclass).unwrap();
        }
        let owner: Name = "_acme-challenge.example.".parse().unwrap();
        builder
            .record_with(
                Section::Answer,
                NameRef::parse(owner.as_wire(), 0).unwrap(),
                Type::TXT,
                Class::IN,
                0,
                |writer| {
                    writer.write_bytes(&[value.len() as u8])?;
                    writer.write_bytes(value)
                },
            )
            .unwrap();
        let _ = builder.finish();
        wire
    }

    // RFC 5452 §9.1: ID, QR, opcode and the Question must match before the answer is used.
    #[tokio::test]
    async fn mismatched_responses_are_ignored() {
        const NAME: &str = "_acme-challenge.example.";
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut wire = [0; 512];
            let (len, peer) = server.recv_from(&mut wire).await.unwrap();
            let query = &wire[..len];
            let forged: [(u16, Questions); 6] = [
                (0x8180, &[("other.example.", Type::TXT, Class::IN)]),
                (0x8180, &[(NAME, Type::A, Class::IN)]),
                (0x8180, &[(NAME, Type::TXT, Class::CH)]),
                (0x8180, &[]),
                (0x8180, &[(NAME, Type::TXT, Class::IN); 2]),
                // Opcode NOTIFY.
                (0xa180, &[(NAME, Type::TXT, Class::IN)]),
            ];
            // QR clear, then a wrong ID.
            let asked: Questions = &[(NAME, Type::TXT, Class::IN)];
            let clear = response(query, 0x0180, asked, b"token");
            server.send_to(&clear, peer).await.unwrap();
            let mut wrong_id = response(query, 0x8180, asked, b"token");
            wrong_id[1] ^= 1;
            server.send_to(&wrong_id, peer).await.unwrap();
            for (flags, questions) in forged {
                let forged = response(query, flags, questions, b"token");
                server.send_to(&forged, peer).await.unwrap();
            }
            // The real answer, with the Question in another case, does not have the value yet.
            let real = [("_ACME-challenge.Example.", Type::TXT, Class::IN)];
            let real = response(query, 0x8180, &real, b"old");
            server.send_to(&real, peer).await.unwrap();
        });
        let until = Instant::now() + EXCHANGE;
        assert!(!visible(address, NAME, "token", until).await.unwrap());
    }

    // RFC 5452 §9.1: a stream of mismatches neither counts as the answer nor extends the deadline.
    #[tokio::test(start_paused = true)]
    async fn a_flood_of_mismatches_ends_at_the_deadline() {
        const NAME: &str = "_acme-challenge.example.";
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let address = server.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        // A thread, so the flood goes on while the runtime is busy reading it.
        let flood = std::thread::spawn(move || {
            let mut wire = [0; 512];
            let mut forged = None;
            while !stopped.load(Ordering::Relaxed) {
                if let Ok((len, peer)) = server.recv_from(&mut wire) {
                    let asked = [("other.example.", Type::TXT, Class::IN)];
                    forged = Some((response(&wire[..len], 0x8180, &asked, b"token"), peer));
                }
                if let Some((forged, peer)) = &forged {
                    let _ = server.send_to(forged, peer);
                }
            }
        });
        let start = Instant::now();
        let waiting = tokio::spawn(async move {
            let result = wait(&address.to_string(), NAME, "token").await;
            (result, Instant::now())
        });
        // The paused clock stands still while packets keep the runtime busy.
        while !waiting.is_finished() {
            tokio::time::advance(Duration::from_millis(100)).await;
        }
        stop.store(true, Ordering::Relaxed);
        flood.join().unwrap();
        let (result, end) = waiting.await.unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let elapsed = end - start;
        assert!(
            elapsed < PROPAGATION + Duration::from_secs(1),
            "{elapsed:?}"
        );
    }

    #[test]
    fn character_strings_are_joined() {
        assert_eq!(strings(&[2, b'a', b'b', 1, b'c']), b"abc");
        assert_eq!(
            strings(&[9, b'a']),
            b"a",
            "a truncated string yields what is there"
        );
        assert!(strings(&[]).is_empty());
    }
}
