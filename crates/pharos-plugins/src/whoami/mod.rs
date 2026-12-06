pub(crate) mod setup;

use pharos_proto::{Class, MessageBuilder, NameRef, Opcode, Section, Type};
use pharos_server::{Context, Error, Outcome, Protocol};
use std::net::IpAddr;

/// Returns the client's address and protocol in the Additional section.
#[derive(Debug)]
pub struct Whoami;

impl pharos_server::Plugin for Whoami {
    async fn serve<N: pharos_server::Next + Send>(
        &self,
        context: &mut Context<'_, '_>,
        next: N,
    ) -> Outcome {
        // RFC 1034 §4.3.1 and RFC 3596 §2.1: serve only Internet-class Questions.
        if context
            .query
            .questions()
            .next()
            .is_some_and(|question| question.qclass != Class::IN)
        {
            return next.run(context).await;
        }
        match response(context) {
            Ok(()) => Outcome::Response,
            Err(error) => Outcome::Error(error),
        }
    }
}

fn response(context: &mut Context<'_, '_>) -> Result<(), Error> {
    let question = context.query.questions().next();
    let name = question.map_or_else(
        || NameRef::parse(&[0], 0).expect("root name"),
        |question| question.name,
    );
    // RFC 1034 §4.3.1 and RFC 3596 §2.1: these diagnostic address RRs use class IN.
    let class = Class::IN;
    // RFC 1035 §4.2.1: use 512 octets as the base UDP message-size limit.
    let max_size = context.max_response_size.max(512);
    if context.response.capacity() < max_size {
        if context.protocol == Protocol::Tcp {
            context
                .response
                .reserve(max_size.saturating_sub(context.response.len()));
        } else {
            return Err(Error::ResponseBufferTooSmall);
        }
    }
    // RFC 1035 §3.1: encoded domain names are limited to 255 octets.
    let mut srv_name = [0_u8; 255];
    // RFC 2782 §The format of the SRV RR; RFC 6335 §5.2: SRV owner is _Service._Proto.Name.
    srv_name[0] = 7;
    srv_name[1..8].copy_from_slice(b"_whoami");
    let label = match context.protocol {
        Protocol::Udp => b"_udp",
        Protocol::Tcp => b"_tcp",
    };
    srv_name[8] = 4;
    srv_name[9..13].copy_from_slice(label);
    let mut position = 13;
    for label in name.labels() {
        if position + 1 + label.len() >= srv_name.len() {
            return Err(Error::InvalidQuery);
        }
        srv_name[position] = label.len() as u8;
        position += 1;
        srv_name[position..position + label.len()].copy_from_slice(label);
        position += label.len();
    }
    let srv_name = NameRef::parse(&srv_name[..=position], 0).map_err(|_| Error::InvalidQuery)?;
    // RFC 1035 §4.1.1: The response copies the query ID and opcode, and sets QR.
    let mut flags = 0x8400 | (context.query.flags() & 0x7800);
    if context.query.opcode() == Opcode::QUERY {
        flags |= context.query.flags() & 0x0110;
    }
    let mut builder = MessageBuilder::new(context.response, max_size, context.query.id(), flags)
        .map_err(Error::Build)?;
    // RFC 1035 §4.1.2: The response repeats the single question from the query.
    if let Some(question) = question {
        builder
            .question(question.name, question.qtype, question.qclass)
            .map_err(Error::Build)?;
    }
    // RFC 1035 §3.2.2: IPv4 client addresses use the A record type.
    match context.client.ip() {
        IpAddr::V4(ip) => {
            builder.record(Section::Additional, name, Type::A, class, 0, &ip.octets())
        }
        // RFC 3596 §2.2: IPv6 address RDATA uses 128 bits in network byte order.
        IpAddr::V6(ip) => builder.record(
            Section::Additional,
            name,
            Type::AAAA,
            class,
            0,
            &ip.octets(),
        ),
    }
    .map_err(Error::Build)?;
    // RFC 2782 §2: SRV Priority, Weight, and Port are 16-bit network-order values.
    let port = context.client.port().to_be_bytes();
    builder
        .record(
            Section::Additional,
            srv_name,
            Type::SRV,
            class,
            0,
            // RFC 2782 §2: SRV Target "." means the service is unavailable at this domain.
            &[0, 0, 0, 0, port[0], port[1], 0],
        )
        .map_err(Error::Build)?;
    let _ = builder.finish();
    Ok(())
}
