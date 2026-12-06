use super::Zone;
use crate::{serial::serial_at_least, transfer::TransferRequest};
use pharos_proto::{MessageBuilder, NameRef, Section, Type};
use pharos_server::{Error, Protocol, Stream};
use std::sync::Arc;

impl Zone {
    /// Stream this Zone in response to a Zone Transfer request.
    pub fn transfer(self: Arc<Self>, request: TransferRequest<'_>) -> Result<Stream, Error> {
        self.transfer_with_question(request, true)
    }

    #[cfg_attr(not(feature = "plugin-auto"), allow(dead_code))]
    pub(crate) fn transfer_with_question(
        self: Arc<Self>,
        request: TransferRequest<'_>,
        preserve_question: bool,
    ) -> Result<Stream, Error> {
        let zone = self;
        let soa = zone
            .records
            .iter()
            .position(|rr| rr.rtype == Type::SOA)
            .ok_or(Error::InvalidQuery)?;
        let current = zone.serial().ok_or(Error::InvalidQuery)?;
        // RFC 5936 §2.1.2: QCLASS identifies the requested zone class.
        if request.qclass != zone.class {
            return Err(Error::InvalidQuery);
        }
        // RFC 1995 §2: equal or newer IXFR serials return only the current SOA.
        // RFC 1995 §6: An unknown requested version falls back to a full TCP zone transfer.
        // RFC 1982 §7: Serial zero is an ordinary SOA serial value.
        let only_soa = request.qtype == Type::IXFR
            && (request.protocol == Protocol::Udp || serial_at_least(request.serial, current));
        // CoreDNS parity (#75): a TCP up-to-date IXFR answer carries no AA; RFC 1995 §2 is silent.
        let authoritative = !(only_soa && request.protocol == Protocol::Tcp);
        let id = request.id;
        let flags = request.flags;
        let qtype = request.qtype;
        let qclass = request.qclass;
        let mut question = [0u8; 255];
        let mut question_len = 0;
        // RFC 5936 §2.2.2: the first Message copies the query Question.
        if preserve_question {
            for label in request.zone.labels() {
                question[question_len] = label.len() as u8;
                question_len += 1;
                question[question_len..question_len + label.len()].copy_from_slice(label);
                question_len += label.len();
            }
            question_len += 1;
        }
        let mut phase = 0u8;
        let mut index = 0usize;
        // RFC 5936 §2.2: the Zone snapshot is bounded by matching SOA records.
        // shortcut: Stream allocates once per Zone Transfer; see #50.
        // RFC 5936 §3: serve one immutable Zone version for this transfer.
        Ok(Stream::new(move |response| {
            if phase == 4 {
                return Ok(false);
            }
            if response.capacity() < 65535 {
                response.reserve(65535 - response.len());
            }
            let apex = NameRef::parse(zone.apex.as_wire(), 0).map_err(|_| Error::InvalidQuery)?;
            // RFC 8945 §5.3: reserve room for Listener-applied TSIG on each Message.
            // RFC 5936 §2.2.1: AXFR sets QR and AA and echoes ID and RD.
            // RFC 5936 §2.2.4: Keep the AXFR Authority section empty.
            let mut builder = MessageBuilder::new(
                response,
                64500,
                id,
                // RFC 5936 §2.2.1: Echo RD, but clear CD in the transfer response.
                0x8000 | if authoritative { 0x0400 } else { 0 } | (flags & 0x0100),
            )
            .map_err(Error::Build)?;
            let qname = if preserve_question {
                NameRef::parse(&question[..question_len], 0).map_err(|_| Error::InvalidQuery)?
            } else {
                apex
            };
            // RFC 5936 §2.2.2: subsequent Transfer Messages may repeat the Question.
            builder
                .question(qname, qtype, qclass)
                .map_err(Error::Build)?;
            // RFC 5936 §7.1: Send multiple resource records per response by default.
            let mut size = 0usize;
            loop {
                let previous = (phase, index);
                // RFC 3225 §3: include DNSSEC RRsets in zone transfers regardless of DO.
                let next = loop {
                    // RFC 4035 §3.1.5: zone transfers include authoritative DNSSEC records.
                    match phase {
                        0 => {
                            // RFC 1995 §4: full-zone IXFR starts and ends with the SOA.
                            // RFC 2181 §5.5: Duplicate the SOA only where transfer requires it.
                            phase = if only_soa { 4 } else { 1 };
                            break Some(&zone.records[soa]);
                        }
                        // RFC 2136 §7.18: Include occluded parent-zone names in zone transfers.
                        // RFC 5936 §3.5: AXFR includes occluded names in the Zone snapshot.
                        // RFC 5936 §3.1: Transfer every RR in this Zone snapshot.
                        1 | 2 => {
                            let rr = zone.records.get(index);
                            index += 1;
                            match rr {
                                Some(rr) => {
                                    let apex_record = rr.owner == zone.apex
                                        && (rr.rtype == Type::NS
                                            || rr.rtype == Type::RRSIG
                                                && rr.rdata.get(..2).is_some_and(|covered| {
                                                    covered == Type::NS.0.to_be_bytes()
                                                        || covered == Type::SOA.0.to_be_bytes()
                                                }));
                                    // RFC 5936 §3.3: AXFR includes glue registered with the Zone.
                                    if rr.rtype != Type::SOA && (phase == 1) == apex_record {
                                        break Some(rr);
                                    }
                                }
                                None => {
                                    phase += 1;
                                    index = 0;
                                }
                            }
                        }
                        // RFC 9103 §7.9.1: Final AXoT response repeats the first SOA.
                        3 => {
                            phase = 4;
                            // RFC 2181 §5.5: Keep both transfer-boundary SOAs at the same TTL.
                            break Some(&zone.records[soa]);
                        }
                        _ => break None,
                    }
                };
                let Some(rr) = next else {
                    break;
                };
                // RFC 5936 §2.2: include as many RRs per message as fit to amortize overhead.
                // RFC 1035 §§4.1.3, 4.2.2: keep RR batches within the TCP Message limit.
                let estimate = rr.owner.as_wire().len() + 10 + rr.rdata.len();
                if size > 0 && size + estimate > 63000 {
                    (phase, index) = previous;
                    break;
                }
                // RFC 5936 §2.2.3: each zone RR is written into the Answer section.
                let owner =
                    NameRef::parse(rr.owner.as_wire(), 0).map_err(|_| Error::InvalidQuery)?;
                // RFC 5936 §3.4: AXFR RDATA names are emitted without added compression.
                // RFC 5936 §2.2.4: Leave the Authority section empty in AXFR responses.
                if !builder
                    .record(
                        Section::Answer,
                        owner,
                        rr.rtype,
                        rr.class,
                        rr.ttl,
                        &rr.rdata,
                    )
                    .map_err(Error::Build)?
                {
                    return Err(Error::ResponseBufferTooSmall);
                }
                size += estimate;
            }
            // RFC 5936 §2.2.1: Header counts match the Questions and RRs in each Message section.
            let _ = builder.finish();
            Ok(true)
        }))
    }
}
