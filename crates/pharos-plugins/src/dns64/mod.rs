//! DNS64 address synthesis.

pub(crate) mod setup;

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use pharos_corefile::{Cursor, Error};
use pharos_proto::{
    Class, Message, MessageBuilder, NameRef, Opcode, Rcode, Rdata, Record, Section, Type,
};
use pharos_server::{Context, Error as ServerError, Next, Outcome, Plugin, Protocol};
use tokio::time::{Instant, timeout_at};

// RFC 1034 §5.2.3: after a failed lookup, further ones end this long after it started; the failed
// one is timed by its own Plugin, and five seconds is also the `forward` Query deadline.
const FAILURE_BUDGET: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct Dns64 {
    prefix: [u8; 16],
    prefix_len: u8,
    translate_all: bool,
    allow_ipv4: bool,
    metrics: Vec<(SocketAddr, Arc<AtomicU64>)>,
}

impl Dns64 {
    pub(crate) fn parse(cursor: &mut Cursor<'_>) -> Result<Self, Error> {
        // RFC 6147 §5.2: use the Well-Known Prefix when no Pref64 is configured.
        let mut result = Self {
            // RFC 6052 §2.1: the default prefix is the well-known prefix 64:ff9b::/96.
            prefix: crate::rfc6052::WELL_KNOWN_PREFIX,
            prefix_len: 96,
            translate_all: false,
            allow_ipv4: false,
            metrics: Vec::new(),
        };
        while cursor.next() {
            let args = cursor.remaining_args();
            // RFC 6052 §3.4: Stateful use may configure a Network-Specific Prefix.
            if let [prefix] = args.as_slice() {
                // RFC 6147 §5.2: use the configured Pref64 instead of the Well-Known Prefix.
                (result.prefix, result.prefix_len) = parse_prefix(cursor, prefix)?;
                continue;
            }
            if !args.is_empty() {
                return Err(cursor.arg_err());
            }
            while cursor.next_block() {
                match cursor.val() {
                    "prefix" => {
                        let args = cursor.remaining_args();
                        let Some(prefix) = args.first() else {
                            return Err(cursor.arg_err());
                        };
                        (result.prefix, result.prefix_len) = parse_prefix(cursor, prefix)?;
                    }
                    "translate_all" => result.translate_all = true,
                    "allow_ipv4" => result.allow_ipv4 = true,
                    _ => return Err(cursor.error("unknown dns64 property")),
                }
            }
        }
        Ok(result)
    }

    pub(crate) fn set_metrics(
        &mut self,
        registry: &pharos_server::metrics::Registry,
        listeners: &[pharos_server::ListenerKey],
    ) {
        for listener in listeners {
            let address = listener.address;
            let server = if address.ip().is_unspecified() {
                format!("dns://:{}", address.port())
            } else {
                format!("dns://{address}")
            };
            self.metrics.push((address, registry.dns64(&server)));
        }
    }
}

fn parse_prefix(cursor: &Cursor<'_>, value: &str) -> Result<([u8; 16], u8), Error> {
    crate::rfc6052::parse(value).map_err(|error| {
        cursor.error(match error {
            crate::rfc6052::PrefixError::Format => "invalid dns64 prefix",
            crate::rfc6052::PrefixError::Length => "invalid dns64 prefix length",
            crate::rfc6052::PrefixError::WellKnownLength => {
                "invalid dns64 well-known prefix length"
            }
            crate::rfc6052::PrefixError::ReservedOctet => "invalid dns64 reserved octet",
        })
    })
}

/// Runs a Self Lookup, or returns `None` when the deadline passes first.
async fn within<T>(deadline: Option<Instant>, lookup: impl Future<Output = T>) -> Option<T> {
    match deadline {
        None => Some(lookup.await),
        Some(deadline) if Instant::now() < deadline => timeout_at(deadline, lookup).await.ok(),
        Some(_) => None,
    }
}

// RFC 6147 §5.1.4: IPv4-mapped AAAA records do not suppress DNS64 synthesis.
fn has_usable_aaaa(message: &Message<'_>) -> bool {
    message
        .answers()
        .any(|rr| rr.rtype == Type::AAAA && !is_excluded_aaaa(rr.rdata))
}

fn has_excluded_aaaa(message: &Message<'_>) -> bool {
    message
        .answers()
        .any(|rr| rr.rtype == Type::AAAA && is_excluded_aaaa(rr.rdata))
}

// RFC 6147 §5.1.4: The default exclusion set is IPv4-mapped IPv6 addresses.
fn is_excluded_aaaa(rdata: &[u8]) -> bool {
    let Ok(bytes) = <[u8; 16]>::try_from(rdata) else {
        return false;
    };
    Ipv6Addr::from(bytes).to_ipv4_mapped().is_some()
}

// RFC 1034 §3.6.2: follow the CNAME records from the looked-up name to the last link.
fn chain_end<'a>(response: &'a Message<'_>) -> Result<Option<NameRef<'a>>, ServerError> {
    let Some(question) = response.questions().next() else {
        return Ok(None);
    };
    let mut current = question.name;
    let mut followed = false;
    // Records in chain order need one pass; the bound keeps a shuffled or looping answer linear.
    // Sixteen passes may move along the chain, and the next one only finds its end.
    for _ in 0..=16 {
        let mut moved = false;
        for rr in response.answers() {
            if rr.rtype == Type::CNAME
                && rr.name == current
                && let Ok(Rdata::Cname(target)) = rr.data()
            {
                current = target;
                moved = true;
            }
        }
        if !moved {
            return Ok(followed.then_some(current));
        }
        followed = true;
    }
    Err(ServerError::SelfLookupDepth)
}

// RFC 6147 §§5.3.2–5.3.3: other records are returned unchanged.
fn copy_record(
    builder: &mut MessageBuilder<'_, Vec<u8>>,
    section: Section,
    rr: &Record<'_>,
) -> Result<(), ServerError> {
    let written = match rr.data() {
        Ok(data) => builder.record_with(section, rr.name, rr.rtype, rr.class, rr.ttl, |writer| {
            data.write(writer)
        }),
        // RFC 3597 §4: RDATA without names holds no compression pointer, so its octets can move.
        Err(_) if has_no_names(rr.rtype) => {
            builder.record(section, rr.name, rr.rtype, rr.class, rr.ttl, rr.rdata)
        }
        Err(_) if section == Section::Answer => return Err(ServerError::InvalidQuery),
        // RFC 3597 §4: a pointer in moved RDATA would dangle; leave the record out.
        Err(_) => return Ok(()),
    };
    written.map(drop).map_err(ServerError::Build)
}

// The types `Record::data` can reject whose RDATA holds no domain name.
fn has_no_names(rtype: Type) -> bool {
    matches!(
        rtype,
        Type::A
            | Type::AAAA
            | Type::TXT
            | Type::HINFO
            | Type::CAA
            | Type::URI
            | Type::DS
            | Type::CDS
            | Type::DNSKEY
            | Type::CDNSKEY
            | Type::NSEC3
            | Type::NSEC3PARAM
            | Type::TLSA
            | Type::SSHFP
            | Type::ZONEMD
            | Type::EUI48
            | Type::EUI64
            | Type::CSYNC
    )
}

fn filter_excluded_aaaa(cx: &mut Context<'_, '_>, original_wire: &[u8]) -> Result<(), ServerError> {
    let original = Message::parse(original_wire).map_err(|_| ServerError::InvalidQuery)?;
    let max = cx.max_response_size.max(512);
    if cx.response.capacity() < max {
        if cx.protocol == Protocol::Tcp {
            cx.response.reserve(max.saturating_sub(cx.response.len()));
        } else {
            return Err(ServerError::ResponseBufferTooSmall);
        }
    }
    let mut builder = MessageBuilder::new(cx.response, max, original.id(), original.flags())
        .map_err(ServerError::Build)?;
    for question in original.questions() {
        builder
            .question(question.name, question.qtype, question.qclass)
            .map_err(ServerError::Build)?;
    }
    for (section, records) in [
        (Section::Answer, original.answers()),
        (Section::Authority, original.authorities()),
        (Section::Additional, original.additionals()),
    ] {
        for rr in records {
            // RFC 6147 §5.1.4: Do not return AAAA records from the excluded IPv4-mapped range.
            if section == Section::Answer && rr.rtype == Type::AAAA && is_excluded_aaaa(rr.rdata) {
                continue;
            }
            copy_record(&mut builder, section, &rr)?;
        }
    }
    let _ = builder.finish();
    Ok(())
}

// RFC 6147 §5: DNS64 appears as a plain DNS server and alters Answer-section data for synthesis.
impl Plugin for Dns64 {
    async fn serve<N: Next + Send>(&self, cx: &mut Context<'_, '_>, next: N) -> Outcome {
        let query = cx.query;
        let Some(question) = query.questions().next() else {
            return next.run(cx).await;
        };
        // RFC 6147 §5.1: DNS64 applies to IN AAAA Queries from IPv6 clients.
        // RFC 6147 §5.3.1: process PTR queries for nonmatching prefixes as normal DNS queries.
        if question.qtype != Type::AAAA
            || question.qclass != Class::IN
            || (!self.allow_ipv4
                && (cx.client.is_ipv4() || cx.client.ip().to_canonical().is_ipv4()))
        {
            return next.run(cx).await;
        }
        // RFC 6147 §5.1: retrieve existing non-synthetic AAAA data before synthesis.
        let start = Instant::now();
        let outcome = next.run(cx).await;
        let original = match outcome {
            Outcome::Response => match Message::parse(cx.response) {
                Ok(message) => Some(message),
                Err(_) => return Outcome::Error(ServerError::InvalidQuery),
            },
            // RFC 6147 §§5.1.2–5.1.3: SERVFAIL, from a timeout too, counts as an empty AAAA answer.
            // A refusal or a rejected Query is a local verdict and starts no more work.
            Outcome::Unanswered(Rcode::SERVFAIL) => None,
            _ => return outcome,
        };
        let original_flags = original.map(|message| message.flags());
        let failed = original.is_none_or(|message| message.rcode() != Rcode::NOERROR);
        // RFC 6147 §5.1.2: NXDOMAIN remains a name error even when signatures are expired.
        if original.is_some_and(|message| message.rcode() == Rcode::NXDOMAIN) {
            return outcome;
        }
        // RFC 6147 §5.1.1: return existing AAAA data without synthesis by default.
        if let Some(message) = original
            && !failed
            && !self.translate_all
            && has_usable_aaaa(&message)
        {
            if has_excluded_aaaa(&message) {
                // RFC 1035 §4.1.4: Snapshot this rare path before re-encoding compression pointers.
                let original_wire = cx.response.clone();
                return match filter_excluded_aaaa(cx, &original_wire) {
                    Ok(()) => outcome,
                    Err(error) => Outcome::Error(error),
                };
            }
            return outcome;
        }
        // RFC 6147 §5.1.7: cap synthesized TTL at the negative SOA TTL or 600 seconds.
        let soa_ttl = original
            .and_then(|message| {
                message
                    .authorities()
                    .filter(|rr| rr.rtype == Type::SOA)
                    .last()
            })
            .map_or(600, |rr| rr.ttl);
        let excluded = original.is_some_and(|message| has_excluded_aaaa(&message));
        let deadline = failed.then(|| start + FAILURE_BUDGET);
        // RFC 6147 §5.1.6: Retrieve A records when the AAAA lookup provides no usable AAAA answer.
        let mut lookup = match within(deadline, cx.self_lookup_ref(question.name, Type::A)).await {
            Some(Ok(wire)) => wire,
            Some(Err(error)) => return Outcome::Error(error),
            None => return outcome,
        };
        let mut response = match Message::parse(&lookup) {
            Ok(message) => message,
            Err(_) => return Outcome::Error(ServerError::InvalidQuery),
        };
        // RFC 6147 §5.4: if the successful A lookup is empty, return the original AAAA response.
        // RFC 6147 §5.1.6: after a failed AAAA lookup the empty A answer is the basis instead.
        if !failed && response.rcode() == Rcode::NOERROR && response.answer_count() == 0 {
            if excluded {
                // RFC 1035 §4.1.4: Snapshot this rare path before re-encoding compression pointers.
                let original_wire = cx.response.clone();
                return match filter_excluded_aaaa(cx, &original_wire) {
                    Ok(()) => outcome,
                    Err(error) => Outcome::Error(error),
                };
            }
            return outcome;
        }
        let mut lookup_chain = Vec::new();
        let mut cname_hops = 0;
        loop {
            if response.rcode() != Rcode::NOERROR
                || response.answers().any(|rr| rr.rtype == Type::A)
            {
                break;
            }
            let target = match chain_end(&response) {
                Ok(Some(target)) => target,
                Ok(None) => break,
                Err(error) => return Outcome::Error(error),
            };
            // RFC 1034 §3.6.2: Bound alias chasing so cycles terminate with an error.
            // shortcut: allow eight A-target lookups; raise only with cycle-safe chain tracking.
            if cname_hops >= 8 {
                return Outcome::Error(ServerError::SelfLookupDepth);
            }
            cname_hops += 1;
            // RFC 6147 §5.1.5: Continue A lookup at the end of the chain until terminal data.
            // shortcut: following a CNAME allocates the chain Vec; skipped for direct A answers.
            let next = match within(deadline, cx.self_lookup_ref(target, Type::A)).await {
                Some(Ok(wire)) => wire,
                Some(Err(error)) => return Outcome::Error(error),
                None => return outcome,
            };
            lookup_chain.push(std::mem::replace(&mut lookup, next));
            response = match Message::parse(&lookup) {
                Ok(message) => message,
                Err(_) => return Outcome::Error(ServerError::InvalidQuery),
            };
        }
        let result = (|| {
            let max = cx.max_response_size.max(512);
            if cx.response.capacity() < max {
                if cx.protocol == Protocol::Tcp {
                    cx.response.reserve(max.saturating_sub(cx.response.len()));
                } else {
                    return Err(ServerError::ResponseBufferTooSmall);
                }
            }
            // RFC 6147 §5.4: Assemble the response for the original question.
            // RFC 1035 §4.1.1: construct a Response for the original Question.
            // RFC 6604 §2.2: This response builder leaves AD clear.
            let flags = 0x8000
                | (cx.query.flags() & 0x7800)
                | if cx.query.opcode() == Opcode::QUERY {
                    cx.query.flags() & 0x0110
                } else {
                    0
                }
                // RFC 6147 §5.4: role flags come from the original AAAA response, if there is one.
                // RFC 6147 §5.4 and RFC 1035 §4.1.1: retain final RCODE and TC on truncation.
                | (original_flags.unwrap_or(response.flags()) & 0x0480)
                | (response.flags() & 0x020f);
            let mut builder = MessageBuilder::new(cx.response, max, cx.query.id(), flags)
                .map_err(ServerError::Build)?;
            builder
                .question(question.name, question.qtype, question.qclass)
                .map_err(ServerError::Build)?;
            // RFC 6147 §5.1.5: Preserve CNAME or DNAME chains with synthesized AAAA records.
            for wire in lookup_chain.iter().chain(std::iter::once(&lookup)) {
                let message = Message::parse(wire).map_err(|_| ServerError::InvalidQuery)?;
                for rr in message.answers() {
                    // RFC 6147 §5.1.7: Synthesize AAAA records from Answer-section A records.
                    if rr.rtype == Type::A {
                        // RFC 6147 §5.1.6: a failed A lookup is returned as is, never synthesized.
                        if response.rcode() != Rcode::NOERROR {
                            continue;
                        }
                        let ipv4: [u8; 4] =
                            rr.rdata.try_into().map_err(|_| ServerError::InvalidQuery)?;
                        // RFC 6052 §3.1: Do not use the Well-Known Prefix for non-global IPv4.
                        if self.prefix_len == 96
                            && self.prefix == crate::rfc6052::WELL_KNOWN_PREFIX
                            && !crate::rfc6052::is_global_ipv4(Ipv4Addr::from(ipv4))
                        {
                            continue;
                        }
                        // RFC 6052 §3.3: Build IPv4-converted addresses from the prefix.
                        // RFC 6147 §5.2: Embed IPv4 in the prefix, skipping byte 8.
                        // RFC 6052 §2.3: Embed IPv4 after the prefix, skipping the u octet.
                        let mut ipv6 = self.prefix;
                        let mut index = usize::from(self.prefix_len / 8);
                        // RFC 6052 §2.2: byte 8 is reserved unless the prefix is /96.
                        // RFC 6147 §5.2: Use the RFC 6052 synthesis algorithm.
                        for byte in ipv4 {
                            if index == 8 {
                                index += 1;
                            }
                            ipv6[index] = byte;
                            index += 1;
                        }
                        builder
                            // RFC 6147 §5.1.7: Preserve NAME and CLASS and encode AAAA RDATA.
                            .record(
                                Section::Answer,
                                rr.name,
                                Type::AAAA,
                                rr.class,
                                rr.ttl.min(soa_ttl),
                                &ipv6,
                            )
                            .map_err(ServerError::Build)?;
                    } else {
                        // RFC 6147 §5.3.3: Re-encode non-A Answer records, no AAAA synthesis.
                        copy_record(&mut builder, Section::Answer, &rr)?;
                    }
                }
            }
            // RFC 6147 §5.4: Copy Authority and Additional from the final A lookup response.
            for (section, records) in [
                (Section::Authority, response.authorities()),
                (Section::Additional, response.additionals()),
            ] {
                // RFC 6147 §5.3.2: Do not synthesize records in the Additional section.
                for rr in records {
                    // RFC 9460 §4.2.1: DNS64 leaves SvcParam IP hints unchanged.
                    copy_record(&mut builder, section, &rr)?;
                }
            }
            let _ = builder.finish();
            Ok(())
        })();
        match result {
            Ok(()) => {
                if let Some((_, counter)) = self
                    .metrics
                    .iter()
                    .find(|(address, _)| *address == cx.local)
                {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                Outcome::Response
            }
            Err(error) => Outcome::Error(error),
        }
    }
}
