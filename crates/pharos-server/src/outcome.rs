use pharos_proto::{
    EdnsOption, EdnsOptions, Message, MessageBuilder, NameRef, Opt, Rcode, Record, Section,
    TsigKey, TsigRecord, Type,
};
use std::{
    hash::{Hash, Hasher},
    sync::Arc,
};

use crate::{
    Action, Error, Outcome, Protocol,
    admission::{write_error, write_error_without_opt, write_minimal},
};

/// Per-Query TSIG request; keys are shared with the Listener's configuration.
pub enum TsigSigning {
    Signed {
        key: Arc<TsigKey>,
        time: u64,
        fudge: u16,
        reserved: usize,
    },
    Error {
        key: Option<Arc<TsigKey>>,
        time: u64,
        code: u16,
        reserved: usize,
    },
}

// RFC 6891 §6.2.6: Allow EDNS UDP payloads above 512 octets up to responder capacity.
/// Maximum Response size allowed for this Query and protocol.
// RFC 4033 §9: Honor the requester's EDNS UDP payload size for DNSSEC responses.
pub fn response_limit(query: Message<'_>, protocol: Protocol) -> usize {
    if protocol == Protocol::Tcp {
        // RFC 1035 §4.2.2: TCP response size is limited by the two-octet length prefix.
        usize::from(u16::MAX)
    } else {
        // RFC 6891 §§6.2.3–6.2.5: cap UDP Responses at requester size and responder capacity.
        // RFC 1035 §4.2.1: Limit UDP responses without EDNS to 512 octets.
        usize::from(query.opt().map_or(512, Opt::response_udp_payload_size))
    }
}

/// Finish a Plugin outcome, reporting Plugin and malformed Response errors.
pub fn finish_outcome(
    query: Message<'_>,
    protocol: Protocol,
    outcome: Outcome,
    response: &mut Vec<u8>,
    log: impl FnMut(Error),
) -> Action {
    finish_outcome_signed(query, protocol, outcome, response, None, log)
}

// RFC 5001 §5: NSID is outside DNSSEC; the TSIG appended last covers the Response.
/// Finish the Response and append any requested TSIG as the last operation.
pub fn finish_outcome_signed(
    query: Message<'_>,
    protocol: Protocol,
    outcome: Outcome,
    response: &mut Vec<u8>,
    signing: Option<TsigSigning>,
    log: impl FnMut(Error),
) -> Action {
    finish(query, protocol, outcome, response, (signing, None), log)
}

/// [`finish_outcome_signed`] that also adds an Extended DNS Error when the Response has an OPT.
pub(crate) fn finish(
    query: Message<'_>,
    protocol: Protocol,
    outcome: Outcome,
    response: &mut Vec<u8>,
    (signing, extended_error): (Option<TsigSigning>, Option<u16>),
    mut log: impl FnMut(Error),
) -> Action {
    match outcome {
        Outcome::Drop => return Action::Drop,
        Outcome::Stream(mut stream) => {
            if protocol == Protocol::Tcp {
                match signing {
                    // RFC 5936 §2.2.5: Include transaction-security records in AXFR responses.
                    Some(TsigSigning::Signed { key, fudge, .. }) => {
                        stream.signing = Some(crate::StreamSigning { key, fudge });
                    }
                    Some(TsigSigning::Error { .. }) => return Action::Drop,
                    None => {}
                }
                stream.edns = query.opt().map(Opt::dnssec_ok);
                return Action::Stream(stream);
            }
            let qtype = query.questions().next().map(|q| q.qtype);
            if qtype == Some(Type::IXFR) {
                if let Err(error) = udp_ixfr(query, &mut stream, response) {
                    log(error);
                    write_error_without_opt(query, response, Rcode::SERVFAIL);
                }
            } else {
                // RFC 5936 §4.2: AXFR is carried over TCP, not UDP.
                write_error_without_opt(query, response, Rcode::REFUSED);
            }
        }
        // RFC 1035 §4.1.1: Return an accepted response RCODE in the DNS header.
        Outcome::Unanswered(code) => {
            // RFC 2136 §3.1.1: NOTAUTH reports an UPDATE outside server authority.
            if !matches!(
                code,
                Rcode::SERVFAIL | Rcode::REFUSED | Rcode::FORMERR | Rcode::NOTIMP | Rcode::NOTAUTH
            ) {
                return Action::Drop;
            }
            write_error_without_opt(query, response, code);
        }
        // RFC 1035 §4.1.1: Encode a processing error as RCODE 2 (SERVFAIL).
        // RFC 9250 §4.3.2: Return DNS errors, including SERVFAIL, in DNS Responses.
        Outcome::Error(error) => {
            log(error);
            write_error_without_opt(query, response, Rcode::SERVFAIL);
        }
        Outcome::Response => {
            // RFC 8945 §5.5: a signed Response that Pharos only relays passes unchanged, because
            // any edit, OPT included, breaks its MAC.
            if signing.is_none() && relays_signed_response(query, response) {
                let limit = response_limit(query, protocol);
                if response.len() > limit {
                    // RFC 8945 §5.3: no signed truncated form exists without the key; TC without
                    // a TSIG sends the client to TCP, where the signed Response fits.
                    let flags = (u16::from_be_bytes([response[2], response[3]]) | 0x0200) & !0x002f;
                    write_minimal(query, response, flags, Rcode::NOERROR, limit, query.opt());
                }
                return Action::Respond;
            }
        }
    }
    // RFC 8945 §5.3: the complete TSIG must fit within the advertised UDP size.
    let reserved = signing.as_ref().map_or(0, |request| match request {
        TsigSigning::Signed { reserved, .. } | TsigSigning::Error { reserved, .. } => *reserved,
    });
    let signed = signing.is_some();
    let before = signed
        .then(|| Message::parse(response).ok())
        .flatten()
        .map(|message| {
            message.answer_count() as usize
                + message.authority_count() as usize
                + message
                    .additionals()
                    .filter(|rr| rr.rtype != Type::OPT)
                    .count()
        });
    let result = response_limit(query, protocol)
        .checked_sub(reserved)
        .ok_or(Error::ResponseBufferTooSmall)
        .and_then(|limit| scrub(query, limit, protocol, response))
        .and_then(|()| match extended_error {
            Some(info_code) => append_extended_error(response, info_code),
            None => Ok(()),
        })
        .and_then(|()| {
            if !signed {
                return Ok(());
            }
            let message = Message::parse(response).map_err(|_| Error::InvalidQuery)?;
            let after = message.answer_count() as usize
                + message.authority_count() as usize
                + message
                    .additionals()
                    .filter(|rr| rr.rtype != Type::OPT)
                    .count();
            if before.is_some_and(|count| count > after) {
                // RFC 8945 §5.3: a TSIG-truncated Response contains only the Question and TSIG.
                // RFC 6891 §7: and the OPT, when the Query had one.
                let flags = (message.flags() | 0x0200) & !0x000f;
                let limit = response_limit(query, protocol) - reserved;
                write_minimal(query, response, flags, Rcode::NOERROR, limit, query.opt());
            }
            Ok(())
        })
        .and_then(|()| match signing {
            Some(request) => append_tsig(query, protocol, response, request),
            None => Ok(()),
        });
    if let Err(error) = result {
        log(error);
        // RFC 8945 §5.3: never substitute an unsigned Response to a signed Query.
        if signed {
            return Action::Drop;
        }
        write_error(query, response, Rcode::SERVFAIL);
    }
    Action::Respond
}

// RFC 8914 §2: EDE is an option in the OPT, which `scrub` leaves last; no OPT, no EDE (RFC 6891 §7).
fn append_extended_error(wire: &mut Vec<u8>, info_code: u16) -> Result<(), Error> {
    let message = Message::parse(wire).map_err(|_| Error::InvalidQuery)?;
    let Some(start) = message
        .additionals()
        .find(|record| record.rtype == Type::OPT)
        .map(|record| (record.rdata_offset, record.rdata.len()))
        .filter(|(start, len)| start + len == wire.len())
        .map(|(start, _)| start)
    else {
        return Ok(());
    };
    EdnsOption::ExtendedError {
        info_code,
        extra_text: b"",
    }
    .encode(wire)
    .map_err(|_| Error::Internal)?;
    let new_len = u16::try_from(wire.len() - start).map_err(|_| Error::ResponseBufferTooSmall)?;
    wire[start - 2..start].copy_from_slice(&new_len.to_be_bytes());
    Ok(())
}

fn relays_signed_response(query: Message<'_>, response: &[u8]) -> bool {
    // RFC 8945 §5.3: a TKEY Response can be signed although its Query is not.
    let tkey = || {
        query
            .questions()
            .next()
            .is_some_and(|question| question.qtype == Type::TKEY)
    };
    // The count keeps an unsigned Query with OPT from walking its records.
    let signed =
        query.additional_count() > u16::from(query.opt().is_some()) && has_final_signature(query);
    (signed || tkey()) && Message::parse(response).is_ok_and(has_final_signature)
}

// RFC 8945 §5.1 and RFC 2931 §3.1: TSIG or SIG(0), a SIG with Type Covered 0, is the last record.
fn has_final_signature(message: Message<'_>) -> bool {
    message.additionals().last().is_some_and(|record| {
        record.rtype == Type::TSIG || record.rtype == Type::SIG && record.rdata.starts_with(&[0, 0])
    })
}

fn udp_ixfr(
    query: Message<'_>,
    stream: &mut crate::Stream,
    response: &mut Vec<u8>,
) -> Result<(), Error> {
    // shortcut: one temporary Message allocation per UDP IXFR; reuse a transfer buffer when available.
    let mut first = Vec::new();
    if !stream.next(&mut first)? {
        return Err(Error::InvalidQuery);
    }
    let message = Message::parse(&first).map_err(|_| Error::InvalidQuery)?;
    let record = message
        .answers()
        .next()
        .filter(|record| record.rtype == Type::SOA)
        .ok_or(Error::InvalidQuery)?;
    let data = record.data().map_err(|_| Error::InvalidQuery)?;
    let question = query.questions().next().ok_or(Error::InvalidQuery)?;
    // RFC 1995 §2: UDP IXFR returns the current SOA when the full transfer does not fit.
    let mut builder = MessageBuilder::new(
        response,
        response_limit(query, Protocol::Udp),
        query.id(),
        message.flags(),
    )
    .map_err(Error::Build)?;
    builder
        .question(question.name, question.qtype, question.qclass)
        .map_err(Error::Build)?;
    builder
        .record_with(
            Section::Answer,
            record.name,
            Type::SOA,
            record.class,
            record.ttl,
            |writer| data.write(writer),
        )
        .map_err(Error::Build)?;
    let _ = builder.finish();
    Ok(())
}

// RFC 7766 §4: Without EDNS(0), truncate UDP responses above 512 octets and set TC.
fn scrub(
    query: Message<'_>,
    limit: usize,
    protocol: Protocol,
    wire: &mut Vec<u8>,
) -> Result<(), Error> {
    let message = Message::parse(wire).map_err(|_| Error::InvalidQuery)?;
    // RFC 6891 §7: Omit OPT when the request did not include an OPT record.
    if query.opt().is_none() && message.opt().is_none() && wire.len() <= limit {
        return Ok(());
    }
    let existing = message.opt();
    let rcode = message.rcode();
    // RFC 6891 §6.1.1: an EDNS request requires an OPT record in the response.
    // RFC 7828 §3.3.1: UDP keepalive has no effect; only registered options are echoed.
    // RFC 6891 §6.2.6: Process EDNS options when forming the forwarder's client response.
    let mut response_opt = query
        .opt()
        .map(|opt| opt.response_registered(existing, rcode));
    // RFC 5001 §3.4: Count NSID option bytes in the OPT length of the size budget.
    let mut opt_len = response_opt.map_or(0, |opt| opt.wire_len());
    // RFC 8914 §3: give up EDE before any other data, its EXTRA-TEXT first; TC marks a dropped one.
    let records_end = wire.len() - existing.map_or(0, |opt| 11 + opt.options().as_bytes().len());
    let mut ede_limit = usize::MAX;
    let mut dropped_ede = false;
    if let Some(opt) = response_opt.as_mut()
        && records_end + opt_len > limit
    {
        ede_limit = 2;
        *opt = opt.limit_ede(ede_limit);
        opt_len = opt.wire_len();
        if records_end + opt_len > limit {
            ede_limit = 0;
            *opt = opt.limit_ede(ede_limit);
            let without = opt.wire_len();
            dropped_ede = without < opt_len;
            opt_len = without;
        }
    }
    // RFC 6891 §7: a truncated EDNS response must retain the question and OPT record.
    let budget = limit
        .checked_sub(opt_len)
        .ok_or(Error::ResponseBufferTooSmall)?;
    let mut end = 12
        + message
            .questions()
            .map(|q| q.name.wire_len() + 4)
            .sum::<usize>();
    if end > budget {
        return Err(Error::ResponseBufferTooSmall);
    }
    let question_end = end;
    let mut counts = [message.question_count(), 0, 0, 0];
    let original = [
        message.question_count(),
        message.answer_count(),
        message.authority_count(),
        message.additional_count() - u16::from(existing.is_some()),
    ];
    let mut stopped = false;
    let mut required_truncated = false;
    let mut patch = None;
    for (section, records) in [
        (1, message.answers()),
        (2, message.authorities()),
        (3, message.additionals()),
    ] {
        for record in records {
            if record.rtype == Type::OPT {
                // RFC 6891 §6.1.1: OPT need not be last; the records after it stay when only its
                // CLASS and TTL change. A signature among them covers more than this Query asked for.
                if counts[3] + 1 < message.additional_count()
                    && wire.len() <= limit
                    && let Some((size, ttl)) =
                        response_opt.and_then(|opt| opt.header_for(record.rdata))
                    && !has_final_signature(message)
                {
                    patch = Some((record.ttl_offset - 2, size, ttl));
                    stopped = true;
                    break;
                }
                // shortcut: records following a changed OPT are dropped to preserve compression offsets.
                stopped = true;
                break;
            }
            let next = record.rdata_offset + record.rdata.len();
            if next > budget {
                stopped = true;
                required_truncated = section != 3;
                break;
            }
            end = next;
            counts[section] += 1;
        }
        if stopped {
            break;
        }
    }
    // RFC 1035 §4.1.3: CLASS then TTL; the RDATA and every offset stay where they are.
    if let Some((class, size, ttl)) = patch {
        wire[class..class + 2].copy_from_slice(&u16::to_be_bytes(size));
        wire[class + 2..class + 6].copy_from_slice(&u32::to_be_bytes(ttl));
        return Ok(());
    }
    if required_truncated {
        // RFC 2181 §9: Keep earlier complete RRsets and drop any group split by the cutoff.
        let (safe_end, answer_count, authority_count) =
            required_section_end(message, question_end, end);
        end = safe_end;
        counts[1] = answer_count;
        counts[2] = authority_count;
        counts[3] = 0;
    }
    let mut missing_glue = false;
    if !required_truncated && counts[3] < original[3] {
        // RFC 2181 §9: an optional Additional RRset split by the cutoff is omitted whole.
        let start = message
            .answers()
            .chain(message.authorities())
            .last()
            .map_or(question_end, |record| {
                record.rdata_offset + record.rdata.len()
            });
        end = contiguous_rrset_end(message.additionals(), start, end)
            .unwrap_or_else(|| paired_rrset_end(message, start, end));
        counts[3] = message
            .additionals()
            .take_while(|record| record.rdata_offset + record.rdata.len() <= end)
            .count() as u16;
        missing_glue = omits_in_domain_glue(message, counts[3]);
    }
    // RFC 2181 §9 and RFC 4035 §3.1.1: optional Additional omissions alone do not set TC.
    let truncated = dropped_ede || missing_glue || counts[1..3] != original[1..3];
    let existing_options_len = existing.map(|opt| opt.options().as_bytes().len());
    if response_opt.is_some() {
        counts[3] += 1;
    }
    if end + opt_len > wire.capacity() {
        if protocol == Protocol::Udp {
            return Err(Error::ResponseBufferTooSmall);
        }
        wire.reserve((end + opt_len).saturating_sub(wire.len()));
    }
    // RFC 7871 §7.2.2: Select ECS according to the Query, not the upstream alone.
    // RFC 1035 §4.1.3 and RFC 6891 §6.1.2: Encode RDLENGTH from the selected RDATA.
    if let Some(opt) = query.opt() {
        match existing_options_len {
            None => {
                wire.truncate(end);
                opt.response_registered(None, rcode)
                    .limit_ede(ede_limit)
                    .encode(wire)
                    .map_err(Error::Build)?;
            }
            Some(len) if len <= 512 => {
                encode_preserved_opt::<512>(opt, rcode, ede_limit, end, wire)?;
            }
            Some(len) if len <= 4096 => {
                encode_preserved_opt::<4096>(opt, rcode, ede_limit, end, wire)?;
            }
            Some(_) => encode_preserved_opt::<65535>(opt, rcode, ede_limit, end, wire)?,
        }
    } else {
        wire.truncate(end);
    }
    // RFC 5625 §4.4: Set TC on local truncation and preserve any upstream TC bit.
    if truncated {
        wire[2] |= 0x02;
    }
    // RFC 1035 §4.1.1: header counts describe the records in each response section.
    for (i, count) in counts.into_iter().enumerate() {
        wire[4 + 2 * i..6 + 2 * i].copy_from_slice(&count.to_be_bytes());
    }
    Ok(())
}

// RFC 6891 §6.1.2: Preserve upstream option bytes while relocating the encoded OPT.
// RFC 6891 §6.1.2: Keep the maximum-size OPT scratch off the common-path stack.
#[inline(never)]
fn encode_preserved_opt<const N: usize>(
    query: Opt<'_>,
    rcode: Rcode,
    ede_limit: usize,
    end: usize,
    wire: &mut Vec<u8>,
) -> Result<(), Error> {
    let existing = Message::parse(wire)
        .map_err(|_| Error::InvalidQuery)?
        .opt()
        .ok_or(Error::InvalidQuery)?;
    let mut scratch = [0; N];
    let len = existing.options().as_bytes().len();
    scratch[..len].copy_from_slice(existing.options().as_bytes());
    let existing = Opt::new(
        existing.udp_payload_size(),
        existing.extended_rcode(),
        existing.version(),
        existing.flags(),
        EdnsOptions::parse(&scratch[..len]).map_err(|_| Error::InvalidQuery)?,
    );
    wire.truncate(end);
    query
        .response_registered(Some(existing), rcode)
        .limit_ede(ede_limit)
        .encode(wire)
        .map_err(Error::Build)
}

// RFC 2181 §9: move truncation before every required RRset that crosses the size limit.
fn required_section_end(
    message: Message<'_>,
    question_end: usize,
    end: usize,
) -> (usize, u16, u16) {
    let required = || message.answers().chain(message.authorities());
    let end = contiguous_rrset_end(required(), question_end, end)
        .unwrap_or_else(|| spanning_rrset_end(message, question_end, end));
    let answer_count = message
        .answers()
        .take_while(|record| record.rdata_offset + record.rdata.len() <= end)
        .count() as u16;
    let authority_count = message
        .authorities()
        .take_while(|record| record.rdata_offset + record.rdata.len() <= end)
        .count() as u16;
    (end, answer_count, authority_count)
}

fn rrset_key<'a>(record: &pharos_proto::Record<'a>) -> RrsetKey<'a> {
    RrsetKey {
        name: record.name,
        rtype: record.rtype,
        class: record.class,
        // RFC 4035 §2.2: RRSIG RRs form no RRset, so keep each covered type apart.
        covered: match record.rdata {
            [high, low, ..] if record.rtype == Type::RRSIG => u16::from_be_bytes([*high, *low]),
            _ => 0,
        },
    }
}

// RFC 9471 §3.1: a Referral must set TC when in-domain glue does not fit.
fn omits_in_domain_glue(message: Message<'_>, kept: u16) -> bool {
    // RFC 2181 §5.2: a Referral holds one NS RRset, so its first owner names the delegation.
    let Some(delegation) = message.authorities().find(|rr| rr.rtype == Type::NS) else {
        return false;
    };
    let qtype = message.questions().next().map(|question| question.qtype);
    message.rcode() == Rcode::NOERROR
        && message.answers().all(|rr| {
            Some(rr.rtype) != qtype && matches!(rr.rtype, Type::CNAME | Type::DNAME | Type::RRSIG)
        })
        && !message.authorities().any(|rr| rr.rtype == Type::SOA)
        && message
            .additionals()
            .skip(usize::from(kept))
            .filter(|rr| matches!(rr.rtype, Type::A | Type::AAAA))
            .any(|glue| glue.name.is_subdomain_of(delegation.name))
}

// RFC 2181 §9: Contiguous RRsets cannot overlap; only a key seen on both sides of the cutoff can
// widen a span, and that case returns None for the exact analysis. Allocation-free.
fn contiguous_rrset_end<'a>(
    records: impl Iterator<Item = Record<'a>>,
    mut start: usize,
    cut: usize,
) -> Option<usize> {
    const MAX_LEFT_RUNS: usize = 64;
    let mut left = [0u64; MAX_LEFT_RUNS];
    let mut left_runs = 0;
    let mut end = cut;
    let mut run: Option<(RrsetKey<'_>, usize, usize)> = None;
    let close = |run: Option<(RrsetKey<'_>, usize, usize)>, end: &mut usize| {
        if let Some((_, run_start, run_end)) = run
            && run_start < cut
            && cut < run_end
        {
            *end = run_start;
        }
    };
    for record in records {
        let key = rrset_key(&record);
        let record_end = record.rdata_offset + record.rdata.len();
        match run.as_mut() {
            Some((run_key, _, run_end)) if *run_key == key => *run_end = record_end,
            _ => {
                close(run.take(), &mut end);
                let fingerprint = key.fingerprint();
                if start < cut {
                    if left_runs == MAX_LEFT_RUNS || left[..left_runs].contains(&fingerprint) {
                        return None;
                    }
                    left[left_runs] = fingerprint;
                    left_runs += 1;
                } else if left[..left_runs].contains(&fingerprint) {
                    return None;
                }
                run = Some((key, start, record_end));
            }
        }
        start = record_end;
    }
    close(run.take(), &mut end);
    Some(end)
}

// RFC 2181 §9: the cut for Additional data that `contiguous_rrset_end` cannot decide. Members are
// compared in pairs up to a fixed count, so an Upstream cannot force an allocation or a long scan;
// above it the whole Additional section goes, which always satisfies the rule. Equal fingerprints
// of different RRsets only move the cut earlier.
fn paired_rrset_end(message: Message<'_>, start: usize, cut: usize) -> usize {
    const MAX_PAIRED: usize = 128;
    if usize::from(message.additional_count()) > MAX_PAIRED {
        return start;
    }
    let mut keys = [0u64; MAX_PAIRED];
    let mut starts = [0usize; MAX_PAIRED];
    let mut len = 0;
    let mut offset = start;
    for record in message.additionals() {
        keys[len] = rrset_key(&record).fingerprint();
        starts[len] = offset;
        offset = record.rdata_offset + record.rdata.len();
        len += 1;
    }
    let keys = &keys[..len];
    let mut end = start;
    // One past the last member of any RRset that starts before `index`.
    let mut reach = 0;
    for (index, key) in keys.iter().enumerate() {
        if reach <= index && starts[index] <= cut {
            end = starts[index];
        }
        let last = keys.iter().rposition(|other| other == key).unwrap_or(index);
        reach = reach.max(last + 1);
    }
    if offset <= cut { offset } else { end }
}

// RFC 2181 §9: Interleaved RRsets span other records, so merge overlapping spans.
fn spanning_rrset_end(message: Message<'_>, question_end: usize, mut end: usize) -> usize {
    let mut rrsets = std::collections::HashMap::new();
    let mut start = question_end;
    for record in message.answers().chain(message.authorities()) {
        let record_end = record.rdata_offset + record.rdata.len();
        rrsets
            .entry(rrset_key(&record))
            .and_modify(|range: &mut (usize, usize)| range.1 = record_end)
            .or_insert((start, record_end));
        start = record_end;
    }
    let mut ranges = rrsets.into_values().collect::<Vec<_>>();
    ranges.sort_unstable_by_key(|(start, _)| *start);
    let mut component = None;
    let mut component_end = 0;
    for (start, range_end) in ranges {
        if start < component_end {
            component_end = component_end.max(range_end);
        } else {
            if let Some(first) = component.filter(|first| *first < end && end < component_end) {
                end = first;
                break;
            }
            component = Some(start);
            component_end = range_end;
        }
    }
    if let Some(first) = component.filter(|first| *first < end && end < component_end) {
        end = first;
    }
    end
}

#[derive(Clone, Copy)]
struct RrsetKey<'a> {
    name: NameRef<'a>,
    rtype: Type,
    class: pharos_proto::Class,
    covered: u16,
}

impl PartialEq for RrsetKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.rtype == other.rtype
            && self.class == other.class
            && self.covered == other.covered
    }
}

impl Eq for RrsetKey<'_> {}

impl RrsetKey<'_> {
    // RFC 4343 §3: Fold ASCII case so equal owner names share a fingerprint (FNV-1a over label bytes).
    fn fingerprint(&self) -> u64 {
        const PRIME: u64 = 0x0000_0100_0000_01b3;
        let mut hash = 0xcbf2_9ce4_8422_2325
            ^ (u64::from(self.covered) << 32
                | u64::from(self.rtype.0) << 16
                | u64::from(self.class.0));
        for label in self.name.labels() {
            hash = (hash ^ label.len() as u64).wrapping_mul(PRIME);
            for byte in label {
                hash = (hash ^ u64::from(byte.to_ascii_lowercase())).wrapping_mul(PRIME);
            }
        }
        hash
    }
}

impl Hash for RrsetKey<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.fingerprint());
    }
}

fn append_tsig(
    query: Message<'_>,
    protocol: Protocol,
    wire: &mut Vec<u8>,
    request: TsigSigning,
) -> Result<(), Error> {
    let record = TsigRecord::parse(query.as_wire()).map_err(|_| Error::InvalidQuery)?;
    let reserved = match &request {
        TsigSigning::Signed { reserved, .. } | TsigSigning::Error { reserved, .. } => *reserved,
    };
    if wire.capacity() < wire.len() + reserved {
        if protocol == Protocol::Udp {
            return Err(Error::ResponseBufferTooSmall);
        }
        wire.reserve(reserved);
    }
    match request {
        TsigSigning::Signed {
            key, time, fudge, ..
        } => {
            // RFC 8945 §4.3.1: the Response MAC includes the authenticated Query MAC.
            // RFC 8945 §5.2.2.1: Use the verified truncated Query MAC in the Response MAC.
            // RFC 8945 §5.3: The Response MAC covers the Query MAC, Message, and TSIG variables.
            key.sign(wire, time, fudge, Some(record.mac))
                .map_err(|_| Error::InvalidQuery)
        }
        TsigSigning::Error {
            key: Some(key),
            time,
            ..
        } => {
            key.sign_error_response(wire, query.as_wire(), time, 0)
                .map_err(|_| Error::InvalidQuery)?
                .ok_or(Error::InvalidQuery)?;
            Ok(())
        }
        TsigSigning::Error {
            key: None, code, ..
        } => {
            let algorithm_len = record
                .algorithm
                .labels()
                .map(|l| l.len() + 1)
                .sum::<usize>()
                + 1;
            // RFC 8945 §5.3.2: BADKEY and BADSIG carry an empty MAC.
            // RFC 8945 §4.2: Encode the TSIG error record fields in network byte order.
            for label in record.owner.labels() {
                wire.push(label.len() as u8);
                wire.extend_from_slice(label);
            }
            wire.push(0);
            wire.extend_from_slice(&[0, 250, 0, 255, 0, 0, 0, 0]);
            wire.extend_from_slice(&((algorithm_len + 16) as u16).to_be_bytes());
            for label in record.algorithm.labels() {
                wire.push(label.len() as u8);
                wire.extend_from_slice(label);
            }
            wire.push(0);
            wire.extend_from_slice(&[0; 6]);
            wire.extend_from_slice(&record.fudge.to_be_bytes());
            wire.extend_from_slice(&[0; 2]);
            wire.extend_from_slice(&record.original_id.to_be_bytes());
            wire.extend_from_slice(&code.to_be_bytes());
            wire.extend_from_slice(&[0; 2]);
            let count = u16::from_be_bytes([wire[10], wire[11]]) + 1;
            wire[10..12].copy_from_slice(&count.to_be_bytes());
            Ok(())
        }
    }
}
