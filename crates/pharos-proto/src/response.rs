use crate::{Message, NameRef, Opcode, Rcode, Rdata, Type};

/// CoreDNS's classification of a Response, using Pharos's DNS terminology.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseType {
    Positive,
    NxDomain,
    ServerError,
    NoData,
    Referral,
    Meta,
    Update,
    OtherError,
}

/// A grouping of Response Types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseClass {
    Success,
    Denial,
    Error,
}

/// Groups a Response Type into its Response Class.
#[must_use]
pub const fn classify_response(response_type: ResponseType) -> ResponseClass {
    match response_type {
        ResponseType::Positive | ResponseType::Referral => ResponseClass::Success,
        ResponseType::NxDomain | ResponseType::NoData => ResponseClass::Denial,
        _ => ResponseClass::Error,
    }
}

// RFC 2308 §2: classify NXDOMAIN and NODATA as CoreDNS does.
/// Classifies a Response at a Unix timestamp in seconds.
#[must_use]
pub fn typify_response(message: Option<&Message<'_>>, now: i64) -> ResponseType {
    let Some(message) = message else {
        return ResponseType::OtherError;
    };
    // RFC 2136 §2.2: UPDATE messages use opcode 5.
    if message.opcode() == Opcode::UPDATE {
        return ResponseType::Update;
    }
    // RFC 1996 §3.2: NOTIFY transactions use the NOTIFY opcode.
    if message.opcode() == Opcode::NOTIFY
        || message
            .questions()
            .next()
            // RFC 1995 §3: IXFR queries use QTYPE IXFR.
            .is_some_and(|q| matches!(q.qtype, Type::AXFR | Type::IXFR))
    {
        return ResponseType::Meta;
    }
    // RFC 3225 §3: The DO bit indicates that the resolver can accept DNSSEC security RRs.
    if message.opt().is_some_and(|opt| opt.dnssec_ok())
        && message
            .answers()
            .chain(message.authorities())
            .chain(message.additionals())
            .filter(|rr| rr.rtype == Type::RRSIG)
            .any(|rr| match rr.data() {
                Ok(Rdata::Rrsig {
                    expiration,
                    inception,
                    ..
                }) => !signature_valid(inception, expiration, now),
                _ => true,
            })
    {
        return ResponseType::OtherError;
    }
    // RFC 1035 §4.1.1: RCODE states the response status.
    let rcode = message.rcode();
    let mut alias = None;
    if message.answer_count() > 0 {
        if rcode == Rcode::NOERROR {
            // RFC 2308 §2.2: without a relevant Answer, the Authority section decides the type.
            alias = bare_alias_target(message);
            if alias.is_none() {
                return ResponseType::Positive;
            }
        }
        if rcode == Rcode::NXDOMAIN {
            // RFC 6604 §3: a final CNAME-chain response may carry NXDOMAIN and CNAME answers.
            let mut has_cname = false;
            let mut is_cname_chain = true;
            for rr in message.answers() {
                has_cname |= rr.rtype == Type::CNAME;
                is_cname_chain &= matches!(rr.rtype, Type::CNAME | Type::RRSIG);
            }
            return if has_cname && is_cname_chain {
                ResponseType::NxDomain
            } else {
                ResponseType::OtherError
            };
        }
    }
    let mut soa = false;
    let mut ns = false;
    for rr in message.authorities() {
        soa |= rr.rtype == Type::SOA;
        // RFC 2308 §2.2: behind a CNAME, only NS at or above the target refers it onwards.
        ns |= rr.rtype == Type::NS && alias.is_none_or(|target| at_or_below(target, rr.name));
    }
    if soa && rcode == Rcode::NOERROR {
        ResponseType::NoData
    } else if rcode == Rcode::NXDOMAIN {
        ResponseType::NxDomain
    // RFC 9520 §2.1: SERVFAIL signals a name-server processing failure.
    } else if matches!(rcode, Rcode::SERVFAIL | Rcode::NOTIMP | Rcode::REFUSED) {
        // RFC 9520 §§2.2, 3.2: REFUSED is a cacheable resolution failure.
        ResponseType::ServerError
    } else if ns && rcode == Rcode::NOERROR {
        ResponseType::Referral
    } else if rcode == Rcode::NOERROR {
        ResponseType::Positive
    } else {
        ResponseType::OtherError
    }
}

// RFC 1034 §3.6.2: the last CNAME's target, when the Answer holds nothing but the alias chain.
fn bare_alias_target<'a>(message: &Message<'a>) -> Option<NameRef<'a>> {
    let qtype = message.questions().next()?.qtype;
    if matches!(qtype, Type::CNAME | Type::DNAME | Type::RRSIG | Type::ANY) {
        return None;
    }
    let mut target = None;
    for rr in message.answers() {
        match (rr.rtype, rr.data()) {
            (Type::CNAME, Ok(Rdata::Cname(name))) => target = Some(name),
            (Type::DNAME | Type::RRSIG, _) => {}
            _ => return None,
        }
    }
    target
}

// RFC 4343 §3: compare labels without regard to ASCII case.
fn at_or_below(name: NameRef<'_>, zone: NameRef<'_>) -> bool {
    name.labels()
        .count()
        .checked_sub(zone.labels().count())
        .is_some_and(|extra| {
            name.labels()
                .skip(extra)
                .zip(zone.labels())
                .all(|(left, right)| left.eq_ignore_ascii_case(right))
        })
}

// RFC 4034 §3.1.5 and RFC 1982 §3.2: compare RRSIG times with 32-bit serial arithmetic.
fn signature_valid(inception: u32, expiration: u32, now: i64) -> bool {
    // RFC 1982 §3.2: reduce Unix time to the 32-bit RRSIG serial space before comparison.
    let now = now as u32;
    let before_or_equal =
        |left: u32, right: u32| left == right || right.wrapping_sub(left) < (1_u32 << 31);
    before_or_equal(inception, now) && before_or_equal(now, expiration)
}
