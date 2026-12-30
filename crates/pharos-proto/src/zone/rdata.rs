use std::net::{Ipv4Addr, Ipv6Addr};

use crate::{Name, Type};

const INVALID_ESCAPE: &str = "invalid escape in numeric field";

mod advanced;
mod legacy;

/// A presentation-format RDATA error and its zero-based field position.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RdataParseError {
    MissingField { field: usize, message: String },
    InvalidField { field: usize, message: String },
    UnsupportedType { field: usize, message: String },
}

impl std::fmt::Display for RdataParseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::MissingField { message, .. }
            | Self::InvalidField { message, .. }
            | Self::UnsupportedType { message, .. } => message,
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for RdataParseError {}

/// Encodes presentation-format RDATA into uncompressed DNS wire format.
/// `fields` are whitespace-separated tokens with surrounding quotes removed and
/// backslash escapes preserved, as produced by the Zone lexer.
pub fn parse_rdata(
    rtype: Type,
    fields: &[&str],
    origin: &Name,
) -> Result<Vec<u8>, RdataParseError> {
    let timestamp_now = matches!(rtype, Type::RRSIG | Type::SIG)
        .then(current_timestamp_seconds)
        .flatten();
    parse_rdata_located(rtype, fields, &[], &[], origin, timestamp_now).map_err(
        |(field, message)| {
            if message.starts_with("unsupported RDATA type ") {
                RdataParseError::UnsupportedType { field, message }
            } else if field >= fields.len() || message.starts_with("missing ") {
                RdataParseError::MissingField { field, message }
            } else {
                RdataParseError::InvalidField { field, message }
            }
        },
    )
}

/// `bad[i]` marks invalid digit escapes dropped by the lexer; `raw_non_ascii[i]` marks raw bytes.
pub(crate) fn parse_rdata_located(
    rtype: Type,
    fields: &[&str],
    bad: &[bool],
    raw_non_ascii: &[bool],
    origin: &Name,
    timestamp_now: Option<i64>,
) -> Result<Vec<u8>, (usize, String)> {
    let mut index = 0;
    parse_rdata_inner(
        rtype,
        fields,
        bad,
        raw_non_ascii,
        origin,
        timestamp_now,
        &mut index,
    )
    .map_err(|message| (index, message))
}

// RFC 4034 §3.1.5: Supply the reference time for calendar-form RRSIG timestamps.
pub(super) fn current_timestamp_seconds() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
}

fn parse_rdata_inner(
    rtype: Type,
    fields: &[&str],
    bad: &[bool],
    raw_non_ascii: &[bool],
    origin: &Name,
    timestamp_now: Option<i64>,
    index: &mut usize,
) -> Result<Vec<u8>, String> {
    macro_rules! at {
        ($i:expr, $expr:expr) => {{
            *index = $i;
            $expr
        }};
    }
    // RFC 1035 §5.1: `\` plus one or two digits is no escape, so a numeric field cannot hold it.
    macro_rules! num {
        ($i:expr, $expr:expr) => {{
            *index = $i;
            if bad.get($i).copied().unwrap_or(false) {
                return Err(INVALID_ESCAPE.into());
            }
            $expr
        }};
    }
    // RFC 1035 §5.1: an RR entry carries RDATA; RFC 3123 §6 lets APL hold zero items.
    if fields.is_empty() && rtype != Type::APL {
        return Err("missing RDATA".into());
    }
    // RFC 1035 §5.1: a short decimal escape is malformed, also in generic RDATA words.
    if let Some(field) = bad.iter().position(|&invalid| invalid) {
        *index = field;
        return Err(INVALID_ESCAPE.into());
    }
    // RFC 3597 §5: generic RDATA can represent any RR type, including known types.
    if fields.first() == Some(&r"\#") {
        if fields.len() < 2 {
            *index = fields.len();
            return Err("missing generic RDATA length".into());
        }
        // RFC 3597 §5: Generic RDATA length is an unsigned decimal octet count.
        let len: u16 = num!(1, number(fields[1]))?;
        // RFC 3597 §5: Every generic hexadecimal word has an even digit count.
        if let Some((field, _)) = fields
            .iter()
            .enumerate()
            .skip(2)
            .find(|(_, word)| !word.len().is_multiple_of(2))
        {
            *index = field;
            return Err("generic RDATA hex word has odd length".into());
        }
        let data = at!(hex_error_index(fields, 2), hex(&fields[2..].concat()))?;
        if data.len() != usize::from(len) {
            return Err("generic RDATA length mismatch".into());
        }
        let normalized = generic_rdata(rtype, &data)?;
        if normalized != data {
            return Err("invalid generic RDATA for known type".into());
        }
        // RFC 3597 §5: valid generic RDATA for known types stays byte-for-byte unchanged.
        return Ok(data);
    }
    if let Some(result) = legacy::parse(rtype, fields, bad, raw_non_ascii, origin, timestamp_now)
        .or_else(|| advanced::parse(rtype, fields, bad, raw_non_ascii, origin))
    {
        return result.map_err(|(field, message)| {
            *index = field;
            message
        });
    }
    let mut out = Vec::new();
    match rtype {
        // RFC 1035 §3.4.1 and RFC 3596 §2.2: addresses are their raw network-order octets.
        Type::A => {
            at!(fields.len().min(1), count(fields, 1))?;
            *index = 0;
            out.extend(
                fields[0]
                    .parse::<Ipv4Addr>()
                    .map_err(|_| "invalid IPv4 address")?
                    .octets(),
            );
        }
        // RFC 5952 §4: accept every legitimate RFC 4291 IPv6 text form when parsing addresses.
        // RFC 3596 §2.4: Master-file AAAA data uses IPv6 address text.
        Type::AAAA => {
            at!(fields.len().min(1), count(fields, 1))?;
            *index = 0;
            out.extend(
                fields[0]
                    // RFC 4291 §2.2: IPv6 text representations in conventional forms are accepted.
                    .parse::<Ipv6Addr>()
                    .map_err(|_| "invalid IPv6 address")?
                    .octets(),
            );
        }
        // RFC 1035 §3.3: domain names in RDATA are encoded as uncompressed names.
        // RFC 6672 §2.1: DNAME RDATA contains one fully qualified target name.
        // RFC 1034 §3.6.2: CNAME RDATA identifies the canonical name of an alias.
        // RFC 1035 §§3.3.11–3.3.12: NS and PTR RDATA each contain one domain name.
        Type::NS | Type::CNAME | Type::PTR | Type::DNAME => {
            at!(fields.len().min(1), count(fields, 1))?;
            at!(0, name(&mut out, fields[0], origin, raw_non_ascii, 0))?;
        }
        Type::MX => {
            // RFC 1035 §3.3.9: MX RDATA contains a 16-bit preference and an exchange domain name.
            at!(fields.len().min(2), count(fields, 2))?;
            num!(0, put16(&mut out, fields[0]))?;
            at!(1, name(&mut out, fields[1], origin, raw_non_ascii, 1))?;
        }
        Type::SOA => {
            // RFC 1035 §3.3.13: SOA RDATA has two names followed by five unsigned 32-bit fields.
            at!(fields.len().min(7), count(fields, 7))?;
            at!(0, name(&mut out, fields[0], origin, raw_non_ascii, 0))?;
            at!(1, name(&mut out, fields[1], origin, raw_non_ascii, 1))?;
            num!(2, put32(&mut out, fields[2]))?;
            // RFC 2308 §4: SOA timers accept TTL unit suffixes; the serial remains decimal.
            // RFC 1035 §3.3.13: SOA timer fields are 32-bit intervals measured in seconds.
            for (i, field) in fields[3..].iter().enumerate() {
                let timer = num!(i + 3, super::parse_ttl(&decode_escapes(field)));
                out.extend(timer.ok_or("invalid SOA timer")?.to_be_bytes());
            }
        }
        // RFC 4408 §3.1.1: SPF uses TXT's character-string layout.
        // RFC 7208 §14.1: SPF RDATA matches TXT; TYPE99 stays for CoreDNS compat (ADR 0002).
        Type::TXT | Type::SPF => {
            for (i, field) in fields.iter().enumerate() {
                let data = at!(i, unescape(field))?;
                if data.is_empty() {
                    out.push(0);
                } else {
                    for part in data.chunks(255) {
                        length_bytes(&mut out, part)?;
                    }
                }
            }
        }
        // RFC 1035 §3.3.2: HINFO has exactly two character-strings.
        Type::HINFO => {
            at!(fields.len().min(2), count(fields, 2))?;
            for (i, field) in fields.iter().enumerate() {
                let value = at!(i, unescape(field))?;
                length_bytes(&mut out, &value)?;
            }
        }
        // RFC 2782 §The format of the SRV RR and RFC 3403 §4.3: SRV and NAPTR use 16-bit integers.
        // RFC 2782 §The format of the SRV RR: SRV has priority, weight, port, and target.
        Type::SRV => {
            at!(fields.len().min(4), count(fields, 4))?;
            for (i, field) in fields[..3].iter().enumerate() {
                num!(i, put16(&mut out, field))?;
            }
            at!(3, name(&mut out, fields[3], origin, raw_non_ascii, 3))?;
        }
        // RFC 3403 §3: DDDS rules are inserted as NAPTR records in DNS zones.
        Type::NAPTR => {
            at!(fields.len().min(6), count(fields, 6))?;
            num!(0, put16(&mut out, fields[0]))?;
            num!(1, put16(&mut out, fields[1]))?;
            for (i, field) in fields[2..5].iter().enumerate() {
                let start = out.len();
                at!(i + 2, character_string(&mut out, field))?;
                // RFC 3403 §3: NAPTR flags, services, and regexp values are UTF-8.
                if std::str::from_utf8(&out[start + 1..]).is_err() {
                    return Err("NAPTR strings must be UTF-8".into());
                }
                if i == 0 && !field.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                    return Err("invalid NAPTR flags".into());
                }
            }
            if !fields[4].is_empty() && fields[5] != "." {
                *index = 5;
                return Err("NAPTR regexp requires root replacement".into());
            }
            at!(5, name(&mut out, fields[5], origin, raw_non_ascii, 5))?;
        }
        // RFC 8659 §4: CAA has flags, a length-prefixed tag, and an unframed value.
        Type::CAA => {
            at!(fields.len().min(3), count(fields, 3))?;
            // RFC 8659 §4.1.1: Canonical CAA flags are an unsigned integer from 0 through 255.
            let flag = num!(0, number(fields[0]))?;
            let tag = at!(1, unescape(fields[1]))?;
            if tag.is_empty() || !tag.iter().all(u8::is_ascii_alphanumeric) {
                return Err("invalid CAA tag".into());
            }
            // RFC 8659 §4.1: Records MUST clear the reserved flag bits (all but bit 0).
            if flag & 0x7f != 0 {
                return Err("invalid CAA flags".into());
            }
            out.push(flag);
            length_bytes(&mut out, &tag)?;
            let value = at!(2, unescape(fields[2]))?;
            out.extend(value);
        }
        // RFC 7553 §4.5: URI RDATA is two 16-bit integers followed by Target octets.
        Type::URI => {
            at!(fields.len().min(3), count(fields, 3))?;
            // RFC 7553 §§4.2-4.3: Priority and Weight each range from 0 through 65535.
            num!(0, put16(&mut out, fields[0]))?;
            num!(1, put16(&mut out, fields[1]))?;
            // RFC 7553 §4.4: Target is not a <character-string>, so it has no 255-octet limit.
            let target = at!(2, unescape(fields[2]))?;
            // RFC 7553 §4.4: URI Target must contain at least one octet.
            if target.is_empty() {
                return Err("URI Target must not be empty".into());
            }
            out.extend(target);
        }
        // RFC 4034 §5 and RFC 7344 §3.1: DS/CDS digest is hexadecimal.
        Type::DS | Type::CDS => {
            if fields.len() < 3 {
                *index = fields.len();
                return Err("missing DS fields".into());
            }
            // RFC 4034 §5.3: DS numeric fields use decimal; the algorithm may use a mnemonic.
            num!(0, put16(&mut out, fields[0]))?;
            out.push(num!(1, dnssec_algorithm(fields[1], true))?);
            let digest_type = num!(2, number(fields[2]))?;
            out.push(digest_type);
            let digest = at!(hex_error_index(fields, 3), hex(&fields[3..].concat()))?;
            ds_digest_length(digest_type, digest.len())?;
            out.extend(digest);
        }
        // RFC 4034 §2.2: DNSKEY flags are decimal and its public key uses Base64 presentation.
        // RFC 7344 §3.2: CDNSKEY presentation uses base64 like DNSKEY.
        Type::DNSKEY | Type::CDNSKEY => {
            if fields.len() < 3 {
                *index = fields.len();
                return Err("missing DNSKEY fields".into());
            }
            let flags: u16 = num!(0, number(fields[0]))?;
            if flags & !0x0181 != 0 {
                return Err("invalid DNSKEY flags".into());
            }
            out.extend(flags.to_be_bytes());
            // RFC 4034 §2.2: The DNSKEY protocol field is an unsigned decimal integer, value 3.
            let protocol: u8 = num!(1, number(fields[1]))?;
            if protocol != 3 {
                return Err("DNSKEY protocol must be 3".into());
            }
            out.push(protocol);
            out.push(num!(2, dnssec_algorithm(fields[2], true))?);
            // RFC 4034 §2.2: Whitespace may separate chunks of DNSKEY Base64 text.
            out.extend(at!(
                base64_error_index(fields, 3),
                base64(&fields[3..].concat())
            )?);
        }
        // RFC 6698 §2.2, RFC 8162 §2 and RFC 4255 §3.2: association data is hexadecimal.
        Type::TLSA | Type::SMIMEA | Type::SSHFP => {
            let prefix = if rtype == Type::SSHFP { 2 } else { 3 };
            if fields.len() <= prefix {
                *index = fields.len();
                return Err("missing association data".into());
            }
            // RFC 6698 §2.2: Usage, selector, and matching type are 8-bit unsigned integers.
            for (i, field) in fields[..prefix].iter().enumerate() {
                out.push(num!(i, number(field))?);
            }
            out.extend(at!(
                hex_error_index(fields, prefix),
                hex(&fields[prefix..].concat())
            )?);
        }
        // RFC 8976 §2.3: ZONEMD uses decimal integers and case-insensitive hexadecimal digest.
        Type::ZONEMD => {
            if fields.len() < 3 {
                *index = fields.len();
                return Err("missing ZONEMD fields".into());
            }
            num!(0, put32(&mut out, fields[0]))?;
            out.push(num!(1, number(fields[1]))?);
            out.push(num!(2, number(fields[2]))?);
            let digest = at!(hex_error_index(fields, 3), hex(&fields[3..].concat()))?;
            // RFC 8976 §2.2.3: SHA384 and SHA512 ZONEMD digests use full, fixed-length outputs.
            let expected = match out[5] {
                1 => Some(48),
                2 => Some(64),
                _ => None,
            };
            if expected.is_some_and(|size| digest.len() != size) {
                return Err("ZONEMD digest has invalid length".into());
            }
            out.extend(digest);
        }
        // RFC 4034 §3.2: signature times accept either decimal seconds or YYYYMMDDHHMMSS.
        // RFC 4034 §3.2: RRSIG fields use type, algorithm, number, time, name, and Base64 forms.
        Type::RRSIG => {
            if fields.len() < 8 {
                *index = fields.len();
                return Err("missing RRSIG fields".into());
            }
            // RFC 2535 §4.1.1: SIG Type Covered is the 16-bit type of the covered RRs.
            out.extend(at!(0, type_code(fields[0]))?.to_be_bytes());
            // RFC 2535 §4.1.2: SIG Algorithm is one octet numbered as in RFC 2535 §3.2.
            out.push(num!(1, dnssec_algorithm(fields[1], false))?);
            // RFC 2535 §4.1.3: SIG Labels is a one-octet owner label count, without root and "*".
            out.push(num!(2, number(fields[2]))?);
            // RFC 2535 §4.1.4: SIG Original TTL is a 32-bit field kept apart from the cached TTL.
            num!(3, put32(&mut out, fields[3]))?;
            out.extend(num!(4, timestamp(fields[4], timestamp_now))?.to_be_bytes());
            out.extend(num!(5, timestamp(fields[5], timestamp_now))?.to_be_bytes());
            num!(6, put16(&mut out, fields[6]))?;
            at!(7, name(&mut out, fields[7], origin, raw_non_ascii, 7))?;
            out.extend(at!(
                base64_error_index(fields, 8),
                base64(&fields[8..].concat())
            )?);
        }
        // RFC 4034 §4.1.2: NSEC Type Bit Maps contain one or more nonempty ordered windows.
        Type::NSEC => {
            if fields.len() < 2 {
                *index = fields.len();
                return Err("NSEC bitmap must not be empty".into());
            }
            // RFC 4034 §4.2: The NSEC Next Domain Name field is represented as a domain name.
            at!(0, name(&mut out, fields[0], origin, raw_non_ascii, 0))?;
            for (i, field) in fields[1..].iter().enumerate() {
                if at!(i + 1, type_code(field))? == 0 {
                    return Err("TYPE0 is not a bitmap RR type".into());
                }
            }
            bitmap(&mut out, &fields[1..])?;
        }
        // RFC 5155 §§3.3, 4.3: NSEC3/NSEC3PARAM use decimal fields, hex salt; "-" is empty salt.
        Type::NSEC3 | Type::NSEC3PARAM => {
            let required = if rtype == Type::NSEC3 { 5 } else { 4 };
            if fields.len() < required || (rtype == Type::NSEC3PARAM && fields.len() != required) {
                *index = fields.len().min(required);
                return Err("invalid NSEC3 fields".into());
            }
            out.push(num!(0, number(fields[0]))?);
            let flags = num!(1, number(fields[1]))?;
            if (rtype == Type::NSEC3 && flags & !1 != 0)
                || (rtype == Type::NSEC3PARAM && flags != 0)
            {
                *index = 1;
                return Err("invalid NSEC3 flags".into());
            }
            out.push(flags);
            num!(2, put16(&mut out, fields[2]))?;
            *index = 3;
            let salt = if fields[3] == "-" {
                Vec::new()
            } else {
                hex(fields[3])?
            };
            length_bytes(&mut out, &salt)?;
            if rtype == Type::NSEC3 {
                let hash = at!(4, base32hex(fields[4]))?;
                // RFC 5155 §3.1.6: Next Hashed Owner Name length is 1–255 octets.
                if hash.is_empty() || hash.len() > usize::from(u8::MAX) {
                    return Err("invalid NSEC3 next hash length".into());
                }
                out.push(hash.len() as u8);
                out.extend(hash);
                for (i, field) in fields[5..].iter().enumerate() {
                    if at!(i + 5, type_code(field))? == 0 {
                        return Err("TYPE0 is not a bitmap RR type".into());
                    }
                }
                bitmap(&mut out, &fields[5..])?;
            }
        }
        // RFC 9460 §2.2: parameters are serialized once each in numeric key order.
        // RFC 9460 §2.1: SVCB presentation has priority, target name, and SvcParams.
        Type::SVCB | Type::HTTPS => {
            if fields.len() < 2 {
                *index = fields.len();
                return Err("missing SVCB priority or target".into());
            }
            // RFC 9460 §2.1: SvcPriority is an unsigned 16-bit integer.
            num!(0, put16(&mut out, fields[0]))?;
            // RFC 9460 §2.1: TargetName is a domain name.
            at!(1, name(&mut out, fields[1], origin, raw_non_ascii, 1))?;
            *index = 2.min(fields.len());
            svc_params(&mut out, &fields[2..], index)?;
        }
        // RFC 8945 §4.2: TSIG contains a 48-bit time and 16-bit-length-prefixed byte strings.
        Type::TSIG => {
            if fields.len() < 7 || fields.len() > 9 {
                *index = fields.len().min(9);
                return Err("invalid TSIG fields".into());
            }
            at!(0, name(&mut out, fields[0], origin, raw_non_ascii, 0))?;
            let time = num!(1, timestamp64(fields[1]))?;
            if time >= 1 << 48 {
                return Err("TSIG time out of range".into());
            }
            out.extend(&time.to_be_bytes()[2..]);
            num!(2, put16(&mut out, fields[2]))?;
            let mac_len = num!(3, number::<u16>(fields[3]))?;
            let has_mac_field = mac_len != 0 || fields[4].is_empty();
            let mac = if has_mac_field {
                at!(4, hex(fields[4]))?
            } else {
                Vec::new()
            };
            if usize::from(mac_len) != mac.len() {
                return Err("TSIG MAC length mismatch".into());
            }
            num!(3, put16(&mut out, fields[3]))?;
            out.extend(mac);
            let rest_start = 4 + usize::from(has_mac_field);
            let rest = &fields[rest_start..];
            if !(3..=4).contains(&rest.len()) {
                *index = fields.len();
                return Err("invalid TSIG fields".into());
            }
            num!(rest_start, put16(&mut out, rest[0]))?;
            num!(rest_start + 1, put16(&mut out, rest[1]))?;
            let other = at!(
                rest_start + 3.min(rest.len()),
                hex(rest.get(3).copied().unwrap_or(""))
            )?;
            if usize::from(num!(rest_start + 2, number::<u16>(rest[2]))?) != other.len() {
                return Err("TSIG other length mismatch".into());
            }
            num!(rest_start + 2, put16(&mut out, rest[2]))?;
            out.extend(other);
        }
        _ => {
            return Err(format!(
                "unsupported RDATA type {rtype}; use generic \\# format"
            ));
        }
    }
    if out.len() > usize::from(u16::MAX) {
        return Err("RDATA exceeds 65535 octets".into());
    }
    Ok(out)
}

// Checked when zone text creates the record; wire parsing keeps what it receives.
fn ds_digest_length(digest_type: u8, len: usize) -> Result<(), String> {
    // RFC 4034 §5.1.4, RFC 4509 §2.2 and RFC 6605 §2: SHA-1, SHA-256 and SHA-384 digest sizes.
    let expected = match digest_type {
        1 => 20,
        2 => 32,
        4 => 48,
        _ => return Ok(()),
    };
    if len == expected {
        Ok(())
    } else {
        Err(format!(
            "DS digest type {digest_type} must be {expected} octets"
        ))
    }
}

// RFC 3597 §5: known RDATA is unpacked and re-encoded in its type's wire format.
fn generic_rdata(rtype: Type, data: &[u8]) -> Result<Vec<u8>, String> {
    // RFC 7477 §2.1.1.2: CSYNC has two defined flags and needs a bitmap block.
    if rtype == Type::CSYNC && (data.len() <= 6 || u16::from_be_bytes([data[4], data[5]]) & !3 != 0)
    {
        return Err("invalid generic CSYNC".into());
    }
    // RFC 1706 §4: NSAP's final NSel octet is zero.
    if rtype == Type::NSAP && (data.is_empty() || data.last() != Some(&0)) {
        return Err("NSAP NSel octet must be zero".into());
    }
    // RFC 7553 §4.4: URI Target must contain at least one octet.
    if rtype == Type::URI && data.len() == 4 {
        return Err("URI Target must not be empty".into());
    }
    // RFC 8976 §2.2.3: SHA384/SHA512 ZONEMD digests have exact lengths.
    if rtype == Type::ZONEMD {
        let expected = match data.get(5) {
            Some(1) => Some(48),
            Some(2) => Some(64),
            _ => None,
        };
        if data.len() < 18 || expected.is_some_and(|size| data.len() - 6 != size) {
            return Err("invalid generic ZONEMD digest length".into());
        }
    }
    // RFC 4431 §2: DLV and TA share the DS layout, so the same digest lengths apply.
    if matches!(rtype, Type::DS | Type::CDS | Type::DLV | Type::TA) && data.len() >= 4 {
        ds_digest_length(data[3], data.len() - 4)?;
    }
    // RFC 4034 §§2.1.1–2.1.2: a created DNSKEY has reserved flags clear and Protocol 3.
    if matches!(rtype, Type::DNSKEY | Type::CDNSKEY)
        && let [high, low, protocol, ..] = *data
        && (u16::from_be_bytes([high, low]) & !0x0181 != 0 || protocol != 3)
    {
        return Err("invalid generic DNSKEY flags or protocol".into());
    }
    // Fields are integers, names, character strings, addresses, bitmaps, or opaque tails.
    let layout: &[u8] = match rtype.0 {
        1 => b"a",
        28 => b"v",
        2..=5 | 7..=9 | 12 | 23 | 39 => b"n",
        6 => b"nn44444",
        13 => b"ss",
        // RFC 1183 §3.2: the ISDN subaddress is optional; the address is not.
        20 if data
            .first()
            .is_some_and(|&len| len != 0 && usize::from(len) + 1 == data.len()) =>
        {
            b"s"
        }
        20 => b"ss",
        14 | 17 | 58 => b"nn",
        15 | 18 | 21 | 36 | 107 => b"2n",
        19 | 100 => b"s",
        27 => b"sss",
        16 | 56 | 99 | 258 | 261 => b"t",
        24 | 46 => b"2114442nr",
        25 | 43 | 48 | 57 | 59 | 60 | 32768 | 32769 => b"211r",
        26 => b"2nn",
        29 => b"1111444",
        30 => b"nu",
        47 => b"nb",
        31 | 32 | 49 | 61 | 10 => b"r",
        33 => b"222n",
        35 => b"22sssn",
        37 => b"221r",
        41 => b"o",
        // RFC 3123 §4: APL RDATA consists of zero or more address-family items.
        42 => b"q",
        44 => b"11r",
        // RFC 4025 §2.1: IPSECKEY RDATA has precedence, gateway type, algorithm, gateway, key.
        45 => b"111gr",
        50 => b"112llb",
        51 => b"112l",
        52 | 53 => b"111r",
        55 => b"112h",
        62 => b"42b",
        63 => b"411r",
        64 | 65 => b"2np",
        101 | 102 => b"4",
        104 | 106 => b"28",
        105 => b"2a",
        108 => b"6",
        109 => b"8",
        249 => b"n4422LL",
        250 => b"n62L22L",
        256 => b"22r",
        257 => b"1sr",
        260 => b"11g",
        128 | 255 => b"",
        _ => return Ok(data.to_vec()),
    };
    let mut out = Vec::new();
    let mut pos = 0;
    for &field in layout {
        let remaining = &data[pos..];
        let missing = remaining.is_empty();
        match field {
            b'1' | b'2' | b'4' | b'6' | b'8' => {
                let n = usize::from(field - b'0');
                if missing {
                    out.resize(out.len() + n, 0);
                } else {
                    out.extend_from_slice(remaining.get(..n).ok_or("truncated generic integer")?);
                    pos += n;
                }
            }
            b'a' | b'v' => {
                let n = if field == b'a' { 4 } else { 16 };
                if missing {
                    // RFC 3597 §5: Known generic address fields are required.
                    return Err("missing generic address".into());
                }
                out.extend_from_slice(remaining.get(..n).ok_or("truncated generic address")?);
                pos += n;
            }
            b'n' => {
                if missing {
                    // RFC 3597 §5: Known generic name fields are required.
                    return Err("missing generic name".into());
                }
                pos = generic_name(data, pos, &mut out)?;
            }
            b's' | b'l' | b'L' => {
                let prefix = if field == b'L' { 2 } else { 1 };
                if missing {
                    out.resize(out.len() + prefix, 0);
                } else {
                    let size = if prefix == 1 {
                        usize::from(remaining[0])
                    } else {
                        let b = remaining.get(..2).ok_or("truncated generic length")?;
                        usize::from(u16::from_be_bytes([b[0], b[1]]))
                    };
                    // RFC 3597 §5: an omitted trailing field stays at its zero value.
                    let n = if field != b's' && remaining.len() == prefix {
                        prefix
                    } else {
                        prefix + size
                    };
                    out.extend_from_slice(remaining.get(..n).ok_or("truncated generic string")?);
                    pos += n;
                }
            }
            b't' => {
                while pos < data.len() {
                    let n = 1 + usize::from(data[pos]);
                    out.extend_from_slice(data.get(pos..pos + n).ok_or("truncated generic TXT")?);
                    pos += n;
                }
            }
            b'b' => {
                // RFC 4034 §4.1.2: NSEC requires at least one type-bitmap window.
                if rtype == Type::NSEC && pos == data.len() {
                    return Err("empty generic NSEC bitmap".into());
                }
                let mut last = None;
                while pos < data.len() {
                    let h = data.get(pos..pos + 2).ok_or("truncated generic bitmap")?;
                    let (window, len) = (h[0], usize::from(h[1]));
                    if len == 0 || len > 32 || last.is_some_and(|w| window <= w) {
                        return Err("invalid generic bitmap".into());
                    }
                    let bytes = data
                        .get(pos + 2..pos + 2 + len)
                        .ok_or("truncated generic bitmap")?;
                    if let Some(last_nonzero) = bytes.iter().rposition(|b| *b != 0) {
                        out.extend([window, (last_nonzero + 1) as u8]);
                        out.extend_from_slice(&bytes[..=last_nonzero]);
                    }
                    pos += 2 + len;
                    last = Some(window);
                }
            }
            b'u' => {
                // RFC 2535 §5.2: NXT includes TYPE30, has 4–16 octets, and omits trailing zeros.
                if !(4..=16).contains(&remaining.len())
                    || remaining[3] & 0x02 == 0
                    || remaining.last() == Some(&0)
                {
                    return Err("invalid generic NXT bitmap".into());
                }
                out.extend_from_slice(remaining);
                pos = data.len();
            }
            b'p' => {
                // RFC 9460 §2.2: SvcParams require valid ordered keys and values.
                let params_start = out.len();
                let mut last = None;
                while pos < data.len() {
                    let header = data.get(pos..pos + 4).ok_or("truncated generic SVCB")?;
                    let key = u16::from_be_bytes([header[0], header[1]]);
                    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
                    let value = data
                        .get(pos + 4..pos + 4 + len)
                        .ok_or("truncated generic SVCB")?;
                    if key == u16::MAX || last.is_some_and(|prev| key <= prev) {
                        return Err("invalid generic SVCB key".into());
                    }
                    match key {
                        0 if len % 2 != 0 => return Err("invalid generic SVCB mandatory".into()),
                        1 => {
                            let mut i = 0;
                            while i < len {
                                i += 1 + usize::from(value[i]);
                                if i > len {
                                    return Err("invalid generic SVCB alpn".into());
                                }
                            }
                        }
                        2 | 8 if len != 0 => return Err("invalid generic SVCB flag".into()),
                        3 if len != 2 => return Err("invalid generic SVCB port".into()),
                        4 if len == 0 || len % 4 != 0 => {
                            return Err("invalid generic SVCB IPv4".into());
                        }
                        6 if len == 0
                            || len % 16 != 0
                            || value
                                .chunks(16)
                                .any(|ip| ip[..10] == [0; 10] && ip[10..12] == [255, 255]) =>
                        {
                            return Err("invalid generic SVCB IPv6".into());
                        }
                        _ => {}
                    }
                    out.extend_from_slice(header);
                    if key == 0 {
                        let mut codes = value.as_chunks::<2>().0.to_vec();
                        codes.sort_unstable();
                        for code in codes {
                            out.extend(code);
                        }
                    } else {
                        out.extend_from_slice(value);
                    }
                    pos += 4 + len;
                    last = Some(key);
                }
                crate::SvcParams::parse(&out[params_start..])
                    .map_err(|_| "invalid generic SVCB parameters")?;
            }
            // RFC 6891 §6.1.2: OPT RDATA contains zero or more option tuples.
            b'o' => {
                while pos < data.len() {
                    let h = data
                        .get(pos..pos + 4)
                        .ok_or("truncated generic EDNS option")?;
                    let code = u16::from_be_bytes([h[0], h[1]]);
                    let len = usize::from(u16::from_be_bytes([h[2], h[3]]));
                    let value = data
                        .get(pos + 4..pos + 4 + len)
                        .ok_or("truncated generic EDNS option")?;
                    if code == 8 {
                        // RFC 7871 §6: ECS defines address families 1 (IPv4) and 2 (IPv6).
                        let prefix = value.get(..4).ok_or("truncated generic ECS")?;
                        let family = u16::from_be_bytes([prefix[0], prefix[1]]);
                        let bits = match family {
                            1 => 32,
                            2 => 128,
                            _ => return Err("invalid generic ECS family".into()),
                        };
                        if prefix[2] > bits || prefix[3] > bits {
                            return Err("invalid generic ECS prefix".into());
                        }
                        let size = usize::from(prefix[2]).div_ceil(8);
                        let mut normalized = vec![0; size];
                        let copy = normalized.len().min(value.len() - 4);
                        normalized[..copy].copy_from_slice(&value[4..4 + copy]);
                        if prefix[2] % 8 != 0 {
                            normalized[size - 1] &= 0xff << (8 - prefix[2] % 8);
                        }
                        out.extend([h[0], h[1], 0, (4 + size) as u8]);
                        out.extend_from_slice(prefix);
                        out.extend(normalized);
                    } else {
                        let option = &data[pos..pos + 4 + len];
                        crate::EdnsOptions::parse(option)
                            .map_err(|_| "invalid generic EDNS option")?;
                        out.extend_from_slice(option);
                    }
                    pos += 4 + len;
                }
            }
            // RFC 4025 §2.5 and RFC 8777 §4.2.4: types 1–3 require a gateway, even at the end.
            b'g' => {
                // RFC 8777 §§4.2.2–4.2.3: AMTRELAY's D bit shares the octet with the relay type.
                let mask = if rtype == Type::AMTRELAY { 0x7f } else { 0xff };
                match out[1] & mask {
                    kind @ (1 | 2) => {
                        let n = if kind == 1 { 4 } else { 16 };
                        out.extend_from_slice(
                            remaining.get(..n).ok_or("truncated generic gateway")?,
                        );
                        pos += n;
                    }
                    3 => {
                        pos = generic_name(data, pos, &mut out)?;
                    }
                    _ => {}
                }
            }
            // RFC 8005 §5: Generic HIP RDATA is 4-octet header, HIT, public key, then RVS names.
            b'h' if !missing => {
                let hit = usize::from(out[0]);
                let key = usize::from(u16::from_be_bytes([out[2], out[3]]));
                let size = hit + key;
                out.extend_from_slice(remaining.get(..size).ok_or("truncated generic HIP")?);
                pos += size;
                while pos < data.len() {
                    pos = generic_name(data, pos, &mut out)?;
                }
            }
            b'h' => {}
            // RFC 3123 §4: An APL item carries family, prefix, negation, length, and address data.
            b'q' => {
                while pos < data.len() {
                    let h = data.get(pos..pos + 4).ok_or("truncated generic APL")?;
                    let family = u16::from_be_bytes([h[0], h[1]]);
                    let max = match family {
                        1 => 4,
                        2 => 16,
                        _ => return Err("invalid generic APL family".into()),
                    };
                    let prefix = usize::from(h[2]);
                    let size = usize::from(h[3] & 0x7f);
                    // RFC 3123 §5: Prefix length cannot exceed address-family width.
                    if prefix > max * 8 || size > max {
                        return Err("invalid generic APL prefix".into());
                    }
                    let addr = data
                        .get(pos + 4..pos + 4 + size)
                        .ok_or("truncated generic APL address")?;
                    // RFC 3123 §4.1: No trailing zero octets in AFDPART; reject one.
                    if addr.last() == Some(&0) {
                        return Err("invalid generic APL address".into());
                    }
                    let mut network = vec![0; prefix.div_ceil(8)];
                    let copy = network.len().min(addr.len());
                    network[..copy].copy_from_slice(&addr[..copy]);
                    if prefix % 8 != 0 && !network.is_empty() {
                        let last = network.len() - 1;
                        network[last] &= 0xff << (8 - prefix % 8);
                    }
                    while network.last() == Some(&0) {
                        network.pop();
                    }
                    out.extend([h[0], h[1], h[2], (h[3] & 0x80) | network.len() as u8]);
                    out.extend(network);
                    pos += 4 + size;
                }
            }
            b'r' => {
                // RFC 3597 §5: generic hexadecimal data is already wire-format octets.
                out.extend_from_slice(remaining);
                pos = data.len();
            }
            b' ' => {}
            _ => unreachable!(),
        }
    }
    Ok(out)
}

// RFC 1035 §4.1.4: decompress names before relocating generic RDATA.
fn generic_name(data: &[u8], mut pos: usize, out: &mut Vec<u8>) -> Result<usize, String> {
    let start = out.len();
    let mut end = None;
    let mut hops = 0;
    loop {
        let byte = *data.get(pos).ok_or("truncated generic name")?;
        match byte {
            0 => {
                out.push(0);
                return Ok(end.unwrap_or(pos + 1));
            }
            1..=63 => {
                let next = pos + 1 + usize::from(byte);
                if out.len() - start + usize::from(byte) + 1 >= 255 {
                    return Err("generic name too long".into());
                }
                out.extend_from_slice(data.get(pos..next).ok_or("truncated generic label")?);
                pos = next;
            }
            192..=255 => {
                let second = *data.get(pos + 1).ok_or("truncated generic pointer")?;
                let target = (usize::from(byte & 63) << 8) | usize::from(second);
                // RFC 1035 §4.1.4: a compression pointer target must precede the pointer.
                if target >= pos {
                    return Err("generic compression pointer is not backwards".into());
                }
                end.get_or_insert(pos + 2);
                hops += 1;
                if hops > 126 {
                    return Err("too many generic name pointers".into());
                }
                pos = target;
            }
            _ => return Err("invalid generic name label".into()),
        }
    }
}

fn count(fields: &[&str], expected: usize) -> Result<(), String> {
    if fields.len() == expected {
        Ok(())
    } else {
        Err(format!("expected {expected} fields, got {}", fields.len()))
    }
}

fn base64_error_index(fields: &[&str], start: usize) -> usize {
    fields[start..]
        .iter()
        .position(|field| {
            field
                .bytes()
                .any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'+' | b'/' | b'='))
        })
        .map_or_else(|| fields.len().saturating_sub(1).max(start), |i| start + i)
}

fn hex_error_index(fields: &[&str], start: usize) -> usize {
    fields[start..]
        .iter()
        .position(|field| field.bytes().any(|b| !b.is_ascii_hexdigit()))
        .map_or_else(|| fields.len().saturating_sub(1).max(start), |i| start + i)
}

// RFC 1035 §5.1: `\DDD` is the octet with that decimal value and `\X` is X.
fn decode_escapes(value: &str) -> std::borrow::Cow<'_, str> {
    if !value.contains('\\') {
        return value.into();
    }
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' || i + 1 == bytes.len() {
            out.push(char::from(bytes[i]));
            i += 1;
        } else if let Some(d) = bytes
            .get(i + 1..i + 4)
            .filter(|d| d.iter().all(u8::is_ascii_digit))
        {
            let n =
                u16::from(d[0] - b'0') * 100 + u16::from(d[1] - b'0') * 10 + u16::from(d[2] - b'0');
            out.push(char::from(n as u8));
            i += 4;
        } else {
            out.push(char::from(bytes[i + 1]));
            i += 2;
        }
    }
    out.into()
}

fn number<T: std::str::FromStr>(value: &str) -> Result<T, String> {
    let value = &*decode_escapes(value);
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid integer {value}"));
    }
    value
        .parse()
        .map_err(|_| format!("integer out of range: {value}"))
}

// RFC 4034 Appendix A.1: DNSSEC algorithms have registered mnemonic names.
fn dnssec_algorithm(value: &str, insensitive: bool) -> Result<u8, String> {
    if let Ok(n) = number(value) {
        return Ok(n);
    }
    let value = if insensitive {
        value.to_ascii_uppercase()
    } else {
        value.to_owned()
    };
    // RFC 5702 §7: IANA assigns algorithm 8 to RSASHA256 and 10 to RSASHA512.
    match value.as_str() {
        "RSAMD5" => Ok(1),
        "DH" => Ok(2),
        "DSA" => Ok(3),
        "RSASHA1" => Ok(5),
        "DSA-NSEC3-SHA1" => Ok(6),
        "RSASHA1-NSEC3-SHA1" => Ok(7),
        // RFC 5702 §2.1: RSA/SHA-256 DNSKEY records use algorithm number 8.
        "RSASHA256" => Ok(8),
        // RFC 5702 §2.2: RSA/SHA-512 DNSKEY records use algorithm number 10.
        "RSASHA512" => Ok(10),
        "ECC-GOST" => Ok(12),
        // RFC 6605 §7: DNSSEC algorithm 13 identifies ECDSA P-256 with SHA-256.
        "ECDSAP256SHA256" => Ok(13),
        // RFC 6605 §7: DNSSEC algorithm 14 identifies ECDSA P-384 with SHA-384.
        "ECDSAP384SHA384" => Ok(14),
        // RFC 8080 §5: mnemonic ED25519 is DNSSEC algorithm 15.
        "ED25519" => Ok(15),
        // RFC 8080 §7: DNSSEC algorithm 16 has the mnemonic ED448.
        "ED448" => Ok(16),
        "INDIRECT" => Ok(252),
        "PRIVATEDNS" => Ok(253),
        "PRIVATEOID" => Ok(254),
        _ => Err("invalid algorithm".into()),
    }
}

fn put16(out: &mut Vec<u8>, value: &str) -> Result<(), String> {
    out.extend(number::<u16>(value)?.to_be_bytes());
    Ok(())
}
fn put32(out: &mut Vec<u8>, value: &str) -> Result<(), String> {
    out.extend(number::<u32>(value)?.to_be_bytes());
    Ok(())
}
fn name(
    out: &mut Vec<u8>,
    value: &str,
    origin: &Name,
    raw_non_ascii: &[bool],
    field: usize,
) -> Result<(), String> {
    // RFC 4343 §2.1: Raw non-ASCII bytes are not DNS name presentation escapes.
    if raw_non_ascii.get(field).copied().unwrap_or(false) {
        return Err("non-ASCII octet must be escaped".into());
    }
    out.extend(
        Name::parse(value, origin)
            .map_err(|e| e.to_string())?
            .as_wire(),
    );
    Ok(())
}

// RFC 1035 §5.1: backslash followed by three decimal digits represents one octet.
// RFC 9460 §A: SvcParamValue uses character-string decoding before key-specific parsing.
fn unescape(value: &str) -> Result<Vec<u8>, String> {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        let byte = *bytes.get(i).ok_or("trailing escape")?;
        if let Some(digits) = bytes
            .get(i..i + 3)
            .filter(|d| d.iter().all(u8::is_ascii_digit))
        {
            let n = u16::from(digits[0] - b'0') * 100
                + u16::from(digits[1] - b'0') * 10
                + u16::from(digits[2] - b'0');
            if n > 255 {
                return Err(INVALID_ESCAPE.into());
            }
            out.push(n as u8);
            i += 3;
        } else {
            out.push(byte);
            i += 1;
        }
    }
    Ok(out)
}

// RFC 1035 §3.3: character-strings have a one-octet length prefix.
fn length_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    out.push(u8::try_from(bytes.len()).map_err(|_| "character-string exceeds 255 octets")?);
    out.extend(bytes);
    Ok(())
}
fn character_string(out: &mut Vec<u8>, value: &str) -> Result<(), String> {
    length_bytes(out, &unescape(value)?)
}

// RFC 4034 §5.3: DS digest fields use hexadecimal presentation.
// RFC 4648 §8: decode each pair of hexadecimal digits as one octet.
fn hex(value: &str) -> Result<Vec<u8>, String> {
    let b = value.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err("odd hexadecimal length".into());
    }
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |b: u8| {
                (b as char)
                    .to_digit(16)
                    .ok_or_else(|| "invalid hexadecimal".to_string())
            };
            Ok(((digit(pair[0])? << 4) | digit(pair[1])?) as u8)
        })
        .collect()
}

// RFC 4648 §3.5: Go's standard decoder accepts nonzero unused padding bits.
// RFC 4648 §12: malformed encoded input returns an error without panicking.
// RFC 4648 §4: Decode Base64 quanta to up to three octets; padding only in the final quantum.
fn base64(value: &str) -> Result<Vec<u8>, String> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::new();
    for (index, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let digit = |b| match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64"),
        };
        let a = digit(chunk[0])?;
        let b = digit(chunk[1])?;
        let last = index + 1 == bytes.len() / 4;
        out.push(a << 2 | b >> 4);
        if chunk[2] == b'=' {
            if !last || chunk[3] != b'=' {
                return Err("invalid base64 padding".into());
            }
            continue;
        }
        let c = digit(chunk[2])?;
        out.push(b << 4 | c >> 2);
        if chunk[3] == b'=' {
            if !last {
                return Err("invalid base64 padding".into());
            }
            continue;
        }
        out.push(c << 6 | digit(chunk[3])?);
    }
    Ok(out)
}

// RFC 5155 §3.3: NSEC3 hashes use unpadded base32hex.
// RFC 4648 §7: decode 5-bit groups using the extended-hex alphabet.
// RFC 4648 §3.3: Reject non-alphabet characters; lowercase is accepted (RFC 4343 §2).
fn base32hex(value: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut bits = 0u32;
    let mut count = 0;
    for b in value.bytes() {
        let n = match b.to_ascii_uppercase() {
            b'0'..=b'9' => b - b'0',
            b'A'..=b'V' => b.to_ascii_uppercase() - b'A' + 10,
            _ => return Err("invalid base32hex".into()),
        };
        bits = (bits << 5) | u32::from(n);
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    if value.is_empty() || count >= 5 || bits != 0 {
        return Err("invalid base32hex padding".into());
    }
    Ok(out)
}

fn type_code(value: &str) -> Result<u16, String> {
    // RFC 3597 §5: unknown type mnemonics use TYPE followed by the decimal code.
    super::parse_type(value)
        .map(|rtype| rtype.0)
        .ok_or_else(|| format!("unknown type {value}"))
}

// RFC 4034 §4.1.2: type bitmaps are encoded as ordered window blocks.
fn bitmap(out: &mut Vec<u8>, fields: &[&str]) -> Result<(), String> {
    let mut types = fields
        .iter()
        .map(|s| type_code(s))
        .collect::<Result<Vec<_>, _>>()?;
    types.sort_unstable();
    types.dedup();
    for window in 0..=255u16 {
        let start = out.len();
        for &ty in types.iter().filter(|ty| **ty >> 8 == window) {
            if out.len() == start {
                out.extend([window as u8, 0]);
            }
            let byte = usize::from((ty & 255) / 8);
            if out.len() < start + 3 + byte {
                out.resize(start + 3 + byte, 0);
            }
            out[start + 2 + byte] |= 0x80 >> (ty % 8);
            out[start + 1] = (byte + 1) as u8;
        }
    }
    Ok(())
}

// RFC 9460 §2.1: named SvcParam keys also have a keyNNNN presentation form.
fn svc_key(value: &str) -> Result<u16, String> {
    // RFC 9460 §14.3.2: Initial SvcParam key names map to assigned numeric identifiers.
    // RFC 9460 §9.2.3: No SvcParamKey maps to the Alt-Svc max-age parameter.
    let key = match value {
        "mandatory" => 0,
        "alpn" => 1,
        "no-default-alpn" => 2,
        "port" => 3,
        "ipv4hint" => 4,
        "ech" => 5,
        "ipv6hint" => 6,
        "dohpath" => 7,
        // RFC 9540 §8.1: SvcParamKey 8 is registered as "ohttp".
        "ohttp" => 8,
        _ => {
            let digits = value.strip_prefix("key").ok_or("unknown SvcParam key")?;
            if digits.starts_with('0') {
                return Err("invalid SvcParam key".into());
            }
            let key = number::<u16>(digits)?;
            if key <= 8 {
                return Err("registered SvcParam key".into());
            }
            key
        }
    };
    if key == u16::MAX {
        return Err("reserved SvcParam key".into());
    }
    Ok(key)
}

// RFC 9460 Appendix A.1: list escaping is decoded after character-string escaping.
// RFC 9460 §2.1: List-valued SvcParams use comma-separated presentation values.
fn svc_list(value: &str) -> Result<Vec<Vec<u8>>, String> {
    let bytes = unescape(value)?;
    let mut parts = vec![Vec::new()];
    let mut pos = 0;
    while pos < bytes.len() {
        match bytes[pos] {
            b',' => parts.push(Vec::new()),
            b'\\' => {
                pos += 1;
                let byte = *bytes.get(pos).ok_or("trailing list escape")?;
                if byte != b',' && byte != b'\\' {
                    return Err("invalid list escape".into());
                }
                parts.last_mut().ok_or("empty list")?.push(byte);
            }
            b => parts.last_mut().ok_or("empty list")?.push(b),
        }
        pos += 1;
    }
    if parts.iter().any(Vec::is_empty) {
        return Err("empty list element".into());
    }
    Ok(parts)
}

fn svc_params(out: &mut Vec<u8>, fields: &[&str], index: &mut usize) -> Result<(), String> {
    let mut params = Vec::new();
    for (i, field) in fields.iter().enumerate() {
        *index = i + 2;
        // RFC 9460 §2.1: Each SvcParam is a key=value pair or a standalone key.
        let (key, value) = match field.split_once('=') {
            Some((key, value)) => (key, Some(value)),
            // RFC 9460 §2.1: An omitted SvcParam value is interpreted as empty.
            None => (*field, None),
        };
        let opaque = key.starts_with("key");
        let key = svc_key(key)?;
        let mut data = Vec::new();
        if opaque {
            // RFC 9460 §2.1: Unknown-key values use decoded bytes as their wire encoding.
            data.extend(unescape(value.unwrap_or(""))?);
            params.push((key, data));
            continue;
        }
        match key {
            // RFC 9460 §8: mandatory lists keys in increasing numeric order.
            0 => {
                let mut keys = Vec::new();
                let mut rest = value.unwrap_or("");
                while !rest.is_empty() {
                    // RFC 9460 §8: The mandatory value contains no escape sequences.
                    let (key, next) = rest.split_once(',').unwrap_or((rest, ""));
                    keys.push(svc_key(key).unwrap_or(u16::MAX));
                    rest = next;
                }
                keys.sort_unstable();
                for k in keys {
                    data.extend(k.to_be_bytes());
                }
            }
            // RFC 9460 §7.1.1: alpn is a list of nonempty length-prefixed protocol IDs.
            1 => {
                let value = value.ok_or("missing alpn list")?;
                for bytes in svc_list(value)? {
                    length_bytes(&mut data, &bytes)?;
                }
            }
            // RFC 9540 §4: the ohttp parameter's presentation and wire values are empty.
            // RFC 9460 §7.1.1: no-default-alpn has an empty presentation value.
            2 | 8 => {
                if value.is_some_and(|v| !v.is_empty()) {
                    return Err("SvcParam must be empty".into());
                }
            }
            3 => {
                let port = value.ok_or("missing port")?;
                // RFC 1035 §5.1: a numeric port cannot hold a malformed digit escape.
                // RFC 9460 §7.2: port is unescaped ASCII decimal.
                if port.contains('\\') {
                    return Err(INVALID_ESCAPE.into());
                }
                put16(&mut data, port)?;
            }
            // RFC 9460 §7.3: ipv4hint is a nonempty comma-separated list of IPv4 addresses.
            4 => {
                for ip in value.ok_or("missing IPv4 hints")?.split(',') {
                    data.extend(
                        ip.parse::<Ipv4Addr>()
                            .map_err(|_| "invalid IPv4 hint")?
                            .octets(),
                    );
                }
            }
            5 => data.extend(base64(value.unwrap_or(""))?),
            6 => {
                // RFC 9460 §7.3: ipv6hint is a nonempty comma-separated list of IPv6 addresses.
                for ip in value.ok_or("missing IPv6 hints")?.split(',') {
                    let ip = ip.parse::<Ipv6Addr>().map_err(|_| "invalid IPv6 hint")?;
                    data.extend(ip.octets());
                }
            }
            _ => {
                if let Some(value) = value {
                    data.extend(unescape(value)?);
                }
            }
        }
        params.push((key, data));
    }
    // RFC 9460 §2.1: SvcParam keys may appear in any order in presentation format.
    params.sort_unstable_by_key(|(key, _)| *key);
    // RFC 9460 §2.1: A SvcParamKey must appear at most once.
    if params.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err("duplicate SvcParam".into());
    }
    let start = out.len();
    for (key, value) in params {
        out.extend(key.to_be_bytes());
        out.extend(
            u16::try_from(value.len())
                .map_err(|_| "SvcParam too long")?
                .to_be_bytes(),
        );
        out.extend(value);
    }
    crate::rdata::validate_svc_param_relations(&out[start..])
        .map_err(|_| "inconsistent SvcParams")?;
    Ok(())
}

// RFC 4034 §3.1.5: timestamps are UTC dates in YYYYMMDDHHMMSS form.
// RFC 2535 §7.2: SIG times may use YYYYMMDDHHMMSS, converted to 32-bit seconds.
fn timestamp(value: &str, now: Option<i64>) -> Result<u32, String> {
    if value.len() != 14 {
        return number(value);
    }
    timestamp_at(
        value,
        now.ok_or("system clock is before Unix epoch or out of range")?,
    )
}

fn timestamp_at(value: &str, now: i64) -> Result<u32, String> {
    timestamp_serial_at(timestamp_calendar(value)?, now)
}

fn timestamp_serial_at(seconds: i64, now: i64) -> Result<u32, String> {
    // RFC 1982 §3.2; RFC 4034 §3.1.5: Half-range and larger differences are ambiguous.
    if seconds.abs_diff(now) >= (1_u64 << 31) {
        return Err("signature timestamp is outside the 68-year serial window".into());
    }
    // RFC 4034 §3.1.5: Encode seconds since the Unix epoch as a 32-bit unsigned serial.
    Ok(seconds as u32)
}

fn timestamp64(value: &str) -> Result<u64, String> {
    if value.len() != 14 {
        return number(value);
    }
    u64::try_from(timestamp_calendar(value)?).map_err(|_| "timestamp before Unix epoch".into())
}

fn timestamp_calendar(value: &str) -> Result<i64, String> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid signature timestamp".into());
    }
    let year: i64 = number(&value[0..4])?;
    let month: i64 = number(&value[4..6])?;
    let day: i64 = number(&value[6..8])?;
    let hour: i64 = number(&value[8..10])?;
    let minute: i64 = number(&value[10..12])?;
    let second: i64 = number(&value[12..14])?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&month)
        || day < 1
        || day > days[(month - 1) as usize]
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err("invalid signature timestamp".into());
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let epoch_days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    Ok(epoch_days * 86400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests;
