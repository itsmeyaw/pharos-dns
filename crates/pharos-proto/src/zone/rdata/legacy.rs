use crate::{Name, Type};

use super::{
    base64, character_string, count, dnssec_algorithm, ds_digest_length, hex, length_bytes, name,
    number, put16, put32, type_code, unescape,
};

pub(super) fn parse(
    rtype: Type,
    fields: &[&str],
    bad: &[bool],
    raw_non_ascii: &[bool],
    origin: &Name,
    timestamp_now: Option<i64>,
) -> Option<Result<Vec<u8>, (usize, String)>> {
    let mut out = Vec::new();
    let mut index = 0;
    macro_rules! at {
        ($i:expr, $expr:expr) => {{
            index = $i;
            $expr
        }};
    }
    macro_rules! num {
        ($i:expr, $expr:expr) => {{
            index = $i;
            if bad.get($i).copied().unwrap_or(false) {
                return Err(super::INVALID_ESCAPE.into());
            }
            $expr
        }};
    }
    let result = (|| -> Result<bool, String> {
        match rtype {
            // RFC 1348 §NSAP-PTR RR and RFC 1035 §3.3: these RDATA consist of one domain name.
            // RFC 1035 §3.3.8: MR RDATA names the mailbox's new location.
            Type::NSAP_PTR | Type::MR | Type::MB | Type::MG | Type::MF | Type::MD => {
                at!(fields.len().min(1), count(fields, 1))?;
                at!(0, name(&mut out, fields[0], origin, raw_non_ascii, 0))?;
            }
            // RFC 1183 §2.2 and RFC 1035 §3.3.7: two domain names follow each other.
            Type::RP | Type::MINFO | Type::TALINK => {
                at!(fields.len().min(2), count(fields, 2))?;
                for (i, field) in fields.iter().enumerate() {
                    at!(i, name(&mut out, field, origin, raw_non_ascii, i))?;
                }
            }
            // RFC 1183 §§1,3.3, RFC 2230 §3.1 and RFC 6742 §2.4.1: a preference precedes a name.
            // RFC 2230 §3.1: KX has a 16-bit preference and uncompressed exchanger name.
            // RFC 6895 §3.1.4: AFSDB takes a 16-bit unsigned subtype followed by a host name.
            Type::RT | Type::AFSDB | Type::KX | Type::LP => {
                at!(fields.len().min(2), count(fields, 2))?;
                // RFC 6742 §2.4.1.1: LP Preference is an unsigned 16-bit integer, network order.
                num!(0, put16(&mut out, fields[0]))?;
                // RFC 6742 §2.4.1.2: LP FQDN is written as an uncompressed name in RDATA.
                at!(1, name(&mut out, fields[1], origin, raw_non_ascii, 1))?;
            }
            // RFC 2163 §4: PX contains a 16-bit preference followed by MAP822 and MAPX400 names.
            Type::PX => {
                at!(fields.len().min(3), count(fields, 3))?;
                num!(0, put16(&mut out, fields[0]))?;
                // RFC 3597 §4: Names in PX RDATA are emitted without compression.
                at!(1, name(&mut out, fields[1], origin, raw_non_ascii, 1))?;
                // RFC 2163 §4.4: A trailing ".G." label marks gate data and remains in MAPX400.
                at!(2, name(&mut out, fields[2], origin, raw_non_ascii, 2))?;
            }
            // RFC 1183 §§3.1-3.2: X25 and ISDN use character-strings.
            // RFC 1183 §3.1: X25 master-file RDATA format is class-insensitive.
            Type::X25 => {
                at!(fields.len().min(1), count(fields, 1))?;
                let address = fields[0];
                // RFC 1183 §3.1: X.25 addresses are digits and start with a four-digit DNIC.
                if address.len() < 4 || !address.bytes().all(|byte| byte.is_ascii_digit()) {
                    index = 0;
                    return Err("invalid X25 address".into());
                }
                at!(0, character_string(&mut out, address))?;
            }
            // RFC 1183 §3.2: ISDN master-file RDATA format is class-insensitive.
            Type::ISDN => {
                if !(1..=2).contains(&fields.len()) {
                    index = fields.len().min(2);
                    return Err("invalid ISDN field count".into());
                }
                let chunks = text_chunks(fields, &mut index)?;
                let address = chunks
                    .first()
                    .map_or(&[][..], |(_, chunk)| chunk.as_slice());
                // RFC 1183 §3.2: ISDN numbers are IA5 strings, normally decimal digits.
                if address.is_empty() || !address.iter().all(u8::is_ascii) {
                    index = 0;
                    return Err("invalid ISDN address".into());
                }
                index = 0;
                length_bytes(&mut out, address)?;
                // RFC 1183 §3.2: ISDN subaddresses contain hexadecimal digits.
                if let Some((field, subaddress)) = chunks.get(1) {
                    index = *field;
                    if !subaddress.iter().all(u8::is_ascii_hexdigit) {
                        return Err("invalid ISDN subaddress".into());
                    }
                    length_bytes(&mut out, subaddress)?;
                }
            }
            // RFC 1706 §§5,7: NSAP presentation is 0x hexadecimal octets, optional periods.
            Type::NSAP => {
                at!(fields.len().min(1), count(fields, 1))?;
                let value = fields[0]
                    .strip_prefix("0x")
                    .or_else(|| fields[0].strip_prefix("0X"))
                    .ok_or("NSAP address must start with 0x")?;
                index = 0;
                // RFC 1706 §4: "." separators in the NSAP hex string are not stored.
                let digits: String = value.chars().filter(|&ch| ch != '.').collect();
                if digits.is_empty()
                    || !digits.len().is_multiple_of(2)
                    || !digits.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err("invalid NSAP address".into());
                }
                out.extend(hex(&digits)?);
                // RFC 1706 §4: NSAP's final NSel octet is zero.
                if out.last() != Some(&0) {
                    return Err("NSAP NSel octet must be zero".into());
                }
            }
            // RFC 1712 §3: longitude, latitude and altitude are character-strings.
            // RFC 1712 §4: GPOS has numerical values in longitude, latitude, altitude order.
            Type::GPOS => {
                at!(fields.len().min(3), count(fields, 3))?;
                for (i, field) in fields.iter().enumerate() {
                    let value = at!(
                        i,
                        field.parse::<f64>().map_err(|_| "invalid GPOS coordinate")
                    )?;
                    let range = if i == 0 {
                        -180.0..=180.0
                    } else if i == 1 {
                        -90.0..=90.0
                    } else {
                        f64::NEG_INFINITY..=f64::INFINITY
                    };
                    // RFC 1712 §3: longitude is -180..180 and latitude is -90..90.
                    if !value.is_finite() || !range.contains(&value) {
                        return Err("GPOS coordinate out of range".into());
                    }
                    // RFC 1712 §4: Each encoded string is at most 256 octets with its length.
                    character_string(&mut out, field)?;
                }
            }
            // RFC 7043 §§3.1, 4.1: EUI addresses are fixed-size network-order octets.
            // RFC 7043 §§3.2, 4.2: EUI addresses use six or eight hyphen-separated hex octets.
            Type::EUI48 | Type::EUI64 => {
                at!(fields.len().min(1), count(fields, 1))?;
                index = 0;
                let expected = if rtype == Type::EUI48 { 6 } else { 8 };
                let parts: Vec<_> = fields[0].split('-').collect();
                if parts.len() != expected || parts.iter().any(|part| part.len() != 2) {
                    return Err("invalid EUI address".into());
                }
                out.extend(hex(&parts.concat())?);
            }
            // RFC 6742 §§2.1, 2.3: NID and L64 pair a 16-bit preference with a 64-bit ID/locator.
            // RFC 6742 §§2.1.1.1-2: NID has a network-order 16-bit preference and 64-bit NodeID.
            // RFC 6742 §2.3.1: L64 RDATA is a 16-bit Preference, then a 64-bit Locator64.
            Type::NID | Type::L64 => {
                at!(fields.len().min(2), count(fields, 2))?;
                // RFC 6742 §§2.3.1.1, 2.3.2: L64 Preference is an unsigned 16-bit decimal.
                num!(0, put16(&mut out, fields[0]))?;
                index = 1;
                let b = fields[1].as_bytes();
                // RFC 6742 §§2.1.2, 2.3.2: NID and L64 use four groups of four hexadecimal digits.
                if b.len() != 19 || b[4] != b':' || b[9] != b':' || b[14] != b':' {
                    return Err("invalid NID/L64 identifier".into());
                }
                if [0..4, 5..9, 10..14, 15..19]
                    .iter()
                    .any(|range| !b[range.clone()].iter().all(u8::is_ascii_hexdigit))
                {
                    return Err("invalid NID/L64 identifier".into());
                }
                let mut digits = Vec::with_capacity(16);
                for range in [0..4, 5..9, 10..14, 15..19] {
                    digits.extend_from_slice(&b[range]);
                }
                out.extend(hex(
                    std::str::from_utf8(&digits).map_err(|_| "invalid identifier")?
                )?);
            }
            // RFC 6742 §§2.2.1.1-2.2.1.2: L32 has a 16-bit preference and 32-bit locator.
            Type::L32 => {
                at!(fields.len().min(2), count(fields, 2))?;
                // RFC 6742 §2.2.2: L32 Preference is a 16-bit unsigned decimal integer.
                num!(0, put16(&mut out, fields[0]))?;
                index = 1;
                // RFC 6742 §2.2.2/erratum 3413: Locator32 is dotted IPv4; no leading zeros.
                let ip: std::net::IpAddr = fields[1].parse().map_err(|_| "invalid L32 address")?;
                let ip = match ip {
                    std::net::IpAddr::V4(ip) => ip,
                    std::net::IpAddr::V6(_) => return Err("invalid L32 address".into()),
                };
                // RFC 6742 §2.2.2: L32 locator presentation is an IPv4 dotted quad.
                out.extend(ip.octets());
            }
            // RFC 1035 §2.3.2: Multi-octet numeric fields are sent most-significant octet first.
            Type::UID | Type::GID => {
                at!(fields.len().min(1), count(fields, 1))?;
                num!(0, put32(&mut out, fields[0]))?;
            }
            Type::UINFO => {
                let chunks = text_chunks(fields, &mut index)?;
                index = 0;
                length_bytes(
                    &mut out,
                    chunks
                        .first()
                        .map_or(&[][..], |(_, chunk)| chunk.as_slice()),
                )?;
            }
            // RFC 1035 §3.3.14 and RFC 9606 §4: TXT and RESINFO RDATA use character-strings.
            Type::AVC | Type::NINFO | Type::RESINFO => {
                for (i, chunk) in text_chunks(fields, &mut index)? {
                    index = i;
                    length_bytes(&mut out, &chunk)?;
                    if out.len() > usize::from(u16::MAX) {
                        return Err("RDATA exceeds 65535 octets".into());
                    }
                }
            }
            // RFC 4701 §3.2 and RFC 7929 §2.3: presentation data is base64.
            Type::DHCID | Type::OPENPGPKEY => out.extend(binary(fields, 0, true, 0, &mut index)?),
            // RFC 2535 §3.1: KEY and RKEY use DNSKEY's wire layout.
            // RFC 3007 §1.5: KEY signatory bits do not affect processing.
            // RFC 2535 §7.1: KEY flags, protocol, algorithm are integers; key may be absent.
            Type::RKEY | Type::KEY => {
                if fields.len() < 3 {
                    index = fields.len();
                    return Err("missing key fields".into());
                }
                num!(0, put16(&mut out, fields[0]))?;
                out.push(num!(1, number(fields[1]))?);
                out.push(num!(2, number(fields[2]))?);
                out.extend(binary(fields, 3, true, out.len(), &mut index)?);
            }
            // RFC 4431 §2 and RFC 4034 §5: DLV and TA share the DS RDATA format.
            // RFC 8749 §4 / ADR 0002: Retain DLV for CoreDNS v1.15.0 compatibility.
            Type::DLV | Type::TA => {
                if fields.len() < 3 {
                    index = fields.len();
                    return Err("missing digest fields".into());
                }
                num!(0, put16(&mut out, fields[0]))?;
                // RFC 4431 §2: DLV uses the same algorithm and digest type values as DS.
                out.push(num!(1, dnssec_algorithm(fields[1], true))?);
                let digest_type = num!(2, number(fields[2]))?;
                out.push(digest_type);
                let digest = binary(fields, 3, false, out.len(), &mut index)?;
                ds_digest_length(digest_type, digest.len())?;
                out.extend(digest);
            }
            // RFC 2535 §4.1: SIG uses the same field layout as RRSIG.
            // RFC 2535 §7.2: SIG signature is the last field, base64 in whitespace-split parts.
            Type::SIG => {
                out = super::parse_rdata_located(
                    Type::RRSIG,
                    &fields[..fields.len().min(8)],
                    bad,
                    raw_non_ascii,
                    origin,
                    timestamp_now,
                )
                .map_err(|(i, error)| {
                    index = i;
                    error
                })?;
                out.extend(binary(fields, 8, true, out.len(), &mut index)?);
            }
            // RFC 2535 §§5.2, 7.3: NXT uses an unwindowed bitmap for types 0 through 127.
            Type::NXT => {
                if fields.is_empty() {
                    index = fields.len();
                    return Err("missing NXT name".into());
                }
                at!(0, name(&mut out, fields[0], origin, raw_non_ascii, 0))?;
                let mut bitmap = [0; 16];
                let mut bitmap_len = 0;
                for (i, field) in fields.iter().enumerate().skip(1) {
                    let ty = at!(i, type_code(field))?;
                    if ty > 127 {
                        return Err("NXT bitmap type must be at most 127".into());
                    }
                    let octet = usize::from(ty / 8);
                    bitmap[octet] |= 0x80 >> (ty % 8);
                    bitmap_len = bitmap_len.max(octet + 1);
                }
                // RFC 2535 §5.2: NXT is present in its own bitmap, requiring four octets.
                bitmap[3] |= 0x02;
                bitmap_len = bitmap_len.max(4);
                out.extend_from_slice(&bitmap[..bitmap_len]);
            }
            // RFC 1035 §3.2.1: RDATA is an octet sequence; Nimrod presents these fields as hex.
            Type::EID | Type::NIMLOC => out.extend(binary(fields, 0, false, 0, &mut index)?),
            _ => return Ok(false),
        }
        if out.len() > usize::from(u16::MAX) {
            return Err("RDATA exceeds 65535 octets".into());
        }
        Ok(true)
    })();
    match result {
        Ok(false) => None,
        Ok(true) => Some(Ok(out)),
        Err(error) => Some(Err((index, error))),
    }
}

// RFC 1035 §3.3.14: a TXT character-string contains at most 255 octets.
fn text_chunks(fields: &[&str], index: &mut usize) -> Result<Vec<(usize, Vec<u8>)>, String> {
    let mut chunks = Vec::new();
    for (i, field) in fields.iter().enumerate() {
        *index = i;
        let bytes = unescape(field)?;
        if bytes.is_empty() {
            chunks.push((i, Vec::new()));
        } else {
            chunks.extend(bytes.chunks(255).map(|chunk| (i, chunk.to_vec())));
        }
    }
    Ok(chunks)
}

// RFC 4648 §§4,8: encoded data can span fields, but invalid octets retain their source field.
fn binary(
    fields: &[&str],
    start: usize,
    is_base64: bool,
    prefix: usize,
    index: &mut usize,
) -> Result<Vec<u8>, String> {
    let joined = fields[start..].concat();
    let bytes = joined.as_bytes();
    let field_at = |offset: usize| {
        let mut end = 0;
        for (i, field) in fields.iter().enumerate().skip(start) {
            end += field.len();
            if offset < end {
                return i;
            }
        }
        fields.len().saturating_sub(1).max(start)
    };
    *index = fields.len().saturating_sub(1).max(start);
    let decoded = if is_base64 {
        base64(&joined)
    } else {
        hex(&joined)
    };
    let data = decoded.inspect_err(|_| {
        let invalid = bytes.iter().enumerate().find_map(|(pos, &b)| {
            if is_base64 {
                if !b.is_ascii_alphanumeric() && !matches!(b, b'+' | b'/' | b'=') {
                    return Some(pos);
                }
                if b == b'=' {
                    if pos % 4 < 2 || pos + 2 < bytes.len() {
                        return Some(pos);
                    }
                    if pos % 4 == 2 && bytes.get(pos + 1).is_some_and(|b| *b != b'=') {
                        return Some(pos + 1);
                    }
                }
            } else if !b.is_ascii_hexdigit() {
                return Some(pos);
            }
            None
        });
        if let Some(offset) = invalid {
            *index = field_at(offset);
        }
    })?;
    if data.len() + prefix > usize::from(u16::MAX) {
        let allowed = usize::from(u16::MAX) - prefix;
        let offset = if is_base64 {
            (allowed / 3) * 4 + (allowed % 3) + 1
        } else {
            allowed * 2 + 1
        };
        *index = field_at(offset);
        return Err("RDATA exceeds 65535 octets".into());
    }
    Ok(data)
}

#[cfg(test)]
mod tests;
