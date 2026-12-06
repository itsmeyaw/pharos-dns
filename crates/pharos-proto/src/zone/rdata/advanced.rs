use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{Name, Type};

use super::{base64, bitmap, dnssec_algorithm, hex, name, number, put16, put32, type_code};

pub(super) fn parse(
    rtype: Type,
    fields: &[&str],
    bad: &[bool],
    raw_non_ascii: &[bool],
    origin: &Name,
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
    macro_rules! field {
        ($i:expr, $message:expr) => {
            fields.get($i).copied().ok_or_else(|| {
                index = $i;
                $message
            })?
        };
    }
    let result = (|| -> Result<bool, String> {
        match rtype {
            // RFC 1876 §§2-3: LOC coordinates and precision are encoded in centimeters.
            // RFC 1876 §5.3: LOC RDATA parsing is independent of the RR class.
            Type::LOC => {
                if bad.iter().any(|&b| b) {
                    index = bad.iter().position(|&b| b).unwrap_or(0);
                    return Err(super::INVALID_ESCAPE.into());
                }
                let mut i = 0;
                let lat = coordinate(fields, &mut i, &mut index, 90, "N", "S", false)?;
                let lon = coordinate(fields, &mut i, &mut index, 180, "E", "W", true)?;
                let alt = at!(i, fields.get(i).ok_or("missing LOC altitude"))?;
                // RFC 1876 §3: altitude takes an optional "m" suffix and may be negative.
                let alt = at!(i, loc_float(alt.strip_suffix(['m', 'M']).unwrap_or(alt)))?;
                i += 1;
                // RFC 1876 §3: altitude is a signed centimeter offset from -100,000 meters.
                if !alt.is_finite() || !(-100_000.0..=42_849_672.95).contains(&alt) {
                    return Err("LOC altitude out of range".into());
                }
                // RFC 1876 §3: altitude range maps exactly into the unsigned 32-bit wire field.
                #[cfg(target_arch = "aarch64")]
                let adjusted = alt.mul_add(100.0, 10_000_000.0) + 0.5;
                // shortcut: Go GOAMD64=v3 may fuse this; match its build profile if configurable.
                #[cfg(not(target_arch = "aarch64"))]
                let adjusted = alt * 100.0 + 10_000_000.0 + 0.5;
                #[cfg(target_arch = "x86_64")]
                let altitude = if !adjusted.is_finite()
                    || adjusted >= 9_223_372_036_854_775_808.0
                    || adjusted < -9_223_372_036_854_775_808.0
                {
                    0
                } else {
                    adjusted as i64 as u32
                };
                #[cfg(not(target_arch = "x86_64"))]
                let altitude = adjusted as i64 as u32;
                // RFC 1876 §3: Default LOC size and precisions are 1 m, 10 km, and 10 m.
                if fields.len() - i > 3 {
                    index = i + 3;
                    return Err("extra LOC precision fields".into());
                }
                let mut precision = [0x12, 0x16, 0x13];
                for (offset, (slot, field)) in precision.iter_mut().zip(&fields[i..]).enumerate() {
                    *slot = at!(i + offset, loc_precision(field))?;
                }
                // RFC 1876 §2: RDATA is VERSION 0, SIZE, HORIZ PRE, VERT PRE, then LAT, LON, ALT.
                out.extend([0, precision[0], precision[1], precision[2]]);
                out.extend(lat.to_be_bytes());
                out.extend(lon.to_be_bytes());
                out.extend(altitude.to_be_bytes());
            }
            // RFC 8005 §5: HIP stores the HIT and public-key lengths before their octets.
            // RFC 8005 §6: HIP text uses an integer algorithm, hex HIT, Base64 key, and RVS names.
            // RFC 8005 §3: The HIP RR is class independent, so parsing ignores the zone class.
            Type::HIP => {
                // RFC 8005 §5.2: The PK algorithm is an octet, unchecked against the registry.
                let algorithm = num!(0, number(field!(0, "missing HIP algorithm")))?;
                let hit_field = field!(1, "missing HIP HIT");
                if hit_field.is_empty() {
                    index = 1;
                    return Err("missing HIP HIT".into());
                }
                let hit = at!(1, hex(hit_field))?;
                let key_field = field!(2, "missing HIP key");
                if key_field.is_empty() {
                    index = 2;
                    return Err("missing HIP key".into());
                }
                let key = at!(2, base64(key_field))?;
                // RFC 8005 §5.1: HIT Length counts decoded octets, not presentation characters.
                index = 1;
                out.push(u8::try_from(hit.len()).map_err(|_| "HIP HIT too long")?);
                out.push(algorithm);
                // RFC 8005 §5.3: HIP stores key length as a 16-bit network-order byte count.
                out.extend((key.len() as u16).to_be_bytes());
                // RFC 8005 §5.4: HIP stores HIT as binary bytes in network byte order.
                out.extend(hit);
                at!(1, check_size(&out))?;
                // RFC 8005 §5.5: The decoded key is written unchanged in its algorithm's format.
                out.extend(key);
                at!(2, check_size(&out))?;
                // RFC 1035 §5.1: Relative domain names resolve against the current origin.
                // RFC 8005 §4.1: RVS names use the origin, including the owner name.
                for (offset, field) in fields[3..].iter().enumerate() {
                    // RFC 8005 §5.6: HIP appends uncompressed RVS names in preference order.
                    at!(
                        offset + 3,
                        name(&mut out, field, origin, raw_non_ascii, offset + 3,)
                    )?;
                    at!(offset + 3, check_size(&out))?;
                }
            }
            // RFC 4398 §2: CERT contains a type, key tag, algorithm and base64 certificate.
            Type::CERT => {
                // RFC 4398 §2.1: CERT type values 1–8, 253, and 254 have the listed mnemonics.
                let cert_type = match field!(0, "missing CERT type") {
                    "PKIX" => 1,
                    "SPKI" => 2,
                    "PGP" => 3,
                    "IPKIX" => 4,
                    "ISPKI" => 5,
                    "IPGP" => 6,
                    "ACPKIX" => 7,
                    "IACPKIX" => 8,
                    "URI" => 253,
                    "OID" => 254,
                    value => num!(0, number::<u16>(value))?,
                };
                out.extend(cert_type.to_be_bytes());
                // RFC 4398 §2.2: CERT uses a decimal key tag and an algorithm with Base64 data.
                num!(1, put16(&mut out, field!(1, "missing CERT key tag")))?;
                out.push(num!(
                    2,
                    dnssec_algorithm(field!(2, "missing CERT algorithm"), false)
                )?);
                let prefix = out.len();
                // RFC 4398 §2.2: The certificate or CRL is Base64 in whitespace-split substrings.
                out.extend(base64_tail(fields, 3).map_err(|(field, error)| {
                    index = field;
                    error
                })?);
                // RFC 4398 §4: CERT payload is limited to the 65,535-octet RDATA maximum.
                check_tail_size(&out, prefix, fields, 3).map_err(|(field, error)| {
                    index = field;
                    error
                })?;
            }
            // RFC 7477 §2.1.1.2.1: the Type Bit Map uses the NSEC wire encoding.
            // RFC 7477 §2.1.2: CSYNC presents serial and flags as integers, then RRType mnemonics.
            Type::CSYNC => {
                // RFC 7477 §2.1.1.1: SOA Serial is a 32-bit copy of the child-zone serial.
                num!(0, put32(&mut out, field!(0, "missing CSYNC serial")))?;
                // RFC 7477 §2.1.1.2: the Flags field occupies 16 bits.
                let flags: u16 = num!(1, number(field!(1, "missing CSYNC flags")))?;
                // RFC 7477 §6: only IMMEDIATE (bit 0) and SOAMINIMUM (bit 1) are registered flags.
                if flags & !3 != 0 {
                    index = 1;
                    return Err("invalid CSYNC flags".into());
                }
                out.extend(flags.to_be_bytes());
                // RFC 7477 §2.1.1.2.1: CSYNC Type Bit Map must not be empty.
                if fields.len() < 3 {
                    index = fields.len();
                    return Err("CSYNC bitmap must not be empty".into());
                }
                // RFC 7477 §2.1.2: bitmap entries are RRType mnemonics or TYPEnnn (RFC 3597 §5).
                for (offset, field) in fields[2..].iter().enumerate() {
                    if at!(offset + 2, type_code(field))? == 0 {
                        return Err("TYPE0 is not a bitmap RR type".into());
                    }
                }
                at!(fields.len(), bitmap(&mut out, &fields[2..]))?;
            }
            // RFC 4025 §2 and RFC 8777 §4: gateway type determines the address encoding.
            // RFC 8777 §4.3.1: AMTRELAY uses precedence, D-bit, type, and relay fields.
            Type::IPSECKEY | Type::AMTRELAY => {
                // RFC 4025 §2.2: IPSECKEY precedence is an 8-bit value.
                // RFC 8777 §4.2.1: AMTRELAY precedence is an 8-bit field.
                out.push(num!(0, number(field!(0, "missing gateway precedence")))?);
                let (kind, gateway) = if rtype == Type::IPSECKEY {
                    let kind = num!(1, number(field!(1, "missing gateway type")))?;
                    // RFC 4025 §2.3: IPSECKEY gateway types are 0 through 3.
                    if kind > 3 {
                        index = 1;
                        return Err("invalid IPSECKEY gateway type".into());
                    }
                    out.push(kind);
                    // RFC 4025 §3.1: the algorithm is an unsigned integer without mnemonics.
                    // RFC 4025 §2.1 (erratum 7402): the algorithm field is a full 8-bit octet.
                    out.push(num!(2, number(field!(2, "missing IPSECKEY algorithm")))?);
                    (kind, fields.get(3).copied().unwrap_or(""))
                } else {
                    index = 1;
                    if bad.get(1).copied().unwrap_or(false) {
                        return Err(super::INVALID_ESCAPE.into());
                    }
                    // RFC 8777 §4.2.2: D=0 clears and D=1 sets the high bit of the type octet.
                    let discovery = match field!(1, "missing AMTRELAY discovery") {
                        "0" => 0,
                        "1" => 0x80,
                        _ => return Err("invalid discovery".into()),
                    };
                    // RFC 8777 §4.2.3: The relay type selects the AMTRELAY relay-field encoding.
                    let kind: u8 = num!(2, number(field!(2, "missing gateway type")))?;
                    // RFC 8777 §4.2.3: AMTRELAY relay types are 0 through 3.
                    if kind > 3 {
                        index = 2;
                        return Err("invalid AMTRELAY gateway type".into());
                    }
                    out.push(discovery | kind);
                    (kind, fields.get(3).copied().unwrap_or(""))
                };
                let mut addr = Vec::new();
                at!(
                    3,
                    gateway_wire(&mut addr, kind, gateway, origin, raw_non_ascii,)
                )?;
                // RFC 8777 §4.3.1: AMTRELAY has exactly precedence, D-bit, type, and relay fields.
                if rtype == Type::AMTRELAY && fields.len() > 4 {
                    index = 4;
                    return Err("extra AMTRELAY fields".into());
                }
                // RFC 8777 §4.2.4: discovery flag does not suppress the relay field.
                out.extend(addr);
                if rtype == Type::IPSECKEY {
                    let prefix = out.len();
                    // RFC 4025 §3.1: Public-key data is Base64; absent text means zero octets.
                    let key = base64_tail(fields, 4).map_err(|(field, error)| {
                        index = field;
                        error
                    })?;
                    // RFC 4025 §2.4: algorithm 0 denotes no public key material.
                    if out[2] == 0 && !key.is_empty() {
                        index = 4;
                        return Err("algorithm 0 must not carry a public key".into());
                    }
                    out.extend(key);
                    check_tail_size(&out, prefix, fields, 4).map_err(|(field, error)| {
                        index = field;
                        error
                    })?;
                }
            }
            // RFC 3123 §4: APL prefixes are masked and stripped of trailing zero octets.
            Type::APL => {
                if bad.iter().any(|&b| b) {
                    index = bad.iter().position(|&b| b).unwrap_or(0);
                    return Err(super::INVALID_ESCAPE.into());
                }
                // RFC 3123 §6: Duplicate APL items are allowed and are not merged.
                for (field_index, field) in fields.iter().enumerate() {
                    // RFC 3123 §§5.1-5.2: APL items use family-specific addresses and prefixes.
                    at!(field_index, apl(&mut out, field))?;
                    // RFC 3123 §6: The number of APL items is bounded by available RDATA space.
                    at!(field_index, check_size(&out))?;
                }
            }
            // RFC 2930 §2: TKEY's algorithm is followed by fixed fields and two opaque strings.
            Type::TKEY => {
                at!(fields.len().min(5), super::count(fields, 5))?;
                // RFC 1035 §5.1: relative algorithm names resolve against the current origin.
                at!(0, name(&mut out, fields[0], origin, raw_non_ascii, 0,))?;
                out.extend([0; 12]);
                let key_len: u16 = num!(1, number(fields[1]))?;
                let key = at!(2, hex(fields[2]))?;
                if usize::from(key_len) != key.len() {
                    index = 1;
                    return Err("TKEY key size mismatch".into());
                }
                out.extend(key_len.to_be_bytes());
                out.extend(key);
                at!(2, check_size(&out))?;
                let other_len: u16 = num!(3, number(fields[3]))?;
                let other = at!(4, hex(fields[4]))?;
                if usize::from(other_len) != other.len() {
                    index = 3;
                    return Err("TKEY other size mismatch".into());
                }
                out.extend(other_len.to_be_bytes());
                out.extend(other);
                at!(4, check_size(&out))?;
            }
            _ => return Ok(false),
        }
        // RFC 4025 §2.6: IPSECKEY public-key data is limited by the 16-bit RDATA length.
        if out.len() > usize::from(u16::MAX) {
            index = fields.len().saturating_sub(1);
            return Err("RDATA exceeds 65535 octets".into());
        }
        Ok(true)
    })();
    match result {
        Ok(false) => None,
        Ok(true) => Some(Ok(out)),
        Err(e) => Some(Err((index, e))),
    }
}

// RFC 1035 §3.2.1: RDLENGTH is a 16-bit octet count.
fn check_size(out: &[u8]) -> Result<(), String> {
    if out.len() > usize::from(u16::MAX) {
        Err("RDATA exceeds 65535 octets".into())
    } else {
        Ok(())
    }
}

// RFC 4648 §4: each three decoded octets come from four encoded characters.
fn check_tail_size(
    out: &[u8],
    prefix: usize,
    fields: &[&str],
    start: usize,
) -> Result<(), (usize, String)> {
    check_size(out).map_err(|error| {
        let allowed = usize::from(u16::MAX) - prefix;
        let offset = (allowed / 3) * 4 + 1 + allowed % 3;
        (tail_field(fields, start, offset), error)
    })
}

fn tail_field(fields: &[&str], start: usize, offset: usize) -> usize {
    let mut end = 0;
    fields[start.min(fields.len())..]
        .iter()
        .position(|field| {
            end += field.len();
            offset < end
        })
        .map_or_else(|| fields.len().saturating_sub(1).max(start), |i| start + i)
}

// RFC 1876 §3: degrees may omit minutes and seconds, but require a hemisphere.
fn coordinate(
    fields: &[&str],
    i: &mut usize,
    error_index: &mut usize,
    max: u32,
    positive: &str,
    negative: &str,
    round_away: bool,
) -> Result<u32, String> {
    *error_index = *i;
    let deg: u32 = number(fields.get(*i).ok_or("missing LOC degrees")?)?;
    // RFC 1876 §3: latitude degrees are 0 to 90 and longitude degrees 0 to 180.
    if deg > max {
        return Err("invalid LOC degrees".into());
    }
    *i += 1;
    let mut value = deg * 3_600_000;
    *error_index = *i;
    let mut direction = *fields.get(*i).ok_or("missing LOC direction")?;
    let mut over_limit_index = *i;
    if !direction.eq_ignore_ascii_case(positive) && !direction.eq_ignore_ascii_case(negative) {
        let min: u32 = number(direction)?;
        // RFC 1876 §3: minutes are 0 to 59.
        if min > 59 {
            return Err("invalid LOC minutes".into());
        }
        *i += 1;
        *error_index = *i;
        let seconds = fields.get(*i).ok_or("missing LOC seconds")?;
        let sec = loc_float(seconds)?;
        // RFC 1876 §3: Seconds must be finite and in the range [0, 60).
        if !sec.is_finite() || sec < 0.0 || sec >= 60.0 {
            return Err("invalid LOC seconds".into());
        }
        if min == 0 {
            over_limit_index = *i;
        }
        // RFC 1876 §2: longitude rounding must move away from the Prime Meridian.
        let millis = sec * 1000.0;
        value += min * 60_000
            + if round_away {
                loc_decimal_millis_ceil(seconds).unwrap_or_else(|| millis.ceil() as u32)
            } else {
                millis as u32
            };
        *i += 1;
        *error_index = *i;
        direction = *fields.get(*i).ok_or("missing LOC direction")?;
    }
    if value > max * 3_600_000 {
        *error_index = over_limit_index;
        return Err("LOC coordinate out of range".into());
    }
    *i += 1;
    // RFC 1876 §2: 2^31 is the equator or prime meridian; N and E are above it, S and W below.
    if direction.eq_ignore_ascii_case(positive) {
        Ok((1u32 << 31) + value)
    } else if direction.eq_ignore_ascii_case(negative) {
        Ok((1u32 << 31) - value)
    } else {
        Err("invalid LOC direction".into())
    }
}

// RFC 1876 §2: Preserve decimal seconds before rounding longitude outward to milliseconds.
fn loc_decimal_millis_ceil(field: &str) -> Option<u32> {
    let field = field.replace('_', "");
    let unsigned = field.strip_prefix(['+', '-']).unwrap_or(&field);
    if unsigned.starts_with("0x") || unsigned.starts_with("0X") {
        return None;
    }
    let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, "0"));
    let exponent = exponent.parse::<i64>().ok()?;
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    let mut digits = String::with_capacity(whole.len() + fraction.len());
    digits.push_str(whole);
    digits.push_str(fraction);
    let leading_zeroes = digits.bytes().take_while(|byte| *byte == b'0').count();
    if leading_zeroes == digits.len() {
        return Some(0);
    }
    let point = i64::try_from(whole.len())
        .ok()?
        .checked_add(exponent)?
        .checked_add(3)?
        .checked_sub(i64::try_from(leading_zeroes).ok()?)?;
    let digits = &digits[leading_zeroes..];
    if point <= 0 {
        return Some(1);
    }
    let point = usize::try_from(point).ok()?;
    let whole_len = point.min(digits.len());
    let mut value = digits[..whole_len].parse::<u32>().ok()?;
    if point > digits.len() {
        value =
            value.checked_mul(10_u32.checked_pow(u32::try_from(point - digits.len()).ok()?)?)?;
    } else if digits[point..].bytes().any(|byte| byte != b'0') {
        value = value.checked_add(1)?;
    }
    Some(value)
}

// RFC 1876 §3: miekg reads coordinates and altitude using Go's floating-point syntax.
fn loc_float(field: &str) -> Result<f64, String> {
    let error = || "invalid LOC floating-point value".to_string();
    let unsigned = field.strip_prefix(['+', '-']).unwrap_or(field);
    if unsigned.eq_ignore_ascii_case("nan") && unsigned.len() != field.len() {
        return Err(error());
    }
    let hex = unsigned.starts_with("0x") || unsigned.starts_with("0X");
    if field.contains('_') {
        let bytes = field.as_bytes();
        let exponent = field.find(['p', 'P']).unwrap_or(field.len());
        for (i, &byte) in bytes.iter().enumerate() {
            if byte != b'_' {
                continue;
            }
            let digit = |b: u8| {
                if hex && i < exponent {
                    b.is_ascii_hexdigit()
                } else {
                    b.is_ascii_digit()
                }
            };
            let prefix =
                hex && i >= 2 && bytes[i - 1].eq_ignore_ascii_case(&b'x') && bytes[i - 2] == b'0';
            if i == 0
                || i + 1 == bytes.len()
                || !(digit(bytes[i - 1]) || prefix)
                || !digit(bytes[i + 1])
            {
                return Err(error());
            }
        }
    }
    let cleaned = field.replace('_', "");
    if hex {
        return loc_hex_float(&cleaned);
    }
    let value: f64 = cleaned.parse().map_err(|_| error())?;
    if value.is_infinite()
        && !unsigned.eq_ignore_ascii_case("inf")
        && !unsigned.eq_ignore_ascii_case("infinity")
    {
        return Err(error());
    }
    Ok(value)
}

// RFC 1876 §3: hexadecimal floats use round-to-nearest, ties-to-even binary64.
fn loc_hex_float(field: &str) -> Result<f64, String> {
    let error = || "invalid LOC hexadecimal float".to_string();
    let negative = field.starts_with('-');
    let unsigned = field.strip_prefix(['+', '-']).unwrap_or(field);
    let (digits, exponent) = unsigned[2..].split_once(['p', 'P']).ok_or_else(error)?;
    let exp_digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
    if exp_digits.is_empty() || !exp_digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error());
    }
    let exponent = exponent
        .parse::<i64>()
        .unwrap_or(if exponent.starts_with('-') {
            i64::MIN
        } else {
            i64::MAX
        });
    let mut before = 0i64;
    let mut index = 0i64;
    let mut first = None;
    let mut point = false;
    let mut bits = 0u64;
    let mut count = 0;
    let mut sticky = false;
    for byte in digits.bytes() {
        if byte == b'.' && !point {
            point = true;
            continue;
        }
        let digit = (byte as char).to_digit(16).ok_or_else(error)?;
        if !point {
            before += 1;
        }
        if first.is_none() && digit != 0 {
            first = Some((index, 31 - digit.leading_zeros()));
        }
        if first.is_some() {
            for shift in (0..4).rev() {
                let bit = (digit >> shift) & 1;
                if count == 0 && bit == 0 {
                    continue;
                }
                if count < 54 {
                    bits = (bits << 1) | u64::from(bit);
                    count += 1;
                } else {
                    sticky |= bit != 0;
                }
            }
        }
        index += 1;
    }
    if index == 0 {
        return Err(error());
    }
    let sign = u64::from(negative) << 63;
    let Some((first_index, high_bit)) = first else {
        return Ok(f64::from_bits(sign));
    };
    let mut exp = exponent
        .saturating_add((before - first_index - 1).saturating_mul(4))
        .saturating_add(i64::from(high_bit));
    if exp > 1023 {
        return Err(error());
    }
    if exp < -1075 {
        return Ok(f64::from_bits(sign));
    }
    bits <<= 54 - count;
    let keep = if exp >= -1022 {
        53
    } else {
        (exp + 1075) as u32
    };
    let mut mantissa = bits >> (54 - keep);
    let guard = (bits >> (53 - keep)) & 1;
    let tail = bits & ((1u64 << (53 - keep)) - 1);
    if guard != 0 && (tail != 0 || sticky || mantissa & 1 != 0) {
        mantissa += 1;
    }
    if exp >= -1022 {
        if mantissa == 1 << 53 {
            mantissa >>= 1;
            exp += 1;
        }
        if exp > 1023 {
            return Err(error());
        }
        Ok(f64::from_bits(
            sign | (((exp + 1023) as u64) << 52) | (mantissa & ((1 << 52) - 1)),
        ))
    } else {
        Ok(f64::from_bits(sign | mantissa))
    }
}

// RFC 1876 §2: precision is a decimal mantissa and exponent in centimeters.
fn loc_precision(field: &str) -> Result<u8, String> {
    let field = field.strip_suffix(['m', 'M']).unwrap_or(field);
    let (meters, cm) = match field.split_once('.') {
        Some((m, c)) if !c.is_empty() && c.len() <= 2 => (m, c),
        Some(_) => return Err("invalid LOC precision".into()),
        None => (field, ""),
    };
    let meters: u64 = if meters.is_empty() && !cm.is_empty() {
        0
    } else {
        number(meters)?
    };
    let cm: u64 = if cm.is_empty() {
        0
    } else {
        number::<u64>(cm)? * if cm.len() == 1 { 10 } else { 1 }
    };
    if meters > 90_000_000 || (meters == 90_000_000 && cm != 0) {
        return Err("LOC precision out of range".into());
    }
    let (mut val, mut exp) = if meters > 0 { (meters, 2) } else { (cm, 0) };
    while val >= 10 {
        val /= 10;
        exp += 1;
    }
    Ok((val as u8) << 4 | exp)
}

// RFC 4025 §2.3: only gateway types 0-3 have defined encodings.
// RFC 8777 §4.2.4: The relay field is an address or uncompressed domain name selected by type.
fn gateway_wire(
    out: &mut Vec<u8>,
    kind: u8,
    field: &str,
    origin: &Name,
    raw_non_ascii: &[bool],
) -> Result<(), String> {
    // RFC 4025 §2.5: IP addresses use network-order octets and names use uncompressed wire form.
    match kind {
        // RFC 4025 §3.1: gateway type 0 requires "." when no gateway is indicated.
        // RFC 8777 §4.3.1: AMTRELAY relay type 0 requires "." as the relay field.
        0 if field != "." => return Err("invalid empty gateway".into()),
        1 => {
            let ip: IpAddr = field.parse().map_err(|_| "invalid gateway IPv4")?;
            let ip = match ip {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(ip) => ip.to_ipv4_mapped().ok_or("invalid gateway IPv4")?,
            };
            out.extend(ip.octets());
        }
        2 => {
            let ip: Ipv6Addr = field.parse().map_err(|_| "invalid gateway IPv6")?;
            out.extend(ip.octets());
        }
        3 if field.is_empty() => return Err("invalid gateway name".into()),
        // RFC 4025 §2.3: Gateway type 3 contains an uncompressed wire-format domain name.
        // RFC 8777 §4.2.3: AMTRELAY relay type 3 is an uncompressed wire-encoded domain name.
        3 => name(out, field, origin, raw_non_ascii, 3)?,
        _ => {}
    }
    Ok(())
}

// RFC 3123 §§4.1-4.2: address family and prefix select the minimum address octets.
fn apl(out: &mut Vec<u8>, field: &str) -> Result<(), String> {
    // RFC 3123 §5: Each APL item uses decimal AFI, address/prefix, and optional !.
    let (family, cidr) = field.split_once(':').ok_or("invalid APL family")?;
    let (negated, family) = family
        .strip_prefix('!')
        .map_or((false, family), |f| (true, f));
    let family: u16 = number(family)?;
    let (address, prefix) = cidr.split_once('/').ok_or("missing APL prefix")?;
    let prefix: u8 = number(prefix)?;
    let bytes = match family {
        // RFC 3123 §5.1: IPv4 APL address is dotted-quad text, prefix 0-32.
        1 => address
            .parse::<Ipv4Addr>()
            .map_err(|_| "invalid APL IPv4")?
            .octets()
            .to_vec(),
        // RFC 3123 §5.2: IPv6 APL address is RFC 2373 §2.2 text, prefix 0-128.
        2 => address
            .parse::<Ipv6Addr>()
            .map_err(|_| "invalid APL IPv6")?
            .octets()
            .to_vec(),
        _ => return Err("invalid APL family".into()),
    };
    // RFC 3123 §4.1: IPv4 PREFIX is 0 to 32 bits (RFC 3123 §4.2: IPv6 is 0 to 128).
    if usize::from(prefix) > bytes.len() * 8 {
        return Err("invalid APL prefix".into());
    }
    for bit in usize::from(prefix)..bytes.len() * 8 {
        if bytes[bit / 8] & (0x80 >> (bit % 8)) != 0 {
            return Err("APL address has host bits".into());
        }
    }
    // RFC 3123 §4.1: No trailing zero octets in the AFDPART; AFDLENGTH is the shortest length.
    let used = bytes
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |pos| pos + 1);
    out.extend(family.to_be_bytes());
    out.push(prefix);
    // RFC 3123 §4: Byte 3 holds the N negation flag in bit 7 and AFDLENGTH in the low 7 bits.
    out.push((used as u8) | if negated { 0x80 } else { 0 });
    out.extend(&bytes[..used]);
    Ok(())
}

// RFC 4648 §3.2: identify the token containing invalid alphabet or padding bytes.
fn base64_tail(fields: &[&str], start: usize) -> Result<Vec<u8>, (usize, String)> {
    let start = start.min(fields.len());
    let data = fields[start..].concat();
    base64(&data).map_err(|error| {
        let bytes = data.as_bytes();
        let offset = bytes.iter().enumerate().find_map(|(i, &byte)| {
            let invalid = if byte == b'=' {
                i % 4 < 2
                    || (i % 4 == 2 && bytes.get(i + 1) != Some(&b'='))
                    || i / 4 + 1 < bytes.len().div_ceil(4)
            } else {
                !byte.is_ascii_alphanumeric() && !matches!(byte, b'+' | b'/')
            };
            invalid.then_some(i)
        });
        let field = offset
            .map(|offset| tail_field(fields, start, offset))
            .unwrap_or_else(|| fields.len().saturating_sub(1).max(start));
        (field, error)
    })
}

#[cfg(test)]
mod tests;
