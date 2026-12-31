//! Canonical DNSSEC wire encodings and RRSIG signed data.

use std::fmt;

use pharos_proto::{Class, NameRef, Rdata, Type};

/// Invalid or unsupported input to canonical serialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CanonicalError {
    /// The RDATA is malformed, unsupported, or too long.
    Rdata,
    /// The supplied records do not form the RRset covered by the RRSIG.
    Rrset,
    /// The supplied data is not an RRSIG or has an invalid Labels field.
    Rrsig,
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Rdata => "invalid or unsupported RDATA",
            Self::Rrset => "invalid RRset",
            Self::Rrsig => "invalid RRSIG",
        })
    }
}

impl std::error::Error for CanonicalError {}

/// A record to be covered by an RRSIG; the RRSIG supplies its original TTL.
#[derive(Clone, Copy, Debug)]
pub struct CanonicalRecord<'a> {
    pub owner: NameRef<'a>,
    pub class: Class,
    pub data: Rdata<'a>,
}

// RFC 4034 §6.2: canonical names are uncompressed and ASCII case-folded.
fn write_name(out: &mut Vec<u8>, name: NameRef<'_>, lowercase: bool) {
    for label in name.labels() {
        out.push(label.len() as u8);
        out.extend(label.iter().map(|byte| {
            if lowercase {
                byte.to_ascii_lowercase()
            } else {
                *byte
            }
        }));
    }
    out.push(0);
}

fn string(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CanonicalError> {
    out.push(u8::try_from(bytes.len()).map_err(|_| CanonicalError::Rdata)?);
    out.extend_from_slice(bytes);
    Ok(())
}

/// Returns uncompressed canonical RDATA, rejecting malformed or unsupported data.
///
/// [`Rdata::Unknown`] also takes RDATA that does not decode, if its type holds no names.
pub fn canonical_rdata(data: &Rdata<'_>) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    // RFC 4034 §6.2: only the listed legacy RDATA name types are case-folded.
    // RFC 6840 §5.1: NSEC next names retain case; RRSIG signer names do not.
    match *data {
        // RFC 1035 §3.4.1: A RDATA is a 32-bit address; RFC 3596 §2.2: AAAA is 128 bits.
        Rdata::A(addr) => out.extend_from_slice(&addr.octets()),
        Rdata::Aaaa(addr) => out.extend_from_slice(&addr.octets()),
        // RFC 4034 §6.2: canonical DNAME targets are lowercased.
        // RFC 6672 §2.5: DNAME targets are downcased for DNSSEC validation.
        Rdata::Ns(name) | Rdata::Cname(name) | Rdata::Dname(name) | Rdata::Ptr(name) => {
            write_name(&mut out, name, true)
        }
        // RFC 1035 §3.3.9: MX RDATA is preference followed by the exchange name.
        Rdata::Mx {
            preference,
            exchange,
        } => {
            out.extend_from_slice(&preference.to_be_bytes());
            write_name(&mut out, exchange, true);
        }
        // RFC 1035 §3.3.13: SOA RDATA is two names followed by five unsigned 32-bit values.
        Rdata::Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => {
            write_name(&mut out, mname, true);
            write_name(&mut out, rname, true);
            for value in [serial, refresh, retry, expire, minimum] {
                out.extend_from_slice(&value.to_be_bytes());
            }
        }
        // RFC 1035 §3.3.14: TXT RDATA contains one or more character-strings.
        Rdata::Txt(bytes) => out.extend_from_slice(bytes),
        // RFC 6840 §5.1: HINFO character strings contain no names and are not case-folded.
        // RFC 1035 §3.3.2: HINFO RDATA contains CPU and OS character-strings.
        Rdata::Hinfo { cpu, os } => {
            string(&mut out, cpu)?;
            string(&mut out, os)?;
        }
        // RFC 8659 §4.1: CAA RDATA contains flags, a length-prefixed tag, and value octets.
        Rdata::Caa { flags, tag, value } => {
            out.push(flags);
            string(&mut out, tag)?;
            out.extend_from_slice(value);
        }
        // RFC 7553 §4.5: URI RDATA preserves Priority, Weight, and Target octets.
        Rdata::Uri {
            priority,
            weight,
            target,
        } => {
            out.extend_from_slice(&priority.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(target);
        }
        Rdata::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            for value in [priority, weight, port] {
                out.extend_from_slice(&value.to_be_bytes());
            }
            write_name(&mut out, target, true);
        }
        // RFC 3403 §4.1: NAPTR RDATA is order, preference, three strings, and replacement name.
        Rdata::Naptr {
            order,
            preference,
            flags,
            services,
            regexp,
            replacement,
        } => {
            out.extend_from_slice(&order.to_be_bytes());
            out.extend_from_slice(&preference.to_be_bytes());
            for value in [flags, services, regexp] {
                string(&mut out, value)?;
            }
            write_name(&mut out, replacement, true);
        }
        // RFC 9460 §2.2: SVCB and HTTPS RDATA hold priority, uncompressed target, SvcParams.
        Rdata::Svcb {
            priority,
            target,
            params,
        }
        | Rdata::Https {
            priority,
            target,
            params,
        } => {
            out.extend_from_slice(&priority.to_be_bytes());
            // RFC 3597 §7: Do not downcase embedded names in RDATA of types defined after it.
            write_name(&mut out, target, false);
            out.extend_from_slice(params);
        }
        // RFC 4034 §5.1: DS RDATA is key tag, algorithm, digest type, digest; RFC 7344 §3.1: CDS.
        Rdata::Ds {
            key_tag,
            algorithm,
            digest_type,
            digest,
        }
        | Rdata::Cds {
            key_tag,
            algorithm,
            digest_type,
            digest,
        } => {
            out.extend_from_slice(&key_tag.to_be_bytes());
            out.extend_from_slice(&[algorithm, digest_type]);
            out.extend_from_slice(digest);
        }
        // RFC 4034 §2.1: DNSKEY RDATA is flags, protocol, algorithm, key; RFC 7344 §3.2: CDNSKEY.
        Rdata::Dnskey {
            flags,
            protocol,
            algorithm,
            public_key,
        }
        | Rdata::Cdnskey {
            flags,
            protocol,
            algorithm,
            public_key,
        } => {
            out.extend_from_slice(&flags.to_be_bytes());
            out.extend_from_slice(&[protocol, algorithm]);
            out.extend_from_slice(public_key);
        }
        // RFC 4034 §3.1: RRSIG RDATA contains its fixed fields, signer name, and signature.
        Rdata::Rrsig {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            expiration,
            inception,
            key_tag,
            signer,
            signature,
        } => {
            write_rrsig_prefix(
                &mut out,
                type_covered,
                algorithm,
                labels,
                original_ttl,
                expiration,
                inception,
                key_tag,
                signer,
            );
            out.extend_from_slice(signature);
        }
        // RFC 4034 §4.1: NSEC RDATA contains the next domain name and type bitmaps.
        Rdata::Nsec { next, bitmap } => {
            write_name(&mut out, next, false);
            out.extend_from_slice(bitmap);
        }
        // RFC 5155 §3.2: NSEC3 RDATA contains hash parameters, next hash, and type bitmap.
        Rdata::Nsec3 {
            hash_algorithm,
            flags,
            iterations,
            salt,
            next_owner,
            bitmap,
        } => {
            out.extend_from_slice(&[hash_algorithm, flags]);
            out.extend_from_slice(&iterations.to_be_bytes());
            string(&mut out, salt)?;
            string(&mut out, next_owner)?;
            out.extend_from_slice(bitmap);
        }
        // RFC 5155 §4.2: NSEC3PARAM RDATA contains hash algorithm, flags, iterations, and salt.
        Rdata::Nsec3param {
            hash_algorithm,
            flags,
            iterations,
            salt,
        } => {
            out.extend_from_slice(&[hash_algorithm, flags]);
            out.extend_from_slice(&iterations.to_be_bytes());
            string(&mut out, salt)?;
        }
        // RFC 6698 §2.1: TLSA RDATA preserves three fields followed by association data.
        Rdata::Tlsa {
            usage,
            selector,
            matching_type,
            certificate,
        } => {
            out.extend_from_slice(&[usage, selector, matching_type]);
            out.extend_from_slice(certificate);
        }
        // RFC 4255 §3.1: SSHFP RDATA contains algorithm, fingerprint type, and fingerprint octets.
        Rdata::Sshfp {
            algorithm,
            fingerprint_type,
            fingerprint,
        } => {
            out.extend_from_slice(&[algorithm, fingerprint_type]);
            out.extend_from_slice(fingerprint);
        }
        // RFC 8976 §2.2: ZONEMD RDATA contains serial, scheme, hash algorithm, and digest.
        Rdata::Zonemd {
            serial,
            scheme,
            hash_algorithm,
            digest,
        } => {
            out.extend_from_slice(&serial.to_be_bytes());
            out.extend_from_slice(&[scheme, hash_algorithm]);
            out.extend_from_slice(digest);
        }
        Rdata::Tsig {
            algorithm,
            time_signed,
            fudge,
            mac,
            original_id,
            error,
            other,
        } => {
            // RFC 8945 §4.2: TSIG has an uncompressed algorithm name and 48-bit Time Signed.
            if time_signed > 0xffff_ffff_ffff {
                return Err(CanonicalError::Rdata);
            }
            write_name(&mut out, algorithm, false);
            out.extend_from_slice(&time_signed.to_be_bytes()[2..]);
            out.extend_from_slice(&fudge.to_be_bytes());
            out.extend_from_slice(
                &u16::try_from(mac.len())
                    .map_err(|_| CanonicalError::Rdata)?
                    .to_be_bytes(),
            );
            out.extend_from_slice(mac);
            out.extend_from_slice(&original_id.to_be_bytes());
            out.extend_from_slice(&error.to_be_bytes());
            out.extend_from_slice(
                &u16::try_from(other.len())
                    .map_err(|_| CanonicalError::Rdata)?
                    .to_be_bytes(),
            );
            out.extend_from_slice(other);
        }
        Rdata::Names {
            rtype,
            prefix,
            names,
            suffix,
        } => {
            // RFC 4034 §6.2 item 3, as corrected by RFC 6840 §5.1: only these types fold case.
            let lowercase = matches!(
                rtype,
                Type::MD
                    | Type::MF
                    | Type::MB
                    | Type::MG
                    | Type::MR
                    | Type::MINFO
                    | Type::RP
                    | Type::AFSDB
                    | Type::RT
                    | Type::SIG
                    | Type::PX
                    | Type::NXT
                    | Type::KX
            );
            out.extend_from_slice(prefix);
            for name in names.into_iter().flatten() {
                write_name(&mut out, name, lowercase);
            }
            out.extend_from_slice(suffix);
        }
        // RFC 4034 §6.2 item 3: A6 is listed, so its Prefix Name is lowercased.
        Rdata::Unknown(Type(38), bytes) => write_a6(&mut out, bytes)?,
        // RFC 3597 §7: Other RR types retain embedded-name case in canonical RDATA.
        Rdata::Unknown(_, bytes) => out.extend_from_slice(bytes),
    }
    // RFC 1035 §4.1.3: RDLENGTH is an unsigned 16-bit octet count.
    if out.len() > usize::from(u16::MAX) {
        return Err(CanonicalError::Rdata);
    }
    let opaque = matches!(data, Rdata::Unknown(..));
    match Rdata::parse(data.rtype(), &out) {
        Ok(parsed) if !opaque || matches!(parsed, Rdata::Unknown(..)) => Ok(out),
        // RFC 3597 §7: with no name in the RDATA, the wire octets are already canonical.
        Err(_) if opaque && data.rtype().has_no_names() => Ok(out),
        _ => Err(CanonicalError::Rdata),
    }
}

// RFC 2874 §3.1.1: A6 is a prefix length, the address suffix and, unless that length is 0, a name.
fn write_a6(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CanonicalError> {
    let (&length, rest) = bytes.split_first().ok_or(CanonicalError::Rdata)?;
    let suffix = 128_u8.checked_sub(length).ok_or(CanonicalError::Rdata)?;
    let (address, name) = rest
        .split_at_checked(usize::from(suffix).div_ceil(8))
        .ok_or(CanonicalError::Rdata)?;
    out.push(length);
    out.extend_from_slice(address);
    if length != 0 {
        write_name(
            out,
            NameRef::parse(name, 0).map_err(|_| CanonicalError::Rdata)?,
            true,
        );
    }
    // RFC 2874 §3.1.1: the name is not compressed, so its canonical form has the same length.
    if out.len() == bytes.len() {
        Ok(())
    } else {
        Err(CanonicalError::Rdata)
    }
}

// RFC 4034 §3.1.8.1: the signature covers this prefix but not the Signature field.
#[expect(
    clippy::too_many_arguments,
    reason = "the fields are the RRSIG wire prefix"
)]
fn write_rrsig_prefix(
    out: &mut Vec<u8>,
    rtype: Type,
    algorithm: u8,
    labels: u8,
    ttl: u32,
    expiration: u32,
    inception: u32,
    key_tag: u16,
    signer: NameRef<'_>,
) {
    out.extend_from_slice(&rtype.0.to_be_bytes());
    out.extend_from_slice(&[algorithm, labels]);
    for value in [ttl, expiration, inception] {
        out.extend_from_slice(&value.to_be_bytes());
    }
    out.extend_from_slice(&key_tag.to_be_bytes());
    // RFC 6840 §5.1: Canonical RRSIG signer names are lowercase.
    write_name(out, signer, true);
}

fn write_rr(out: &mut Vec<u8>, owner: &[u8], rtype: Type, class: Class, ttl: u32, rdata: &[u8]) {
    // RFC 4034 §3.1.8.1: every signed RR has owner, type, class, original TTL, length, and RDATA.
    out.extend_from_slice(owner);
    out.extend_from_slice(&rtype.0.to_be_bytes());
    out.extend_from_slice(&class.0.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

// RFC 2535 §8.1: canonical RR form is uncompressed with the original TTL substituted.
/// Returns one canonical RR using the supplied original TTL.
pub fn canonical_rr(
    owner: NameRef<'_>,
    class: Class,
    original_ttl: u32,
    data: &Rdata<'_>,
) -> Result<Vec<u8>, CanonicalError> {
    let rdata = canonical_rdata(data)?;
    let mut name = Vec::new();
    // RFC 3597 §7: Lowercase the canonical owner name for every RR type.
    // RFC 8659 §6.4: DNSSEC signatures use a lowercased canonical owner name.
    write_name(&mut name, owner, true);
    let mut out = Vec::new();
    // RFC 4034 §6.2: The canonical RR uses the original TTL from the zone or covering RRSIG.
    write_rr(&mut out, &name, data.rtype(), class, original_ttl, &rdata);
    Ok(out)
}

/// Serializes the RRSIG prefix and canonical RRset for signing or verification.
/// Duplicate canonical records are removed; expanded wildcard owners are restored.
pub fn signed_data(
    signature: &Rdata<'_>,
    records: &[CanonicalRecord<'_>],
) -> Result<Vec<u8>, CanonicalError> {
    let Rdata::Rrsig {
        type_covered,
        algorithm,
        labels,
        original_ttl,
        expiration,
        inception,
        key_tag,
        signer,
        ..
    } = *signature
    else {
        return Err(CanonicalError::Rrsig);
    };
    let first = records.first().ok_or(CanonicalError::Rrset)?;
    let count = first.owner.labels().count();
    // RFC 4034 §3.1.3: Labels must not exceed the RRSIG owner's label count.
    if usize::from(labels) > count {
        return Err(CanonicalError::Rrsig);
    }
    let mut owner = Vec::new();
    // RFC 4035 §5.3.2: a smaller Labels value reconstructs the wildcard owner.
    // RFC 4034 §6.2: Canonicalize wildcard owners in their original unexpanded form.
    // RFC 2535 §8.1: wildcard owner names stay in master-file form with no substitution for *.
    if usize::from(labels) < count {
        owner.extend_from_slice(&[1, b'*']);
        for label in first.owner.labels().skip(count - usize::from(labels)) {
            owner.push(label.len() as u8);
            owner.extend(label.iter().map(u8::to_ascii_lowercase));
        }
        owner.push(0);
    } else {
        write_name(&mut owner, first.owner, true);
    }
    let mut rdatas = Vec::with_capacity(records.len());
    for record in records {
        // RFC 4034 §3.1.8.1: Every signed RR must match the RRSIG owner, class, and Type Covered.
        if record.owner != first.owner
            || record.class != first.class
            || record.data.rtype() != type_covered
        {
            return Err(CanonicalError::Rrset);
        }
        rdatas.push(canonical_rdata(&record.data)?);
    }
    // RFC 3597 §7: Sort canonical RDATA octets and remove duplicate records.
    // RFC 4034 §6.3: order by canonical RDATA and discard duplicates.
    // RFC 2535 §8.3: RRs of one owner and type sort by RDATA as unsigned octets.
    rdatas.sort_unstable();
    rdatas.dedup();
    let mut out = Vec::new();
    write_rrsig_prefix(
        &mut out,
        type_covered,
        algorithm,
        labels,
        original_ttl,
        expiration,
        inception,
        key_tag,
        signer,
    );
    for rdata in &rdatas {
        // RFC 4034 §6.2: Set each signed RR's TTL to the RRSIG Original TTL.
        write_rr(
            &mut out,
            &owner,
            type_covered,
            first.class,
            original_ttl,
            rdata,
        );
    }
    Ok(out)
}
