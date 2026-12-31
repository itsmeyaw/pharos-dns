//! Construction of DNSSEC denial records; callers supply authoritative Zone data.

use std::{collections::BTreeMap, fmt};

use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use pharos_proto::{Name, NameRef, Rdata, Type};

/// One authoritative owner name and the RR types present at that name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZoneName {
    pub name: Name,
    pub types: Vec<Type>,
}

/// An error constructing denial records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DenialError {
    OutOfZone,
    MissingApex,
    InvalidType,
    NonzeroIterations,
    NonemptySalt,
    SaltTooLong,
    NameTooLong,
    HashCollision,
}

impl fmt::Display for DenialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutOfZone => "owner name is outside the Zone",
            Self::MissingApex => "Zone Apex is missing",
            Self::InvalidType => "meta-type or QTYPE cannot appear in a type bitmap",
            Self::NonzeroIterations => "NSEC3 iteration count must be zero",
            Self::NonemptySalt => "NSEC3 salt must be empty",
            Self::SaltTooLong => "NSEC3 salt exceeds 255 octets",
            Self::NameTooLong => "generated domain name is too long",
            Self::HashCollision => "NSEC3 hash collision; choose a different salt",
        })
    }
}

impl std::error::Error for DenialError {}

/// Encodes RR types in canonical NSEC/NSEC3 bitmap windows.
pub fn type_bitmap(types: &[Type]) -> Result<Vec<u8>, DenialError> {
    // RFC 4034 §4.1.2; RFC 5155 §3.2.1: meta-types and QTYPEs cannot be asserted in a bitmap.
    // RFC 9824 §7.1: NXNAME (128) is allowed only in responses for nonexistent names.
    if types
        .iter()
        .any(|t| matches!(t.0, 0 | 41 | 128..=255 | 65535))
    {
        return Err(DenialError::InvalidType);
    }
    Ok(encode_bitmap(types.to_vec()))
}

fn encode_bitmap(mut types: Vec<Type>) -> Vec<u8> {
    types.sort_unstable();
    types.dedup();
    let mut out = Vec::new();
    let mut pos = 0;
    // RFC 4034 §4.1.2: windows are ordered and trailing zero octets are omitted.
    while pos < types.len() {
        let window = types[pos].0 >> 8;
        let end = pos + types[pos..].partition_point(|t| t.0 >> 8 == window);
        let len = usize::from((types[end - 1].0 & 255) / 8 + 1);
        out.push(window as u8);
        out.push(len as u8);
        let start = out.len();
        out.resize(start + len, 0);
        for t in &types[pos..end] {
            let bit = usize::from(t.0 & 255);
            out[start + bit / 8] |= 0x80 >> (bit % 8);
        }
        pos = end;
    }
    out
}

/// An NSEC record without class or TTL, for use with a Message builder or signer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Nsec {
    pub owner: Name,
    pub next: Name,
    pub bitmap: Vec<u8>,
}

impl Nsec {
    /// Borrows the typed RDATA from this record.
    #[must_use]
    pub fn rdata(&self) -> Rdata<'_> {
        Rdata::Nsec {
            next: NameRef::parse(self.next.as_wire(), 0).expect("Name is valid"),
            bitmap: &self.bitmap,
        }
    }

    // RFC 4034 §4.1.2: A set bit asserts that the RR type exists at the NSEC owner.
    /// Tests whether a type is asserted in this record's bitmap.
    #[must_use]
    pub fn bitmap_contains(&self, rtype: Type) -> bool {
        let mut remaining = self.bitmap.as_slice();
        while remaining.len() >= 2 {
            let window = remaining[0];
            let len = usize::from(remaining[1]);
            if remaining.len() < len + 2 {
                return false;
            }
            if u16::from(window) == rtype.0 >> 8 {
                let bit = usize::from(rtype.0 & 255);
                return bit / 8 < len && remaining[2 + bit / 8] & (0x80 >> (bit % 8)) != 0;
            }
            remaining = &remaining[2 + len..];
        }
        false
    }
}

fn zone_names(apex: &Name, names: &[ZoneName]) -> Result<BTreeMap<Name, Vec<Type>>, DenialError> {
    let mut owners = BTreeMap::<Name, Vec<Type>>::new();
    for entry in names {
        // RFC 4035 §2.3: NSEC chains contain only owner names within the signed Zone.
        if !entry.name.is_subdomain_of(apex) {
            return Err(DenialError::OutOfZone);
        }
        owners
            .entry(entry.name.clone())
            .or_default()
            .extend_from_slice(&entry.types);
    }
    Ok(owners)
}

// RFC 9824 §7.2: Precomputed NSEC chains contain only supplied zone owner names.
/// Builds a circular NSEC chain from authoritative owner names in canonical order.
///
/// Include the Apex's SOA and NS types and exclude glue and other non-authoritative data.
pub fn nsec_chain(apex: &Name, names: &[ZoneName]) -> Result<Vec<Nsec>, DenialError> {
    let owners = zone_names(apex, names)?;
    // RFC 4035 §2.3: the Zone Apex participates in the NSEC chain.
    if !owners.contains_key(apex) {
        return Err(DenialError::MissingApex);
    }
    // RFC 4034 §6.1: Sort NSEC owner names in canonical DNS name order.
    let owners = owners.into_iter().collect::<Vec<_>>();
    let mut records = Vec::with_capacity(owners.len());
    // RFC 4034 §4.1.1: the last NSEC points back to the first canonical owner.
    for (i, (owner, types)) in owners.iter().enumerate() {
        // RFC 4035 §2.3: Every NSEC type bitmap includes NSEC and its corresponding RRSIG.
        let mut types = types.clone();
        types.extend([Type::RRSIG, Type::NSEC]);
        records.push(Nsec {
            owner: owner.clone(),
            next: owners[(i + 1) % owners.len()].0.clone(),
            bitmap: type_bitmap(&types)?,
        });
    }
    Ok(records)
}

/// Whether a black lie is for a negative response or a referral.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlackLieKind {
    Negative,
    NameError,
    Referral,
}

// RFC 9824 §7.2: online signing may synthesize an NSEC for a nonexistent name or ENT.
/// Creates the CoreDNS-style synthetic NSEC; sign it and convert NXDOMAIN to NODATA.
///
/// A caller must ensure the synthetic span does not cover existing names.
pub fn black_lie(
    qname: &Name,
    apex: &Name,
    qtype: Type,
    kind: BlackLieKind,
) -> Result<Nsec, DenialError> {
    // shortcut: allocates per Query; use caller-provided buffers before hot-path integration.
    if !qname.is_subdomain_of(apex) {
        return Err(DenialError::OutOfZone);
    }
    let at_apex = qname == apex;
    let referral = !at_apex && kind == BlackLieKind::Referral;
    let zone_cut = !at_apex && (kind == BlackLieKind::Referral || qtype == Type::DS);
    // RFC 4470 §3: The generated NSEC bitmap always sets RRSIG and NSEC.
    let mut types = if kind == BlackLieKind::NameError {
        // RFC 9824 §3.1: NXDOMAIN compact denial bitmap contains only RRSIG, NSEC, and NXNAME.
        vec![Type::RRSIG, Type::NSEC, Type::NXNAME]
    } else if referral {
        // RFC 4035 §2.3; RFC 9824 §3.4: the parent asserts no other data at an unsigned delegation.
        vec![Type::RRSIG, Type::NSEC]
    } else {
        vec![
            Type::A,
            Type::HINFO,
            Type::TXT,
            Type::AAAA,
            Type::LOC,
            Type::SRV,
            Type::CERT,
            Type::SSHFP,
            Type::RRSIG,
            Type::NSEC,
            Type::TLSA,
            Type::HIP,
            Type::OPENPGPKEY,
            Type::SPF,
        ]
    };
    // RFC 9824 §3.1: A nonexistent-name bitmap stays compact.
    if at_apex && kind != BlackLieKind::NameError {
        types.extend([Type::NS, Type::SOA, Type::MX, Type::DNSKEY]);
    // RFC 9824 §3.4: An unsigned-referral NSEC bitmap includes NS and omits DS.
    } else if zone_cut && kind != BlackLieKind::NameError {
        types.push(Type::NS);
    }
    // RFC 4470 §3: Keep the RRSIG bitmap bit when RRSIG itself is the queried missing type.
    if !zone_cut && kind == BlackLieKind::Negative && qtype != Type::NSEC && qtype != Type::RRSIG {
        types.retain(|t| *t != qtype);
    }
    // RFC 4470 §3: synthetic NSEC spans must not cover existing names.
    // RFC 9824 §3.4: an unsigned referral span starts after everything below the delegation.
    // RFC 9824 §3.1: otherwise Next Domain Name is QNAME with a leading label of one zero octet.
    // RFC 1035 §2.3.4: that label does not fit above 253 octets, where nothing can exist below QNAME.
    let next = if !referral && qname.as_wire().len() <= 253 {
        // RFC 4470 §4: A leading zero-octet label increments a DNS name.
        let mut wire = qname.as_wire().to_vec();
        wire.splice(0..0, [1, 0]);
        NameRef::parse(&wire, 0)
            .map_err(|_| DenialError::NameTooLong)?
            .to_name()
    } else {
        subtree_successor(qname, apex)?
    };
    Ok(Nsec {
        owner: qname.clone(),
        next,
        bitmap: encode_bitmap(types),
    })
}

// RFC 4034 §6.1: the first name of at most 255 octets after `name` and every name below it,
// or the Apex, which closes the NSEC chain, when the Zone has no such name.
fn subtree_successor(name: &Name, apex: &Name) -> Result<Name, DenialError> {
    let mut wire = name.as_wire().to_vec();
    while wire.len() > apex.as_wire().len() {
        let len = usize::from(wire[0]);
        // RFC 9824 §3.4: append a zero octet to the first label.
        // RFC 1035 §2.3.4: labels are limited to 63 octets and names to 255.
        if len < 63 && wire.len() < 255 {
            wire[0] += 1;
            wire.insert(1 + len, 0);
            break;
        }
        // Otherwise increment the last octet of the label that can be incremented.
        if let Some(last) = wire[1..=len].iter().rposition(|&octet| octet != 255) {
            // RFC 4034 §6.1: uppercase ASCII sorts as lowercase, so '@' is followed by '['.
            let next = wire[1 + last].to_ascii_lowercase() + 1;
            wire[1 + last] = if next == b'A' { b'[' } else { next };
            wire.drain(2 + last..=len);
            wire[0] = (last + 1) as u8;
            break;
        }
        wire.drain(..=len);
    }
    Ok(NameRef::parse(&wire, 0)
        .map_err(|_| DenialError::NameTooLong)?
        .to_name())
}

/// Computes the binary NSEC3 SHA-1 hash using canonical uncompressed name wire data.
pub fn nsec3_hash(name: &Name, iterations: u16, salt: &[u8]) -> Result<[u8; 20], DenialError> {
    // RFC 5155 §3.1.4: Salt Length is an unsigned octet, limiting salt to 255 octets.
    if salt.len() > 255 {
        return Err(DenialError::SaltTooLong);
    }
    // RFC 5155 §5: hash the canonical name and salt, then hash each prior digest with salt.
    // RFC 6781 §5.3.1: Hash the FQDN in uncompressed canonical wire form.
    let wire = name
        .as_wire()
        .iter()
        .map(u8::to_ascii_lowercase)
        .collect::<Vec<_>>();
    // RFC 5155 §3.1.1: NSEC3 hash algorithm 1 selects SHA-1.
    let mut context = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    context.update(&wire);
    // RFC 5155 §4.1.5: Append salt octets after the original owner name before hashing.
    context.update(salt);
    let mut hash: [u8; 20] = context
        .finish()
        .as_ref()
        .try_into()
        .expect("SHA-1 is 20 octets");
    // RFC 5155 §3.1.3: Iterations counts hashes after the initial hash.
    for _ in 0..iterations {
        let mut context = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        context.update(&hash);
        context.update(salt);
        hash.copy_from_slice(context.finish().as_ref());
    }
    Ok(hash)
}

/// Encodes an NSEC3 SHA-1 digest as an unpadded base32hex label.
#[must_use]
pub fn nsec3_hash_label(hash: &[u8; 20]) -> String {
    // RFC 4648 §§3.1,3.2,7: Encode complete 40-bit quanta without line feeds or padding.
    // RFC 5155 §3.3: hashed owner labels use unpadded base32 extended hex.
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut label = String::with_capacity(32);
    for chunk in hash.as_chunks::<5>().0 {
        let bits = chunk
            .iter()
            .fold(0u64, |n, byte| (n << 8) | u64::from(*byte));
        for shift in (0..8).rev() {
            label.push(char::from(ALPHABET[((bits >> (shift * 5)) & 31) as usize]));
        }
    }
    label
}

/// An NSEC3 record without class or TTL, including its original owner for lookup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Nsec3 {
    pub original: Name,
    pub owner: Name,
    pub hash: [u8; 20],
    pub next_hash: [u8; 20],
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub bitmap: Vec<u8>,
}

impl Nsec3 {
    /// Borrows the typed RDATA from this record.
    #[must_use]
    pub fn rdata(&self) -> Rdata<'_> {
        // RFC 5155 §3: NSEC3 RDATA identifies the hash algorithm, salt, and iterations.
        Rdata::Nsec3 {
            // RFC 5155 §3.1.1: NSEC3 hash algorithm 1 selects SHA-1.
            hash_algorithm: 1,
            // RFC 5155 §12.2: The NSEC3 chain builder does not use Opt-Out.
            flags: 0,
            iterations: self.iterations,
            salt: &self.salt,
            next_owner: &self.next_hash,
            bitmap: &self.bitmap,
        }
    }
}

// RFC 9276 §3.1: Recommended parameters are SHA-1, 0 iterations, empty salt (1 0 0 -).
/// Builds a complete non-opt-out NSEC3 chain, including empty non-terminals.
///
/// Include Apex NSEC3PARAM and all RRSIG types that exist at original owners;
/// exclude glue, data below Zone Cuts, and types belonging solely to NSEC3 RRs.
pub fn nsec3_chain(
    apex: &Name,
    names: &[ZoneName],
    iterations: u16,
    salt: &[u8],
) -> Result<Vec<Nsec3>, DenialError> {
    // RFC 9276 §3.1: Publishers using NSEC3 MUST use zero iterations.
    if iterations != 0 {
        return Err(DenialError::NonzeroIterations);
    }
    // RFC 5155 §3.1.4: NSEC3 salt length is limited to 255 octets.
    if salt.len() > 255 {
        return Err(DenialError::SaltTooLong);
    }
    // RFC 9276 §3.1: Operators SHOULD NOT use a salt; require the recommended empty value.
    if !salt.is_empty() {
        return Err(DenialError::NonemptySalt);
    }
    let mut owners = zone_names(apex, names)?;
    // RFC 5155 §7.1: The zone apex has authoritative data and belongs in the NSEC3 chain.
    if !owners.contains_key(apex) {
        return Err(DenialError::MissingApex);
    }
    // RFC 7129 §5.1: Empty non-terminals always get an NSEC3, even under insecure delegations.
    // RFC 5155 §7.1: every empty non-terminal has an NSEC3 record with an empty bitmap.
    for entry in names {
        let mut parent = entry.name.parent();
        while let Some(name) = parent {
            if !name.is_subdomain_of(apex) {
                break;
            }
            parent = name.parent();
            owners.entry(name).or_default();
        }
    }
    let mut records = Vec::with_capacity(owners.len());
    // RFC 5155 §7.1: Create one NSEC3 RR for each authoritative original owner name.
    for (original, mut types) in owners {
        // RFC 5155 §7.1: NSEC3 itself is never asserted in the original owner's bitmap.
        types.retain(|t| *t != Type::NSEC3);
        // RFC 6781 §5.3.3: Use one caller-supplied salt for every NSEC3 in the chain.
        // RFC 5155 §C.1: NSEC3 records in a complete set use the same salt and parameters.
        let hash = nsec3_hash(&original, iterations, salt)?;
        // RFC 5155 §7.1: Prepend the hash label to the zone name for the NSEC3 owner.
        let owner_text = if apex.as_wire() == [0] {
            format!("{}.", nsec3_hash_label(&hash))
        } else {
            format!("{}.{}", nsec3_hash_label(&hash), apex)
        };
        // RFC 5155 §10.1: Reject hashed owner names exceeding 255 octets.
        let owner = owner_text.parse().map_err(|_| DenialError::NameTooLong)?;
        records.push(Nsec3 {
            original,
            owner,
            hash,
            next_hash: hash,
            iterations,
            salt: salt.to_vec(),
            // RFC 5155 §7.1: The bitmap lists all RR types at the original owner but NSEC3-only.
            bitmap: type_bitmap(&types)?,
        });
    }
    // RFC 5155 §7.1: sort by binary hash, reject collisions, and link circularly.
    records.sort_unstable_by_key(|r| r.hash);
    if records.windows(2).any(|pair| pair[0].hash == pair[1].hash) {
        return Err(DenialError::HashCollision);
    }
    for i in 0..records.len() {
        records[i].next_hash = records[(i + 1) % records.len()].hash;
    }
    Ok(records)
}
