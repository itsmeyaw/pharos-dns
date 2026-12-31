use std::{
    collections::HashMap,
    time::{SystemTime, UNIX_EPOCH},
};

use pharos_dnssec::{
    canonical::{CanonicalRecord, signed_data},
    denial::{BlackLieKind, black_lie},
    digest::key_tag,
};
use pharos_proto::{
    Class, Message, MessageBuilder, Name, NameRef, Rdata, Record, ResponseType, Section, Type,
    chain_end, typify_response,
};
use pharos_server::{Context, Error};

use super::Dnssec;

#[derive(Debug)]
pub(super) struct CacheEntry {
    wire: Vec<u8>,
    max_size: usize,
    expires: u64,
    inception: u32,
    sets: usize,
}

impl CacheEntry {
    // RFC 1982 §3.2: Compare 32-bit signature timestamps using serial arithmetic.
    fn valid(&self, now: u64, max_size: usize) -> bool {
        // RFC 4034 §3.1.5: compare signature times using 32-bit serial arithmetic.
        // RFC 1982 §3.1: Add RRSIG time offsets modulo 2^32.
        let horizon = (now as u32).wrapping_add(2 * 86400);
        self.max_size == max_size
            && self.expires >= now
            // RFC 1982 §3.2: Compare RRSIG inception to the horizon with serial arithmetic.
            && horizon.wrapping_sub(self.inception) <= i32::MAX as u32
    }
}

// Budget for retained Responses; 65,535-octet Responses fit, larger entries are never cached.
const CACHE_BYTES: usize = 32 << 20;
// Approximate per-entry cost of the key allocation, map slot and `CacheEntry` fields.
const ENTRY_OVERHEAD: usize = 128;

/// Whole-Response signature cache bounded by entry count and bytes; totals are kept
/// incrementally so metric updates never scan the map.
#[derive(Debug, Default)]
pub(super) struct SigCache {
    map: HashMap<Vec<u8>, CacheEntry>,
    sets: usize,
    bytes: usize,
}

impl SigCache {
    fn cost(key: &[u8], entry: &CacheEntry) -> usize {
        key.len() + entry.wire.len() + ENTRY_OVERHEAD
    }

    fn remove(&mut self, key: &[u8]) {
        if let Some(old) = self.map.remove(key) {
            self.sets -= old.sets;
            self.bytes -= Self::cost(key, &old);
        }
    }

    fn remove_any(&mut self) -> bool {
        // Avoid cloning the eviction key when cache pressure requires removal.
        let Some((key, old)) = self.map.extract_if(|_, _| true).next() else {
            return false;
        };
        self.sets -= old.sets;
        self.bytes -= Self::cost(&key, &old);
        true
    }

    /// Insert `entry`, evicting arbitrary entries until count and bytes fit; returns false if it can never fit.
    fn insert(&mut self, key: &[u8], entry: CacheEntry, capacity: usize) -> bool {
        let cost = Self::cost(key, &entry);
        if cost > CACHE_BYTES || capacity == 0 {
            return false;
        }
        self.remove(key);
        while self.map.len() >= capacity || self.bytes + cost > CACHE_BYTES {
            if !self.remove_any() {
                break;
            }
        }
        self.sets += entry.sets;
        self.bytes += cost;
        self.map.insert(key.to_vec(), entry);
        true
    }
}

/// One RRset of a Response: its lowest TTL and the Sections holding its records.
struct RrSet<'a> {
    name: NameRef<'a>,
    class: Class,
    rtype: Type,
    ttl: u32,
    sections: u8,
}

const SECTIONS: [(u8, Section); 3] = [
    (1, Section::Answer),
    (2, Section::Authority),
    (4, Section::Additional),
];

// One pass over the Message replaces a full rescan per record.
// RFC 2181 §5.2: records in one RRset use the lowest received TTL.
// RFC 4034 §3: a covering RRSIG joins the RRset it covers, sharing its TTL without extending its lifetime.
// shortcut: lookup is linear in the RRset count; hash by owner if Responses carry many RRsets.
fn rrsets<'a>(message: &Message<'a>) -> Result<Vec<RrSet<'a>>, Error> {
    let mut sets: Vec<RrSet<'a>> = Vec::new();
    for (bit, records) in [
        (SECTIONS[0].0, message.answers()),
        (SECTIONS[1].0, message.authorities()),
        (SECTIONS[2].0, message.additionals()),
    ] {
        for rr in records {
            let (rtype, sections) = match rr.data().map_err(|_| Error::InvalidQuery)? {
                Rdata::Rrsig { type_covered, .. } => (type_covered, 0),
                _ => (rr.rtype, bit),
            };
            match find_set(&sets, rr.name, rr.class, rtype) {
                Some(index) => {
                    sets[index].ttl = sets[index].ttl.min(rr.ttl);
                    sets[index].sections |= sections;
                }
                None => sets.push(RrSet {
                    name: rr.name,
                    class: rr.class,
                    rtype,
                    ttl: rr.ttl,
                    sections,
                }),
            }
        }
    }
    Ok(sets)
}

fn find_set(sets: &[RrSet<'_>], name: NameRef<'_>, class: Class, rtype: Type) -> Option<usize> {
    sets.iter()
        .position(|set| set.name == name && set.class == class && set.rtype == rtype)
}

fn same_rrset(left: &Record<'_>, right: &Record<'_>) -> bool {
    // RFC 2181 §5: an RRset shares its owner, class and type.
    left.name == right.name && left.rtype == right.rtype && left.class == right.class
}

// RFC 2181 §5.3.1: Group signatures with the RRset they cover.
fn same_covered_signatures(left: &Record<'_>, right: &Record<'_>) -> bool {
    // RFC 4035 §3.1.1: Keep each set of signatures for a covered RRset together.
    left.name == right.name
        && left.class == right.class
        && matches!(
            (left.data(), right.data()),
            (
                Ok(Rdata::Rrsig {
                    type_covered: left_type,
                    ..
                }),
                Ok(Rdata::Rrsig {
                    type_covered: right_type,
                    ..
                })
            ) if left_type == right_type
        )
}

fn strict_subdomain(name: NameRef<'_>, parent: NameRef<'_>) -> bool {
    // RFC 6672 §3: A synthesized CNAME owner is below its DNAME owner; compare labels without allocation.
    let name_labels = name.labels().count();
    let parent_labels = parent.labels().count();
    name_labels > parent_labels
        && name
            .labels()
            .skip(name_labels - parent_labels)
            .zip(parent.labels())
            .all(|(name, parent)| name.eq_ignore_ascii_case(parent))
}

// RFC 9077 §3.2: the NSEC TTL is the lesser of the SOA TTL and SOA.MINIMUM.
fn negative_ttl(soa: &Record<'_>) -> Option<u32> {
    match soa.data() {
        Ok(Rdata::Soa { minimum, .. }) => Some(soa.ttl.min(minimum)),
        _ => None,
    }
}

// RFC 9077 §3.2: with no SOA in the Response, ask the Plugin Chain for the Zone's.
// shortcut: one uncached SOA lookup per new signed QNAME without an SOA; cache the TTL with the
// Zone's signatures if profiles show it under Referral load.
async fn zone_negative_ttl(cx: &Context<'_, '_>, zone: &Name) -> Option<u32> {
    let wire = cx.self_lookup(zone, Type::SOA).await.ok()?;
    let reply = Message::parse(&wire).ok()?;
    let apex = NameRef::parse(zone.as_wire(), 0).ok()?;
    let soa = reply
        .answers()
        .find(|rr| rr.rtype == Type::SOA && rr.name == apex)?;
    negative_ttl(&soa)
}

impl Dnssec {
    // The longest signed Zone strictly above a delegation.
    fn parent_zone(&self, cut: NameRef<'_>) -> Option<&Name> {
        self.zones
            .iter()
            .filter(|zone| {
                let apex = NameRef::parse(zone.as_wire(), 0).expect("valid zone");
                strict_subdomain(cut, apex) && self.has_key(zone)
            })
            .max_by_key(|zone| zone.label_count())
    }

    // RFC 4033 §3.1: Sign RRsets in configured zones for origin authentication and integrity.
    pub(super) async fn sign_response(&self, cx: &mut Context<'_, '_>) -> Result<(), Error> {
        let max_size =
            Self::ensure_response_capacity(cx.response, cx.protocol, cx.max_response_size)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let metrics = self
            .metrics
            .iter()
            .find(|(address, _)| *address == cx.local)
            .map(|(_, metrics)| metrics);
        {
            let cache = self.cache.lock().map_err(|_| Error::PluginPanic)?;
            // RFC 4034 §3.1.4: a signature's Original TTL belongs to its covered RRset.
            if let Some(entry) = cache
                .map
                .get(cx.response.get(2..).ok_or(Error::InvalidQuery)?)
                && entry.valid(now, cx.max_response_size)
            {
                if let Some(metrics) = metrics {
                    metrics.hit(entry.sets);
                }
                let id = [cx.response[0], cx.response[1]];
                cx.response.clear();
                cx.response.extend_from_slice(&entry.wire);
                cx.response[..2].copy_from_slice(&id);
                return Ok(());
            }
        }
        // shortcut: concurrent misses can sign twice; add bounded single-flight when RRset caching is implemented.
        // shortcut: cache misses allocate parser/canonical/cache buffers; reuse bounded scratch after measuring miss cost.
        let original = cx.response.clone();
        let message = Message::parse(&original).map_err(|_| Error::InvalidQuery)?;
        let soa = message.authorities().find(|rr| rr.rtype == Type::SOA);
        let question = message.questions().next().ok_or(Error::InvalidQuery)?;
        // RFC 4035 §2.2: NS at or above an alias is the apex RRset of its Zone, not a delegation;
        // `file` adds it after an in-Zone CNAME.
        let kind = match typify_response(Some(&message), now as i64) {
            ResponseType::Referral
                if message.answer_count() > 0
                    && message.authorities().any(|rr| {
                        rr.rtype == Type::NS && question.name.is_subdomain_of(rr.name)
                    }) =>
            {
                ResponseType::Positive
            }
            kind => kind,
        };
        // The name whose status the Response reports, unless its chain cannot be followed to the end.
        let last = chain_end(&message, question.name);
        let denial = matches!(kind, ResponseType::NxDomain | ResponseType::NoData);
        let referral = kind == ResponseType::Referral && message.authority_count() > 0;
        // The name an NSEC must prove, with the signed Zone able to prove it.
        let proof = if denial {
            // RFC 9824 §3.1: compact denial covers names in a Zone this server signs.
            // RFC 6604 §3: with no known last name there is none to prove; a name in the middle of
            // the chain has a CNAME.
            last.and_then(|last| {
                // RFC 4035 §3.1.4.1: the parent Zone denies a DS; with no signed parent here, the
                // child's Apex does.
                let parent = (question.qtype == Type::DS)
                    .then(|| self.parent_zone(last))
                    .flatten();
                let zone = parent.or_else(|| self.zone_for(last).filter(|z| self.has_key(z)))?;
                Some((last, zone))
            })
        } else if referral && !message.authorities().any(|rr| rr.rtype == Type::DS) {
            // RFC 9824 §3.4: the referral NSEC is owned by the delegation, not a name below it.
            message
                .authorities()
                .find(|rr| rr.rtype == Type::NS)
                .and_then(|ns| Some((ns.name, self.parent_zone(ns.name)?)))
        } else {
            None
        };
        // The Zone whose compact NSEC denies `last`, made here or by the signer of a Self Lookup.
        let denial_zone = proof.filter(|_| denial).map(|(_, zone)| zone);
        let denied = denial_zone.is_some();
        // RFC 2308 §2.1: a CNAME chain may end in a denial without SOA.
        if denied && soa.is_none() && last == Some(question.name) {
            // RFC 2308 §3: Missing SOA invalidates denial context; report internal response state, not bad query.
            return Err(Error::Internal);
        }
        // RFC 4035 §3.1.3.1: Exact-name NODATA uses its authoritative NSEC proof.
        // RFC 4470 §3: An existing exact-owner NSEC replaces a synthetic one (RFC 4035 §3.1.3.1).
        let proof = proof.filter(|(name, _)| {
            !message
                .authorities()
                .any(|rr| rr.rtype == Type::NSEC && rr.name == *name)
        });
        let mut lie_wire = Vec::new();
        let mut cacheable = true;
        if let Some((name, zone)) = proof {
            // shortcut: CoreDNS-style spans are not checked against zone inventory; validate when authoritative names are available.
            let lie = black_lie(
                &name.to_name(),
                zone,
                question.qtype,
                if referral {
                    BlackLieKind::Referral
                } else if kind == ResponseType::NxDomain {
                    BlackLieKind::NameError
                } else {
                    BlackLieKind::Negative
                },
            )
            .map_err(|_| Error::InvalidQuery)?;
            let ttl = match soa {
                Some(soa) => negative_ttl(&soa).ok_or(Error::InvalidQuery)?,
                // A Referral, and some CNAME chains, carry no SOA.
                // RFC 9077 §3.2: with no SOA to read, TTL 0 never outlives the negative TTL.
                None => zone_negative_ttl(cx, zone).await.unwrap_or_else(|| {
                    cacheable = false;
                    0
                }),
            };
            let mut lie_builder =
                MessageBuilder::new(&mut lie_wire, 65535, 0, 0).map_err(Error::Build)?;
            let owner = NameRef::parse(lie.owner.as_wire(), 0).map_err(|_| Error::InvalidQuery)?;
            lie_builder
                .record_with(
                    Section::Answer,
                    owner,
                    Type::NSEC,
                    // RFC 1035 §3.2.5: ANY is a QCLASS only; the signed data is class IN.
                    Class::IN,
                    ttl,
                    |writer| lie.rdata().write(writer),
                )
                .map_err(Error::Build)?;
            let _ = lie_builder.finish();
        }
        let lie = match proof {
            Some((_, zone)) => Some((
                Message::parse(&lie_wire).map_err(|_| Error::InvalidQuery)?,
                zone,
            )),
            None => None,
        };
        // RFC 4035 §3.1.3: Keep denial proofs in Authority; preserve the documented RCODE change.
        // RFC 6604 §3: without a proof for the chain's last name, its NXDOMAIN stands.
        // RFC 6604 §2.2: Preserve AD from the response without asserting authenticity.
        // RFC 9824 §3.1: Compact denial returns NOERROR for a nonexistent name.
        let flags = if denied {
            message.flags() & !0xf
        } else {
            message.flags()
        };
        let mut builder = MessageBuilder::new(cx.response, max_size, message.id(), flags)
            .map_err(Error::Build)?;
        for question in message.questions() {
            builder
                .question(question.name, question.qtype, question.qclass)
                .map_err(Error::Build)?;
        }
        let sets = rrsets(&message)?;
        let set_of =
            |name, class, rtype| find_set(&sets, name, class, rtype).map(|index| &sets[index]);
        let mut signed_sets = 0;
        let mut attempted_sets = 0;
        // RFC 1035 §4.1.1: TC marks truncation of required message content.
        let mut required_tc = message.flags() & 0x0200 != 0;
        let mut additional_data_omitted = false;
        let mut additional_signature_omitted = false;
        // RFC 4035 §3.1.4: Referral signatures cover DS or NSEC, not delegation NS or glue.
        let dname_owner = message
            .answers()
            .find(|rr| rr.rtype == Type::DNAME)
            .map(|rr| rr.name);
        // RFC 6672 §5.3.1: A DNAME-synthesized CNAME is never signed.
        // RFC 4035 §3: Do not sign CNAME records synthesized from DNAME RRs.
        let signs_section = |section, rtype, owner| {
            // RFC 4035 §§2.2, 3.1.1: the CNAMEs before a Referral are signed in Answer.
            (!referral
                || section == Section::Answer
                || (section == Section::Authority && matches!(rtype, Type::DS | Type::NSEC)))
                // RFC 4035 §3.1.1: a CNAME chain before a denial is signed in Answer.
                && (!denial || section != Section::Additional)
                && !(section == Section::Answer
                    && rtype == Type::CNAME
                    && owner == question.name
                    && dname_owner.is_some_and(|dname| strict_subdomain(owner, dname)))
        };
        // RFC 9824 §3.1; RFC 4035 §3.1.3: the NSEC owned by `last` is the whole denial. Other NSEC
        // and NSEC3 records of that Zone can say the name is absent, so they are not sent with it.
        // RFC 4035 §5.3.4: a wildcard signature needs one of them; ours signs the expanded name.
        let replaced = |section, rr: &Record<'_>| {
            let Some(zone) = denial_zone else {
                return false;
            };
            let found = match (section, rr.data()) {
                (Section::Authority, Ok(Rdata::Rrsig { type_covered, .. })) => {
                    matches!(type_covered, Type::NSEC | Type::NSEC3) && last != Some(rr.name)
                }
                (Section::Authority, _) => {
                    matches!(rr.rtype, Type::NSEC | Type::NSEC3) && last != Some(rr.name)
                }
                (Section::Answer, Ok(Rdata::Rrsig { labels, .. })) => {
                    usize::from(labels) < rr.name.labels().count()
                }
                _ => false,
            };
            found && self.zone_for(rr.name) == Some(zone)
        };
        // RFC 4035 §2.4: the parent Zone signs DS, and the NSEC that denies it, as for a Referral.
        let zone_of = |section, rtype, owner: NameRef<'_>| {
            let at_cut = referral && section == Section::Authority;
            let denies_ds = question.qtype == Type::DS
                && section == Section::Authority
                && rtype == Type::NSEC
                && last == Some(owner);
            if rtype == Type::DS || at_cut {
                self.parent_zone(owner)
            } else if denies_ds {
                self.parent_zone(owner).or_else(|| self.zone_for(owner))
            } else {
                self.zone_for(owner)
            }
        };
        // RFC 4035 §3.1.1: Keep each Answer/Authority signature beside its covered RRset.
        for (section, records) in [
            (Section::Answer, message.answers()),
            (Section::Authority, message.authorities()),
            (Section::Additional, message.additionals()),
        ] {
            let records: Vec<_> = records.filter(|rr| !replaced(section, rr)).collect();
            if section == Section::Additional {
                // RFC 2181 §9: Emit each optional Additional RRset whole or omit it whole.
                for (i, rr) in records.iter().enumerate() {
                    if rr.rtype == Type::RRSIG
                        || records[..i].iter().any(|previous| same_rrset(previous, rr))
                    {
                        continue;
                    }
                    let group = records.iter().filter(|member| same_rrset(member, rr));
                    let signed = !self.keys.is_empty()
                        && !matches!(rr.rtype, Type::OPT | Type::TSIG)
                        && self.zone_for(rr.name).is_some()
                        && signs_section(section, rr.rtype, rr.name);
                    // RFC 2181 §5.2: Normalize signed RRsets only; preserve TTLs on unsigned records.
                    let ttl = if signed {
                        set_of(rr.name, rr.class, rr.rtype).map_or(rr.ttl, |set| set.ttl)
                    } else {
                        rr.ttl
                    };
                    let added = builder.try_optional(|builder| {
                        for member in group {
                            let data = member.data().map_err(|_| Error::InvalidQuery)?;
                            let member_ttl = if signed { ttl } else { member.ttl };
                            if !builder
                                .record_with(
                                    section,
                                    member.name,
                                    member.rtype,
                                    member.class,
                                    member_ttl,
                                    |writer| data.write(writer),
                                )
                                .map_err(Error::Build)?
                            {
                                return Ok(None);
                            }
                        }
                        Ok(Some(()))
                    })?;
                    if added.is_none() {
                        additional_data_omitted = true;
                        break;
                    }
                }
                if additional_data_omitted {
                    continue;
                }
                // RFC 4035 §3.1.1: Existing Additional RRSIGs are optional when space runs out.
                for (i, rr) in records.iter().enumerate() {
                    if rr.rtype != Type::RRSIG
                        || records[..i]
                            .iter()
                            .any(|previous| same_covered_signatures(previous, rr))
                    {
                        continue;
                    }
                    let group = records
                        .iter()
                        .filter(|member| same_covered_signatures(member, rr));
                    let added = builder.try_optional(|builder| {
                        for member in group {
                            let data = member.data().map_err(|_| Error::InvalidQuery)?;
                            let Rdata::Rrsig { type_covered, .. } = data else {
                                continue;
                            };
                            let signed = !self.keys.is_empty()
                                && self.zone_for(member.name).is_some()
                                && signs_section(section, type_covered, member.name)
                                && records.iter().any(|other| {
                                    other.name == member.name
                                        && other.class == member.class
                                        && other.rtype == type_covered
                                });
                            let ttl = if signed {
                                set_of(member.name, member.class, type_covered)
                                    .map_or(member.ttl, |set| set.ttl)
                            } else {
                                member.ttl
                            };
                            if !builder
                                .record_with(
                                    section,
                                    member.name,
                                    member.rtype,
                                    member.class,
                                    ttl,
                                    |writer| data.write(writer),
                                )
                                .map_err(Error::Build)?
                            {
                                return Ok(None);
                            }
                        }
                        Ok(Some(()))
                    })?;
                    if added.is_none() {
                        additional_signature_omitted = true;
                        break;
                    }
                }
                if !additional_data_omitted && !additional_signature_omitted {
                    for (i, rr) in records.iter().enumerate() {
                        if matches!(rr.rtype, Type::RRSIG | Type::OPT | Type::TSIG)
                            || records[..i].iter().any(|previous| same_rrset(previous, rr))
                            || !signs_section(section, rr.rtype, rr.name)
                        {
                            continue;
                        }
                        let Some(zone) = zone_of(section, rr.rtype, rr.name) else {
                            continue;
                        };
                        let group: Vec<_> = records
                            .iter()
                            .copied()
                            .filter(|member| same_rrset(member, rr))
                            .collect();
                        let signed = builder.try_optional(|builder| {
                            let (signed, omitted) = self.sign_set(
                                builder,
                                section,
                                &group,
                                zone,
                                now,
                                set_of(rr.name, rr.class, rr.rtype).map_or(rr.ttl, |set| set.ttl),
                            )?;
                            Ok(if omitted { None } else { Some(signed) })
                        })?;
                        attempted_sets += 1;
                        let Some(signed) = signed else {
                            additional_signature_omitted = true;
                            break;
                        };
                        signed_sets += usize::from(signed);
                    }
                }
                continue;
            }
            // RFC 2181 §5: Group records once by owner, class, and type.
            let mut groups: Vec<Vec<Record<'_>>> = Vec::new();
            for rr in &records {
                match groups.iter_mut().find(|group| same_rrset(&group[0], rr)) {
                    Some(group) => group.push(*rr),
                    None => groups.push(vec![*rr]),
                }
            }
            for group in &groups {
                let rr = group[0];
                let mut rrset_complete = true;
                let normalized_ttl = (rr.rtype != Type::RRSIG)
                    .then(|| set_of(rr.name, rr.class, rr.rtype).map_or(rr.ttl, |set| set.ttl));
                for member in group {
                    let data = member.data().map_err(|_| Error::InvalidQuery)?;
                    let covered = match data {
                        Rdata::Rrsig { type_covered, .. } => type_covered,
                        _ => member.rtype,
                    };
                    // RFC 2181 §5.2: use one TTL for each RRset selected for signing.
                    let signed = !self.keys.is_empty()
                        && !matches!(covered, Type::RRSIG | Type::OPT | Type::TSIG)
                        && self.zone_for(member.name).is_some()
                        && signs_section(section, covered, member.name)
                        && (member.rtype != Type::RRSIG
                            || set_of(member.name, member.class, covered)
                                .is_some_and(|set| set.sections != 0));
                    // RFC 4035 §2.2: RRSIG TTLs with a common owner may differ across RRsets.
                    let ttl = match data {
                        _ if !signed => member.ttl,
                        Rdata::Rrsig { type_covered, .. } => {
                            set_of(member.name, member.class, type_covered)
                                .map_or(member.ttl, |set| set.ttl)
                        }
                        _ => normalized_ttl.unwrap_or(member.ttl),
                    };
                    let added = builder
                        .record_with(
                            section,
                            member.name,
                            member.rtype,
                            member.class,
                            ttl,
                            |writer| data.write(writer),
                        )
                        .map_err(Error::Build)?;
                    // RFC 2181 §5.1: Set TC when a required RRset cannot fit in full.
                    if !added {
                        required_tc = true;
                    }
                    rrset_complete &= added;
                }
                // RFC 4035 §2.2: RRSIG, OPT, and TSIG are not signed as zone data.
                if rrset_complete
                    && !matches!(rr.rtype, Type::RRSIG | Type::OPT | Type::TSIG)
                    && signs_section(section, rr.rtype, rr.name)
                    && let Some(zone) = zone_of(section, rr.rtype, rr.name)
                {
                    let (signed, omitted) = self.sign_set(
                        &mut builder,
                        section,
                        group,
                        zone,
                        now,
                        set_of(rr.name, rr.class, rr.rtype).map_or(rr.ttl, |set| set.ttl),
                    )?;
                    signed_sets += usize::from(signed);
                    required_tc |= omitted;
                    attempted_sets += 1;
                }
            }
            // RFC 4035 §3.1.3: Put denial proofs and their signatures in Authority, not Answer.
            // RFC 9824 §3.1: Place the synthetic NSEC in Authority and sign it.
            // RFC 4035 §3.1.4: the NS RRset precedes the NSEC RRset and its RRSIGs.
            if section == Section::Authority
                && let Some((lie, zone)) = &lie
            {
                let rr = lie.answers().next().ok_or(Error::InvalidQuery)?;
                let data = rr.data().map_err(|_| Error::InvalidQuery)?;
                let added = builder
                    .record_with(section, rr.name, rr.rtype, rr.class, rr.ttl, |writer| {
                        data.write(writer)
                    })
                    .map_err(Error::Build)?;
                required_tc |= !added;
                // RFC 4470 §3: Sign each generated NSEC with every DNSKEY algorithm.
                let (signed, omitted) =
                    self.sign_set(&mut builder, section, &[rr], zone, now, rr.ttl)?;
                required_tc |= omitted;
                signed_sets += usize::from(signed);
                attempted_sets += 1;
            }
        }
        let clear_additional_tc = !required_tc;
        let _ = builder.finish();
        if clear_additional_tc {
            // RFC 2181 §9: Omission of optional Additional data must not set TC.
            cx.response[2] &= !0x02;
        }
        if signed_sets > 0 {
            // RFC 4035 §3.1.6: Clear CD on a signed authoritative response.
            cx.response[3] &= !0x10;
        }
        if let Some(metrics) = metrics {
            metrics.miss(attempted_sets);
        }
        // CoreDNS plugin/dnssec: cache only RRsets that produced signatures.
        if signed_sets > 0 && cacheable {
            let mut cache = self.cache.lock().map_err(|_| Error::PluginPanic)?;
            cache.insert(
                &original[2..],
                CacheEntry {
                    wire: cx.response.clone(),
                    max_size: cx.max_response_size,
                    expires: now.saturating_add(6 * 86400),
                    inception: now.saturating_sub(3 * 3600) as u32,
                    sets: signed_sets,
                },
                self.capacity,
            );
            if let Some(metrics) = metrics {
                metrics.entries(cache.sets);
            }
        }
        Ok(())
    }

    fn sign_set(
        &self,
        builder: &mut MessageBuilder<'_>,
        section: Section,
        records: &[Record<'_>],
        zone: &Name,
        now: u64,
        ttl: u32,
    ) -> Result<(bool, bool), Error> {
        let first = records.first().ok_or(Error::InvalidQuery)?;
        // RFC 4034 §3.1.7: The Signer's Name identifies the zone of the covered RRset.
        let signer = NameRef::parse(zone.as_wire(), 0).map_err(|_| Error::InvalidQuery)?;
        // RFC 6840 §5.11: each DNSKEY algorithm signs every required RRset.
        let apex = signer;
        let apex_dnskey = first.rtype == Type::DNSKEY && first.name == apex;
        // RFC 6840 §5.11: Track KSK/ZSK roles per algorithm without query-path allocation.
        let mut roles_by_algorithm = [0u8; 16];
        // RFC 9904 §3: Store role bits for supported DNSSEC signing algorithms.
        for key in self.keys.iter().filter(|key| key.public.owner == *zone) {
            if let Some(roles) = roles_by_algorithm.get_mut(usize::from(key.public.algorithm)) {
                // RFC 4034 §2.1.1: SEP is a hint to signing software about intended key use.
                *roles |= match key.public.flags & 257 {
                    257 => 1,
                    256 => 2,
                    _ => 0,
                };
            }
        }
        let canonical: Vec<_> = records
            .iter()
            .map(|rr| {
                Ok(CanonicalRecord {
                    owner: rr.name,
                    class: rr.class,
                    data: rr.data().map_err(|_| Error::InvalidQuery)?,
                })
            })
            .collect::<Result<_, Error>>()?;
        // RFC 6781 §4.1.4.3: Same-algorithm KSK signs only apex DNSKEY; ZSK signs the rest.
        let keys = self
            .keys
            .iter()
            .zip(&self.public)
            .zip(&self.signers)
            // RFC 6781 §4.1.4: Keep at least one eligible signer per algorithm on every RRset.
            .filter(|((key, _), _)| {
                // RFC 4035 §2.1: A zone's private key must not sign another zone's data.
                // RFC 8080 §8: A zone's private key signs only data for that zone.
                if key.public.owner != *zone {
                    return false;
                }
                let roles = roles_by_algorithm
                    .get(usize::from(key.public.algorithm))
                    .copied()
                    .unwrap_or_default();
                // RFC 6781 §3.1: In split-key signing, KSKs sign only the apex DNSKEY RRset.
                // RFC 4034 §2.1.1: The SEP bit hints at the intended key use.
                roles != 3 || (key.public.flags & 257 == if apex_dnskey { 257 } else { 256 })
            });
        let mut signed = false;
        let mut signature_omitted = false;
        // RFC 3110 §2; RFC 5702 §2.2: 4096-bit RSA signatures fit 512 octets.
        let mut signature_bytes = [0u8; 512];
        // RFC 4470 §3: Sign generated NSEC RRsets with every DNSKEY algorithm in the zone.
        for ((key, public), prepared_signer) in keys {
            // RFC 9824 §3.3: Wildcard answers sign under QNAME; Labels is the QNAME label count.
            // RFC 4034 §3.1.3: a leading wildcard label is not counted in Labels.
            // RFC 9824 §3.3: Expanded wildcard answers use the QNAME label count in RRSIG.
            let labels = first.name.labels().count()
                - usize::from(first.name.labels().next() == Some(b"*".as_slice()));
            // RFC 4034 §3.1.8.1: The signature covers the RRSIG prefix and canonical RRset.
            let mut sig = Rdata::Rrsig {
                type_covered: first.rtype,
                algorithm: key.public.algorithm,
                // RFC 9824 §3.3: Wildcard-match signatures use the expanded QNAME label count.
                labels: labels as u8,
                // RFC 4034 §3.1.4: Original TTL is the covered RRset's TTL.
                original_ttl: ttl,
                // RFC 4034 §3.1.5: Set signature bounds in the 32-bit serial time space.
                expiration: now.wrapping_add(8 * 86400) as u32,
                inception: now.saturating_sub(3 * 3600) as u32,
                // RFC 4034 §3.1.6: The Key Tag identifies the validating DNSKEY.
                key_tag: key_tag(public).ok_or(Error::InvalidQuery)?,
                signer,
                signature: &[],
            };
            let data = signed_data(&sig, &canonical).map_err(|_| Error::InvalidQuery)?;
            // RFC 4034 §3.1.8.1: Sign canonical RRSIG data with the prepared zone key.
            let signature_len = prepared_signer
                .sign_into(&data, &mut signature_bytes)
                .map_err(|_| Error::InvalidQuery)?;
            if let Rdata::Rrsig {
                ref mut signature, ..
            } = sig
            {
                *signature = &signature_bytes[..signature_len];
            }
            // RFC 4034 §3: the RRSIG RR's TTL matches the covered RRset's TTL.
            let included = builder
                .record_with(
                    section,
                    first.name,
                    Type::RRSIG,
                    first.class,
                    ttl,
                    |writer| sig.write(writer),
                )
                .map_err(Error::Build)?;
            signed |= included;
            signature_omitted |= !included;
        }
        Ok((signed, signature_omitted))
    }
}

#[cfg(test)]
mod tests;
