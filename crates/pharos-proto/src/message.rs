use std::fmt;

use crate::{
    BuildError, Class, EdnsOptions, MessageBuilder, Name, NameError, NameRef, Opcode, Opt, Rcode,
    Section, Type,
};

const HEADER_LEN: usize = 12;

/// An invalid DNS Message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MessageError {
    /// A field or record extends beyond the Message.
    Truncated,
    /// A domain name is invalid.
    Name(NameError),
    /// Invalid OPT placement, owner, multiplicity or option data (FORMERR).
    InvalidOpt,
    /// Multiple TKEY records in one DNS Message.
    InvalidTkey,
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated DNS Message"),
            Self::Name(err) => write!(f, "invalid name: {err}"),
            Self::InvalidOpt => f.write_str("invalid EDNS OPT record"),
            Self::InvalidTkey => f.write_str("multiple TKEY records"),
        }
    }
}
impl std::error::Error for MessageError {}
impl From<NameError> for MessageError {
    fn from(value: NameError) -> Self {
        Self::Name(value)
    }
}

// RFC 1035 §2.3.2: Decode multi-octet numeric fields in most-significant-octet-first order.
fn read_u16(wire: &[u8], offset: usize) -> Result<u16, MessageError> {
    let bytes = wire
        .get(offset..offset + 2)
        .ok_or(MessageError::Truncated)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}
fn read_u32(wire: &[u8], offset: usize) -> Result<u32, MessageError> {
    let bytes = wire
        .get(offset..offset + 4)
        .ok_or(MessageError::Truncated)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

// RFC 2181 §8: A received TTL with its high bit set is treated as zero.
fn received_ttl(ttl: u32) -> u32 {
    if ttl & 0x8000_0000 != 0 { 0 } else { ttl }
}

/// A validated, allocation-free view of a DNS Message.
#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    wire: &'a [u8],
    starts: [usize; 4],
    counts: [u16; 4],
    flags: u16,
    udp_payload_limit: Option<u16>,
    question_type: Option<Type>,
    question_class: Option<Class>,
    question_name: [u8; 255],
    question_name_len: usize,
    ignore_notify_sections: bool,
    notify_tsig_count: u16,
    nonfinal_tsig: bool,
}

// RFC 1034 §3.7.1: queries select resource data by QTYPE and QCLASS.
/// A Question in a Message.
#[derive(Clone, Copy, Debug)]
pub struct Question<'a> {
    pub name: NameRef<'a>,
    pub qtype: Type,
    pub qclass: Class,
}

// RFC 1034 §3.6: an RR carries its owner, type, class, TTL, and type-dependent RDATA.
/// A resource record in a Message.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    pub name: NameRef<'a>,
    pub rtype: Type,
    pub class: Class,
    // RFC 1034 §3.6: TTL is an unsigned 32-bit count of seconds.
    // RFC 8767 §4: TTL is a 32-bit unsigned integer number of seconds.
    pub ttl: u32,
    pub rdata: &'a [u8],
    pub rdata_offset: usize,
    pub ttl_offset: usize,
    wire: &'a [u8],
}

impl<'a> Record<'a> {
    // RFC 4025 §1.3: IPSECKEY RDATA is independent of the RR class.
    /// Parses the record's RDATA without allocating.
    pub fn data(&self) -> Result<crate::Rdata<'a>, crate::RdataError> {
        crate::Rdata::parse_in_message(self.rtype, self.wire, self.rdata_offset, self.rdata.len())
    }

    /// Returns up to two compressible name fields; other RDATA is opaque.
    pub fn compressible_names(&self) -> Result<[Option<NameRef<'a>>; 2], crate::RdataError> {
        crate::rdata::compressible_names(self.rtype, self.wire, self.rdata_offset, self.rdata.len())
    }

    /// Formats a valid TSIG as a complete miekg/dns pseudo-section.
    pub fn display_tsig(&self) -> Result<impl fmt::Display + 'a, crate::RdataError> {
        let data = self.data()?;
        if !matches!(data, crate::Rdata::Tsig { .. }) {
            return Err(crate::RdataError);
        }
        let (name, ttl, class) = (self.name, self.ttl, self.class);
        struct TsigDisplay<'a>(NameRef<'a>, u32, Class, crate::Rdata<'a>);
        impl fmt::Display for TsigDisplay<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "\n;; TSIG PSEUDOSECTION:\n; {}\t{}\t{}\tTSIG\t {}",
                    self.0, self.1, self.2, self.3
                )
            }
        }
        Ok(TsigDisplay(name, ttl, class, data))
    }
}

fn question(wire: &[u8], offset: usize) -> Result<(Question<'_>, usize), MessageError> {
    // RFC 1035 §4.1.2: section iterators reuse the QNAME validated by Message::parse.
    let (name, offset) = NameRef::from_validated(wire, offset).ok_or(MessageError::Truncated)?;
    question_after_name(wire, name, offset)
}

fn question_with_budget<'a>(
    wire: &'a [u8],
    offset: usize,
    pointer_budget: &mut usize,
) -> Result<(Question<'a>, usize), MessageError> {
    // RFC 1035 §4.1.2: a question consists of QNAME, QTYPE, and QCLASS.
    let name = NameRef::parse_with_budget(wire, offset, pointer_budget)?;
    question_after_name(wire, name, offset + name.wire_len())
}

fn question_after_name<'a>(
    wire: &'a [u8],
    name: NameRef<'a>,
    offset: usize,
) -> Result<(Question<'a>, usize), MessageError> {
    // RFC 1034 §3.7.1: QTYPE and QCLASS are 16-bit query fields.
    // RFC 1035 §4.1.2: read the fixed Question fields after its bounded QNAME.
    let result = Question {
        name,
        // RFC 1035 §3.2.3: The Question type field carries QTYPE.
        qtype: Type(read_u16(wire, offset)?),
        // RFC 1035 §3.2.5: QCLASS includes every CLASS value and wildcard code 255.
        qclass: Class(read_u16(wire, offset + 2)?),
    };
    Ok((result, offset + 4))
}
// RFC 6698 §2: record class and TTL are parsed with no TLSA-specific restriction.
fn record(wire: &[u8], offset: usize) -> Result<(Record<'_>, usize), MessageError> {
    // RFC 1035 §4.1.3: section iterators reuse the NAME validated by Message::parse.
    let (name, offset) = NameRef::from_validated(wire, offset).ok_or(MessageError::Truncated)?;
    record_after_name(wire, name, offset)
}

fn record_with_budget<'a>(
    wire: &'a [u8],
    offset: usize,
    pointer_budget: &mut usize,
) -> Result<(Record<'a>, usize), MessageError> {
    // RFC 6895 §3: each RR has NAME, TYPE, CLASS, TTL, RDLENGTH, and variable RDATA.
    // RFC 1035 §4.1.3: RDLENGTH bounds the RDATA following the fixed RR fields.
    let name = NameRef::parse_with_budget(wire, offset, pointer_budget)?;
    record_after_name(wire, name, offset + name.wire_len())
}

fn record_after_name<'a>(
    wire: &'a [u8],
    name: NameRef<'a>,
    offset: usize,
) -> Result<(Record<'a>, usize), MessageError> {
    // RFC 6895 §3: decode fixed RR fields and bounded RDATA after its validated NAME.
    let rtype = Type(read_u16(wire, offset)?);
    // RFC 8162 §2: the record class is read per record, so SMIMEA is class independent.
    let class = Class(read_u16(wire, offset + 2)?);
    // RFC 2181 §8: Treat TTL values with the high bit set as zero on receipt.
    // RFC 2181 §7.2: Do not assume an SOA TTL arrives as zero.
    let raw_ttl = read_u32(wire, offset + 4)?;
    let ttl = if rtype == Type::OPT {
        raw_ttl
    } else {
        received_ttl(raw_ttl)
    };
    let len = usize::from(read_u16(wire, offset + 8)?);
    let rdata_offset = offset + 10;
    // RFC 6895 §3: RDATA is variable-length and its format depends on TYPE and sometimes CLASS.
    let rdata = wire
        .get(rdata_offset..rdata_offset + len)
        .ok_or(MessageError::Truncated)?;
    Ok((
        Record {
            name,
            rtype,
            class,
            ttl,
            rdata,
            rdata_offset,
            ttl_offset: offset + 4,
            wire,
        },
        rdata_offset + len,
    ))
}

impl<'a> Message<'a> {
    /// Copy this Message with its first Question replaced by an IN Question.
    pub fn with_question(&self, name: &Name, qtype: Type) -> Result<Vec<u8>, BuildError> {
        let mut wire = Vec::with_capacity(self.wire.len() + name.as_wire().len());
        let name = NameRef::parse(name.as_wire(), 0).expect("validated name");
        self.with_question_into(name, qtype, &mut wire)?;
        Ok(wire)
    }

    /// Like `with_question`, but writes into a caller-provided buffer so it can be reused.
    pub fn with_question_into(
        &self,
        name: NameRef<'_>,
        qtype: Type,
        wire: &mut Vec<u8>,
    ) -> Result<(), BuildError> {
        let mut builder =
            MessageBuilder::new(wire, usize::from(u16::MAX), self.id(), self.flags())?;
        let mut questions = self.questions();
        questions.next().ok_or(BuildError::InvalidRdata)?;
        // RFC 4343 §4.1: preserve the caller-supplied question name's case when rebuilding.
        // RFC 1035 §4.1.2: encode the requested QNAME, QTYPE, and QCLASS in the Question.
        if !builder.question(name, qtype, Class::IN)? {
            return Err(BuildError::SizeLimit);
        }
        for question in questions {
            if !builder.question(question.name, question.qtype, question.qclass)? {
                return Err(BuildError::SizeLimit);
            }
        }
        // RFC 6891 §6.1.2: retain the OPT pseudo-RR fields and options in the copied Query.
        for (section, records) in [
            (Section::Answer, self.answers()),
            (Section::Authority, self.authorities()),
            (Section::Additional, self.additionals()),
        ] {
            for record in records {
                // RFC 3597 §3: Preserve known RDATA except for permitted compression changes.
                let data = record.data().map_err(|_| BuildError::InvalidRdata)?;
                if !builder.record_with(
                    section,
                    record.name,
                    record.rtype,
                    record.class,
                    record.ttl,
                    |writer| data.write(writer),
                )? {
                    return Err(BuildError::SizeLimit);
                }
            }
        }
        let _ = builder.finish();
        Ok(())
    }

    /// Return the original Message bytes without copying; view changes are not applied.
    #[must_use]
    pub const fn as_wire(&self) -> &'a [u8] {
        self.wire
    }

    /// Return a NOTIFY request view that hides ordinary Authority and Additional records.
    // RFC 1996 §3.9 ignores those sections; RFC 8945 §5.2 still processes request TSIG.
    #[must_use]
    pub fn ignore_notify_sections(mut self) -> Self {
        if self.opcode() == Opcode::NOTIFY && self.flags & 0x8000 == 0 {
            self.ignore_notify_sections = true;
        }
        self
    }

    // RFC 1034 §3.7: A Message is a header plus Question, Answer, Authority, Additional.
    // RFC 1035 §4.1: Header is followed by Question, Answer, Authority, and Additional sections.
    /// Validates sections and names; malformed NOTIFY ancillary sections are ignored.
    /// Bytes after the declared sections are ignored, as in CoreDNS.
    pub fn parse(wire: &'a [u8]) -> Result<Self, MessageError> {
        let mut pointer_budget = NameRef::MAX_MESSAGE_POINTER_HOPS;
        Self::parse_with_pointer_budget(wire, &mut pointer_budget)
    }

    /// Parse while consuming a caller-shared compression-pointer budget.
    pub fn parse_with_pointer_budget(
        wire: &'a [u8],
        pointer_budget: &mut usize,
    ) -> Result<Self, MessageError> {
        // RFC 1035 §4.1.4: share pointer work across every name in the Message.
        if wire.len() < HEADER_LEN {
            return Err(MessageError::Truncated);
        }
        // RFC 1035 §4.1.1: the four header counts describe the following sections.
        let mut counts = [
            read_u16(wire, 4)?,
            read_u16(wire, 6)?,
            read_u16(wire, 8)?,
            read_u16(wire, 10)?,
        ];
        // RFC 1034 §3.7: OPCODE is a four-bit field that separates DNS message operations.
        let opcode = Opcode(((u16::from_be_bytes([wire[2], wire[3]]) >> 11) & 15) as u8);
        // RFC 1996 §3.9 applies to requests; NOTIFY Responses parse their sections normally.
        let notify = opcode == Opcode::NOTIFY && wire[2] & 0x80 == 0;
        let mut starts = [0; 4];
        let mut offset = HEADER_LEN;
        let mut has_opt = false;
        let mut has_tkey = false;
        let mut has_sig0 = false;
        let mut notify_tsig_count = 0;
        let mut nonfinal_tsig = false;
        'sections: for section in 0..4 {
            starts[section] = offset;
            let wire_count = counts[section];
            for record_index in 0..wire_count {
                offset = if section == 0 {
                    question_with_budget(wire, offset, pointer_budget)?.1
                } else {
                    let (rr, next) = match record_with_budget(wire, offset, pointer_budget) {
                        Ok(record) => record,
                        Err(_) if notify && section >= 2 => {
                            // RFC 1996 §3.9: malformed ignored sections cannot reject NOTIFY.
                            counts[section] = 0;
                            if section == 2 {
                                counts[3] = 0;
                            }
                            notify_tsig_count = 0;
                            break 'sections;
                        }
                        Err(error) => return Err(error),
                    };
                    // RFC 6891 §6.1.1: TSIG must be the final Additional RR when present.
                    if section == 3 && rr.rtype == Type::TSIG && record_index + 1 != wire_count {
                        // RFC 8945 §5.2: retain placement status so Listener admission can FORMERR.
                        nonfinal_tsig = true;
                    }
                    // RFC 2931 §3.1: SIG(0) uses SIG with the Type Covered field set to zero.
                    let sig0 =
                        section == 3 && rr.rtype == Type::SIG && rr.rdata.starts_with(&[0, 0]);
                    // RFC 8945 §5.2: retain TSIG count for the authenticated NOTIFY view.
                    if notify && section == 3 && rr.rtype == Type::TSIG {
                        notify_tsig_count += 1;
                    }
                    // RFC 6891 §6.1.1 and RFC 2931 §3.1: SIG(0) is the final Additional RR.
                    if section == 3 && has_sig0 && !notify {
                        return Err(MessageError::InvalidOpt);
                    }
                    // RFC 6891 §6.1.1: OPT appears at most once in the additional section.
                    // RFC 6891 §6.1.2: the OPT owner is the root and its RDATA holds options.
                    // RFC 2930 §3; RFC 1996 §3.9: ignore TKEYs in NOTIFY's ignored sections.
                    if rr.rtype == Type::TKEY && !(notify && section >= 2) {
                        if has_tkey {
                            return Err(MessageError::InvalidTkey);
                        }
                        has_tkey = true;
                    }
                    // RFC 1996 §3.9: Ignore OPT records in the ignored Authority section.
                    // RFC 6891 §6.1.4: Ignore reserved OPT flag bits when validating received OPT.
                    if rr.rtype == Type::OPT && !(notify && section == 2) {
                        if section != 3
                            || has_opt
                            || rr.name.labels().next().is_some()
                            // RFC 7871 §6: A malformed ECS option invalidates the OPT (FORMERR).
                            || EdnsOptions::parse(rr.rdata).is_err()
                        {
                            if notify && section == 3 {
                                // RFC 1996 §3.9: ignore malformed Additional data on NOTIFY.
                                counts[3] = 0;
                                notify_tsig_count = 0;
                                break 'sections;
                            }
                            return Err(MessageError::InvalidOpt);
                        }
                        has_opt = true;
                    }
                    if sig0 {
                        has_sig0 = true;
                    }
                    next
                };
            }
        }
        Ok(Self {
            wire,
            starts,
            counts,
            flags: u16::from_be_bytes([wire[2], wire[3]]),
            udp_payload_limit: None,
            question_type: None,
            question_class: None,
            question_name: [0; 255],
            question_name_len: 0,
            ignore_notify_sections: false,
            notify_tsig_count,
            nonfinal_tsig,
        })
    }
    // RFC 1035 §4.1.1: ID is the 16-bit transaction identifier copied into the response.
    #[must_use]
    pub fn id(&self) -> u16 {
        u16::from_be_bytes([self.wire[0], self.wire[1]])
    }
    // RFC 1035 §4.1.1: Header flags carry QR, OPCODE, AA, TC, RD, RA, Z, and RCODE.
    #[must_use]
    pub fn flags(&self) -> u16 {
        self.flags
    }
    /// Return a view with modified header flags; `copy_wire` applies the change.
    #[must_use]
    pub fn with_flags(mut self, flags: u16) -> Self {
        self.flags = flags;
        self
    }
    // RFC 6840 §5.7: Set AD in a query to signal interest in the response AD bit.
    /// Returns a view with AD set. `as_wire` still returns the original bytes;
    /// a sender must apply `flags()` when transmitting the modified view.
    #[must_use]
    pub fn with_ad(mut self) -> Self {
        self.flags |= 0x20;
        self
    }
    /// Return a view limiting the advertised UDP payload size without copying.
    #[must_use]
    pub fn with_udp_payload_limit(mut self, limit: u16) -> Self {
        self.udp_payload_limit = Some(self.udp_payload_limit.map_or(limit, |old| old.min(limit)));
        self
    }

    /// Override the first Question's type in this view and wire copies.
    #[must_use]
    pub fn with_question_type(mut self, value: Type) -> Self {
        self.question_type = Some(value);
        self
    }

    /// Override the first Question's class in this view and wire copies.
    #[must_use]
    pub fn with_question_class(mut self, value: Class) -> Self {
        self.question_class = Some(value);
        self
    }

    /// Override the first Question's name using an uncompressed copy.
    #[must_use]
    pub fn with_question_name(mut self, name: NameRef<'_>) -> Self {
        let mut len = 0;
        for label in name.labels() {
            self.question_name[len] = label.len() as u8;
            len += 1;
            self.question_name[len..len + label.len()].copy_from_slice(label);
            len += label.len();
        }
        self.question_name[len] = 0;
        self.question_name_len = len + 1;
        self
    }

    /// Apply view changes to a copy of the original wire Message.
    pub fn copy_wire(&self, output: &mut Vec<u8>) {
        if self.copy_wire_checked(output).is_err() {
            output.clear();
        }
    }

    /// Copy view changes, rebuilding records when the Question changes.
    pub fn copy_wire_checked(&self, output: &mut Vec<u8>) -> Result<(), BuildError> {
        if self.question_type.is_some()
            || self.question_class.is_some()
            || self.question_name_len != 0
        {
            // RFC 1035 §4.1.4: rebuild names so pointers cannot refer to modified Question fields.
            let mut builder =
                MessageBuilder::new(output, usize::from(u16::MAX), self.id(), self.flags())?;
            for question in self.questions() {
                if !builder.question(question.name, question.qtype, question.qclass)? {
                    return Err(BuildError::SizeLimit);
                }
            }
            for (section, records) in [
                (Section::Answer, self.answers()),
                (Section::Authority, self.authorities()),
                (Section::Additional, self.additionals()),
            ] {
                for rr in records {
                    let data = rr.data().map_err(|_| BuildError::InvalidRdata)?;
                    if !builder.record_with(
                        section,
                        rr.name,
                        rr.rtype,
                        rr.class,
                        rr.ttl,
                        |writer| data.write(writer),
                    )? {
                        return Err(BuildError::SizeLimit);
                    }
                }
            }
            let _ = builder.finish();
            return Ok(());
        }
        output.clear();
        output.extend_from_slice(self.wire);
        output[2..4].copy_from_slice(&self.flags.to_be_bytes());
        output[10..12].copy_from_slice(&self.counts[3].to_be_bytes());
        if let Some(limit) = self.udp_payload_limit
            && let Some(rr) = self.additionals().find(|rr| rr.rtype == Type::OPT)
        {
            // RFC 6891 §6.1.2: the OPT CLASS is the advertised UDP payload size.
            output[rr.ttl_offset - 2..rr.ttl_offset]
                .copy_from_slice(&rr.class.0.min(limit).to_be_bytes());
        }
        Ok(())
    }

    /// Whether the view differs from the original wire Message.
    #[must_use]
    pub fn wire_changed(&self) -> bool {
        self.flags != u16::from_be_bytes([self.wire[2], self.wire[3]])
            || self.counts[3] != u16::from_be_bytes([self.wire[10], self.wire[11]])
            || self.question_name_len != 0
            || (self.counts[0] > 0
                && question(self.wire, self.starts[0]).is_ok_and(|(question, _)| {
                    self.question_type
                        .is_some_and(|value| value != question.qtype)
                        || self
                            .question_class
                            .is_some_and(|value| value != question.qclass)
                }))
            || self.udp_payload_limit.is_some_and(|limit| {
                self.additionals()
                    .find(|rr| rr.rtype == Type::OPT)
                    .is_some_and(|rr| {
                        u16::from_be_bytes([
                            self.wire[rr.ttl_offset - 2],
                            self.wire[rr.ttl_offset - 1],
                        ]) > limit
                    })
            })
    }
    /// Whether setting AD in the wire header preserves encoded names.
    /// Non-OPT RDATA with possible compression pointers is conservatively rejected.
    #[must_use]
    pub fn can_set_ad_in_wire(&self) -> bool {
        if self.wire[3] & 0x20 != 0 {
            return true;
        }
        self.can_change_flags_in_wire()
    }

    /// Whether changing header flags preserves encoded names and opaque RDATA.
    #[must_use]
    pub fn can_change_flags_in_wire(&self) -> bool {
        // RFC 1035 §4.1.4: compression pointers can refer to earlier header bytes.
        let mut offset = self.starts[0];
        for _ in 0..self.counts[0] {
            if name_references_header(self.wire, offset) {
                return false;
            }
            // RFC 1035 §4.1.2: advance over the original wire Question, not its rewritten view.
            let Ok((_, next)) = question(self.wire, offset) else {
                return false;
            };
            offset = next;
        }
        for record in self
            .answers()
            .chain(self.authorities())
            .chain(self.additionals())
        {
            let name_offset = record.ttl_offset - 4 - record.name.wire_len();
            if name_references_header(self.wire, name_offset)
                || (record.rtype != Type::OPT
                    && record.rdata.windows(2).any(|pair| pair[0] & 0xc0 == 0xc0))
            {
                return false;
            }
        }
        true
    }
    // RFC 6895 §2: the header QR bit identifies a query or response.
    #[must_use]
    pub fn qr(&self) -> bool {
        self.flags() & 0x8000 != 0
    }
    #[must_use]
    pub fn opcode(&self) -> Opcode {
        Opcode(((self.flags() >> 11) & 15) as u8)
    }
    #[must_use]
    pub fn aa(&self) -> bool {
        self.flags() & 0x0400 != 0
    }
    #[must_use]
    pub fn tc(&self) -> bool {
        self.flags() & 0x0200 != 0
    }
    #[must_use]
    pub fn rd(&self) -> bool {
        self.flags() & 0x0100 != 0
    }
    #[must_use]
    pub fn ra(&self) -> bool {
        self.flags() & 0x0080 != 0
    }
    #[must_use]
    pub fn z(&self) -> bool {
        self.flags() & 0x0040 != 0
    }
    // RFC 4033 §3: Expose the DNSSEC Authenticated Data (AD) bit.
    #[must_use]
    pub fn ad(&self) -> bool {
        self.flags() & 0x0020 != 0
    }
    // RFC 4033 §3: Expose the DNSSEC Checking Disabled (CD) bit.
    #[must_use]
    pub fn cd(&self) -> bool {
        self.flags() & 0x0010 != 0
    }
    // RFC 8914 §6: EDE is diagnostic and never changes RCODE processing.
    // RFC 6891 §6.1.3: OPT EXTENDED-RCODE supplies the upper eight RCODE bits.
    #[must_use]
    pub fn rcode(&self) -> Rcode {
        Rcode::from_parts(
            (self.flags() & 15) as u8,
            self.opt().map_or(0, |opt| opt.extended_rcode()),
        )
    }
    // RFC 4035 §3: Parse EDNS OPT records for DNSSEC-aware queries.
    /// Returns the validated OPT from the Additional section, if present.
    #[must_use]
    pub fn opt(&self) -> Option<Opt<'a>> {
        // RFC 6891 §6.1.1: keep EDNS control visible on NOTIFY views that hide ordinary Additionals.
        self.raw_records(3)
            .find(|rr| rr.rtype == Type::OPT)
            .map(Opt::from_record)
    }
    /// Whether any TSIG record is not the final Additional RR.
    #[must_use]
    pub const fn has_nonfinal_tsig(&self) -> bool {
        self.nonfinal_tsig
    }
    #[must_use]
    pub const fn question_count(&self) -> u16 {
        self.counts[0]
    }
    #[must_use]
    pub const fn answer_count(&self) -> u16 {
        self.counts[1]
    }
    #[must_use]
    pub const fn authority_count(&self) -> u16 {
        // RFC 1996 §3.9: hide the Authority section on a NOTIFY request view.
        if self.ignore_notify_sections {
            0
        } else {
            self.counts[2]
        }
    }
    #[must_use]
    pub const fn additional_count(&self) -> u16 {
        // RFC 1996 §3.9 and RFC 8945 §5.2: hide data but retain TSIG for authentication.
        if self.ignore_notify_sections {
            self.notify_tsig_count
        } else {
            self.counts[3]
        }
    }

    /// Return a view with its final TSIG removed, retaining the borrowed wire bytes.
    pub fn without_final_tsig(mut self) -> Option<Self> {
        let last = self.raw_records(3).last()?;
        if last.rtype != Type::TSIG {
            return None;
        }
        // RFC 8945 §4.3.2: the Message excludes the last TSIG and decrements ARCOUNT.
        self.wire = &self.wire[..last.name.offset()];
        self.counts[3] -= 1;
        if self.ignore_notify_sections {
            self.notify_tsig_count -= 1;
        }
        Some(self)
    }
    #[must_use]
    pub fn questions(&self) -> Questions<'_> {
        Questions {
            wire: self.wire,
            offset: self.starts[0],
            remaining: self.counts[0],
            question_type: self.question_type,
            question_class: self.question_class,
            question_name: (self.question_name_len != 0).then(|| {
                NameRef::parse(&self.question_name[..self.question_name_len], 0)
                    .expect("validated Question name")
            }),
        }
    }
    #[must_use]
    pub fn answers(&self) -> Records<'a> {
        self.records(1)
    }
    #[must_use]
    pub fn authorities(&self) -> Records<'a> {
        self.records(2)
    }
    #[must_use]
    pub fn additionals(&self) -> Records<'a> {
        self.records(3)
    }
    fn records(&self, section: usize) -> Records<'a> {
        // RFC 1996 §3.9: hide both sections; RFC 8945 §5.2 retains TSIG for authentication.
        let remaining = if self.ignore_notify_sections && section >= 2 {
            if section == 3 {
                self.counts[section]
            } else {
                0
            }
        } else {
            self.counts[section]
        };
        Records {
            wire: self.wire,
            offset: self.starts[section],
            remaining,
            tsig_only: self.ignore_notify_sections && section == 3,
            udp_payload_limit: self.udp_payload_limit,
        }
    }
    fn raw_records(&self, section: usize) -> Records<'a> {
        // RFC 8945 §5.2: TSIG processing needs the original Additional sequence.
        Records {
            wire: self.wire,
            offset: self.starts[section],
            remaining: self.counts[section],
            tsig_only: false,
            udp_payload_limit: self.udp_payload_limit,
        }
    }
}

fn name_references_header(wire: &[u8], mut offset: usize) -> bool {
    for _ in 0..=255 {
        // RFC 1035 §4.1.4: an incomplete name cannot safely exclude a header pointer.
        let Some(&octet) = wire.get(offset) else {
            return true;
        };
        match octet {
            0 => return false,
            length @ 1..=63 => offset += 1 + usize::from(length),
            pointer => {
                // RFC 1035 §4.1.4: a compression pointer requires two octets.
                let Some(&low) = wire.get(offset + 1) else {
                    return true;
                };
                let target = (usize::from(pointer & 0x3f) << 8) | usize::from(low);
                if target < HEADER_LEN {
                    return true;
                }
                offset = target;
            }
        }
    }
    true
}

/// Questions of a validated Message.
pub struct Questions<'a> {
    wire: &'a [u8],
    offset: usize,
    remaining: u16,
    question_type: Option<Type>,
    question_class: Option<Class>,
    question_name: Option<NameRef<'a>>,
}
impl<'a> Iterator for Questions<'a> {
    type Item = Question<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let (mut item, next) = question(self.wire, self.offset).ok()?;
        if let Some(value) = self.question_name.take() {
            item.name = value;
        }
        if let Some(value) = self.question_type.take() {
            item.qtype = value;
        }
        if let Some(value) = self.question_class.take() {
            item.qclass = value;
        }
        self.remaining -= 1;
        self.offset = next;
        Some(item)
    }
}
/// Records of one validated Message section.
pub struct Records<'a> {
    wire: &'a [u8],
    offset: usize,
    remaining: u16,
    tsig_only: bool,
    udp_payload_limit: Option<u16>,
}
impl<'a> Iterator for Records<'a> {
    type Item = Record<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        // RFC 1996 §3.9 ignores ancillary RRs; RFC 8945 §5.2 still processes TSIG.
        while self.remaining != 0 {
            let (mut item, next) = record(self.wire, self.offset).ok()?;
            self.remaining -= 1;
            self.offset = next;
            if self.tsig_only && item.rtype != Type::TSIG {
                continue;
            }
            if item.rtype == Type::OPT
                && let Some(limit) = self.udp_payload_limit
            {
                item.class.0 = item.class.0.min(limit);
            }
            return Some(item);
        }
        None
    }
}

/// An in-place editor for a validated DNS Message.
pub struct MessageMut<'a> {
    wire: &'a mut [u8],
    starts: [usize; 4],
    counts: [u16; 4],
}
impl<'a> MessageMut<'a> {
    /// Validates the Message before allowing any mutation.
    pub fn parse(wire: &'a mut [u8]) -> Result<Self, MessageError> {
        let parsed = Message::parse(wire)?;
        let starts = parsed.starts;
        let counts = parsed.counts;
        Ok(Self {
            wire,
            starts,
            counts,
        })
    }
    pub fn set_id(&mut self, id: u16) {
        // RFC 1035 §4.1.1: The 16-bit ID identifies a DNS transaction.
        self.wire[0..2].copy_from_slice(&id.to_be_bytes());
    }
    pub fn set_flags(&mut self, flags: u16) {
        // RFC 1035 §4.1.1: Header flags occupy a 16-bit field.
        self.wire[2..4].copy_from_slice(&flags.to_be_bytes());
    }
    // RFC 1035 §4.1.3: TTL is the resource record cache lifetime in seconds.
    /// Rewrites record TTLs, leaving OPT's non-TTL field intact.
    pub fn rewrite_ttls(&mut self, mut rewrite: impl FnMut(u32) -> u32) {
        for section in 1..4 {
            let mut offset = self.starts[section];
            for _ in 0..self.counts[section] {
                // The already-validated local encoding stays intact even if a
                // pointer happens to refer to a TTL changed earlier in the pass.
                loop {
                    let length = self.wire[offset];
                    offset += 1;
                    match length {
                        0 => break,
                        1..=63 => offset += usize::from(length),
                        _ => {
                            offset += 1;
                            break;
                        }
                    }
                }
                let is_opt = read_u16(self.wire, offset).expect("validated Message") == 41;
                let ttl_offset = offset + 4;
                let ttl = read_u32(self.wire, ttl_offset).expect("validated Message");
                let len = usize::from(read_u16(self.wire, offset + 8).expect("validated Message"));
                offset += 10 + len;
                // RFC 6891 §6.1.3: OPT uses the TTL field for extended RCODE, version, and flags.
                if !is_opt {
                    self.wire[ttl_offset..ttl_offset + 4]
                        .copy_from_slice(&rewrite(received_ttl(ttl)).to_be_bytes());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::name_references_header;

    #[test]
    fn incomplete_names_are_unsafe_for_header_changes() {
        // RFC 1035 §4.1.4: truncated names and pointers cannot be classified as safe.
        assert!(name_references_header(&[], 0));
        assert!(name_references_header(&[0xc0], 0));
        assert!(name_references_header(&[1, b'a'], 0));
    }
}
