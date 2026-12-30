use std::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

use crate::{BuildError, EdnsOption, EdnsOptions, Message, MessageBuilder, Opcode, Rcode, Record};

static REGISTERED_OPTIONS: [AtomicU64; 1024] = [const { AtomicU64::new(0) }; 1024];

/// Register an EDNS option for copying from Queries to Responses across Server Blocks.
pub fn register_edns_option(code: u16) {
    let code = usize::from(code);
    REGISTERED_OPTIONS[code / 64].fetch_or(1_u64 << (code % 64), Ordering::Release);
}

/// Whether an EDNS option has been registered by a configured Plugin.
#[must_use]
pub fn edns_option_registered(code: u16) -> bool {
    let code = usize::from(code);
    REGISTERED_OPTIONS[code / 64].load(Ordering::Acquire) & (1_u64 << (code % 64)) != 0
}

impl Message<'_> {
    /// Builds CoreDNS's BADVERS Response for a Query with a nonzero EDNS version.
    /// A Query without OPT or with version zero leaves `wire` unchanged.
    pub fn badvers_response<'a>(
        &self,
        wire: &'a mut Vec<u8>,
    ) -> Result<Option<&'a mut Vec<u8>>, BuildError> {
        // RFC 6891 §6.1.3: unsupported EDNS versions require a BADVERS response.
        if !self.opt().is_some_and(Opt::bad_version) {
            return Ok(None);
        }
        let flags = 0x8000
            | (self.flags() & 0x7800)
            | if self.opcode() == Opcode::QUERY {
                self.flags() & 0x0110
            } else {
                0
            };
        let mut builder = MessageBuilder::new(wire, usize::from(u16::MAX), self.id(), flags)?;
        let opt = Opt::badvers();
        let response = opt.response(None, &[], Rcode::BADVERS);
        builder.reserve_response_opt(&response)?;
        if let Some(question) = self.questions().next()
            && !builder.question(question.name, question.qtype, question.qclass)?
        {
            return Err(BuildError::SizeLimit);
        }
        builder.finish_with_response_opt(&response).map(Some)
    }
}

/// A borrowed EDNS OPT record. The options have already been validated.
#[derive(Clone, Copy, Debug)]
pub struct Opt<'a> {
    size: u16,
    ttl: u32,
    options: EdnsOptions<'a>,
}

impl<'a> Opt<'a> {
    /// Largest UDP payload advertised in Responses by Pharos.
    // RFC 3226 §3: DNSSEC-aware servers SHOULD advertise at least 4000 octets.
    // RFC 4035 §3: Support DNSSEC messages up to 4000 octets.
    pub const RESPONSE_UDP_PAYLOAD_SIZE: u16 = 4096;

    /// CoreDNS's initial BADVERS OPT, advertising the server's supported payload size.
    #[must_use]
    pub fn badvers() -> Opt<'static> {
        Opt::new(
            Self::RESPONSE_UDP_PAYLOAD_SIZE,
            1,
            0,
            0,
            EdnsOptions::parse(&[]).expect("empty options"),
        )
    }

    /// Creates an OPT from its wire fields and validated option data.
    #[must_use]
    pub const fn new(
        size: u16,
        extended_rcode: u8,
        version: u8,
        flags: u16,
        options: EdnsOptions<'a>,
    ) -> Self {
        // RFC 6891 §6.1.3: OPT's TTL field carries extended RCODE, version, and flags.
        Self {
            size,
            ttl: ((extended_rcode as u32) << 24) | ((version as u32) << 16) | flags as u32,
            options,
        }
    }

    pub(crate) fn from_record(record: Record<'a>) -> Self {
        Self {
            size: record.class.0,
            ttl: record.ttl,
            options: EdnsOptions::parse(record.rdata).expect("validated OPT"),
        }
    }

    #[must_use]
    pub const fn udp_payload_size(self) -> u16 {
        self.size
    }
    /// The normalized UDP size available for this request's Response.
    // RFC 6891 §§6.2.3–6.2.5: cap the requester size at responder capacity and a 512-octet minimum.
    #[must_use]
    pub fn response_udp_payload_size(self) -> u16 {
        normalized_udp_size(
            self.udp_payload_size().min(Self::RESPONSE_UDP_PAYLOAD_SIZE),
            false,
        )
    }
    #[must_use]
    pub const fn extended_rcode(self) -> u8 {
        (self.ttl >> 24) as u8
    }
    #[must_use]
    pub const fn version(self) -> u8 {
        (self.ttl >> 16) as u8
    }
    #[must_use]
    pub const fn flags(self) -> u16 {
        self.ttl as u16
    }
    /// The 14 reserved EDNS flag bits, excluding DO and CO.
    #[must_use]
    pub const fn z(self) -> u16 {
        self.flags() & 0x3fff
    }
    // RFC 6891 §6.1.4: DO is the top bit of the 16-bit OPT flags.
    // RFC 3225 §3: DO is the most significant bit of the OPT flags field.
    #[must_use]
    pub const fn dnssec_ok(self) -> bool {
        self.flags() & 0x8000 != 0
    }
    #[must_use]
    pub const fn options(self) -> EdnsOptions<'a> {
        self.options
    }
    /// Whether CoreDNS returns BADVERS before invoking the Plugin Chain.
    #[must_use]
    pub const fn bad_version(self) -> bool {
        self.version() != 0
    }

    /// Encodes an OPT record into the caller's buffer.
    pub fn encode(self, output: &mut Vec<u8>) -> Result<(), BuildError> {
        let len =
            u16::try_from(self.options.as_bytes().len()).map_err(|_| BuildError::RdataTooLong)?;
        // RFC 6891 §6.1.2: OPT uses root NAME, TYPE 41, payload size, TTL fields, and options.
        output.extend_from_slice(&[0, 0, 41]);
        output.extend_from_slice(&self.size.to_be_bytes());
        output.extend_from_slice(&self.ttl.to_be_bytes());
        output.extend_from_slice(&len.to_be_bytes());
        output.extend_from_slice(self.options.as_bytes());
        Ok(())
    }

    // RFC 6891 §6.1.3: responses use the highest EDNS version implemented by the responder.
    /// Applies CoreDNS SizeAndDo to an optional existing Response OPT.
    /// Only registered options and required ECS are copied when the Response had no OPT.
    /// The Response version is reset to zero, even for an existing OPT.
    #[must_use]
    pub fn response<'b>(
        self,
        existing: Option<Opt<'a>>,
        supported: &'b [u16],
        rcode: Rcode,
    ) -> ResponseOpt<'a, 'b> {
        // RFC 7871 §7.2.2: retain Query ECS for a Response when the upstream omits it.
        let query_ecs = find_ecs_option(self.options.as_bytes());
        let mut source = existing.unwrap_or(self);
        // RFC 6891 §6.2.4 and RFC 3226 §3: Advertise the responder's own UDP payload capacity.
        source.size = Self::RESPONSE_UDP_PAYLOAD_SIZE;
        // RFC 6891 §6.1.3: responses carry version 0, the highest EDNS version implemented here.
        // RFC 9824 §5.1: preserve CO; clear other reserved flags and copy DO from the Query.
        // RFC 6840 §5.6: Copy the query's DO bit into the response.
        source.ttl = (u32::from((rcode.0 >> 4) as u8) << 24)
            | (source.ttl & 0x4000)
            | if self.dnssec_ok() { 0x8000 } else { 0 };
        ResponseOpt {
            source,
            supported,
            copy_all: existing.is_some(),
            registered: false,
            query_ecs,
            ede_limit: usize::MAX,
        }
    }

    /// Apply SizeAndDo using process-wide registered option codes.
    #[must_use]
    pub fn response_registered(
        self,
        existing: Option<Opt<'a>>,
        rcode: Rcode,
    ) -> ResponseOpt<'a, 'static> {
        let mut response = self.response(existing, &[], rcode);
        response.registered = true;
        response
    }
}

/// OPT to append to a Response, filtering Query options without allocating.
#[derive(Clone, Copy, Debug)]
pub struct ResponseOpt<'a, 'b> {
    source: Opt<'a>,
    supported: &'b [u16],
    copy_all: bool,
    registered: bool,
    query_ecs: Option<&'a [u8]>,
    ede_limit: usize,
}

impl ResponseOpt<'_, '_> {
    /// The responder's advertised UDP payload capacity.
    #[must_use]
    pub const fn udp_payload_size(&self) -> u16 {
        self.source.size
    }

    /// Keeps at most `limit` octets of each Extended DNS Error's data: 2 keeps the INFO-CODE
    /// without EXTRA-TEXT, and 0 drops the option.
    #[must_use]
    pub const fn limit_ede(mut self, limit: usize) -> Self {
        self.ede_limit = limit;
        self
    }

    /// The data length of `option` as written: shorter than stored only for a limited EDE.
    fn data_len(&self, option: &[u8]) -> usize {
        // RFC 8914 §2: EDE is option code 15.
        if option[..2] == [0, 15] {
            (option.len() - 4).min(self.ede_limit)
        } else {
            option.len() - 4
        }
    }

    // RFC 6891 §6.1.2: selected options retain received order, though their order has no meaning.
    fn selected(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = self.source.options.as_bytes();
        let mut query_ecs = self.query_ecs;
        let mut found_ecs = false;
        std::iter::from_fn(move || {
            while !rest.is_empty() {
                let code = u16::from_be_bytes([rest[0], rest[1]]);
                let len = usize::from(u16::from_be_bytes([rest[2], rest[3]])) + 4;
                let (option, tail) = rest.split_at(len);
                rest = tail;
                // RFC 7828 §3.3.2: a keepalive TIMEOUT describes one session; never relay another's.
                if code == 11 || (code == 15 && self.ede_limit == 0) {
                    continue;
                }
                // RFC 7871 §12.1: A server includes ECS in every response to an ECS query.
                if code == 8 {
                    // RFC 7871 §7.2.2: echo ECS only when the Query supplied a valid option.
                    if self.query_ecs.is_none() {
                        continue;
                    }
                    found_ecs = true;
                    return Some(option);
                }
                // RFC 6891 §6.2.6: Preserve unrelated OPT options from an existing Response.
                if self.copy_all
                    || self.supported.contains(&code)
                    || (self.registered && edns_option_registered(code))
                {
                    return Some(option);
                }
            }
            if !found_ecs {
                // RFC 7871 §7.2.2: preserve Query ECS when the upstream Response omits it.
                return query_ecs.take();
            }
            None
        })
    }
    /// The CLASS and TTL to write over an OPT whose `rdata` already holds these options.
    #[must_use]
    pub fn header_for(&self, rdata: &[u8]) -> Option<(u16, u32)> {
        let mut rest = rdata;
        for option in self.selected() {
            rest = rest.strip_prefix(option)?;
        }
        // RFC 7871 §6: an echo with a non-zero SCOPE is rewritten, so it is not unchanged.
        let unchanged = rest.is_empty() && self.query_ecs.is_none_or(|ecs| ecs[7] == 0);
        unchanged.then_some((self.source.size, self.source.ttl))
    }

    /// Number of wire octets needed for this OPT.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        11 + self
            .selected()
            .map(|option| 4 + self.data_len(option))
            .sum::<usize>()
    }

    /// Append this Response OPT to a caller-owned Message buffer.
    pub fn encode(&self, output: &mut Vec<u8>) -> Result<(), BuildError> {
        let len = u16::try_from(self.wire_len() - 11).map_err(|_| BuildError::RdataTooLong)?;
        output.extend_from_slice(&[0, 0, 41]);
        output.extend_from_slice(&self.source.size.to_be_bytes());
        output.extend_from_slice(&self.source.ttl.to_be_bytes());
        output.extend_from_slice(&len.to_be_bytes());
        for option in self.selected() {
            // RFC 7871 §6: SCOPE is 0 in Queries, so an echo of the Query's option carries 0.
            if self.query_ecs == Some(option) {
                output.extend_from_slice(&option[..7]);
                output.push(0);
                output.extend_from_slice(&option[8..]);
            } else {
                let len = self.data_len(option);
                output.extend_from_slice(&option[..2]);
                output.extend_from_slice(&(len as u16).to_be_bytes());
                output.extend_from_slice(&option[4..4 + len]);
            }
        }
        Ok(())
    }
}

fn find_ecs_option(options: &[u8]) -> Option<&[u8]> {
    // RFC 7871 §7.2.2: Preserve original ECS bytes; typed decoding may normalize its address.
    let mut rest = options;
    while !rest.is_empty() {
        let size = usize::from(u16::from_be_bytes([rest[2], rest[3]])) + 4;
        if u16::from_be_bytes([rest[0], rest[1]]) == 8 {
            // RFC 7871 §6: ECS uses EDNS option code 8.
            return Some(&rest[..size]);
        }
        rest = &rest[size..];
    }
    None
}

impl fmt::Display for Opt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "\n;; OPT PSEUDOSECTION:\n; EDNS: version {}; flags:",
            self.version()
        )?;
        if self.dnssec_ok() {
            f.write_str(" do")?;
        }
        // RFC 9824 §5.1: CO is EDNS flag bit 1.
        if self.flags() & 0x4000 != 0 {
            f.write_str(" co")?;
        }
        f.write_str("; ")?;
        if self.flags() & 0x3fff != 0 {
            write!(f, "MBZ: 0x{:04x}, ", self.flags() & 0x3fff)?;
        }
        write!(f, "udp: {}", self.size)?;
        for option in self.options.iter() {
            let label = match option {
                EdnsOption::Nsid(_) => "NSID",
                EdnsOption::Cookie(_) => "COOKIE",
                EdnsOption::ExtendedError { .. } => "EDE",
                EdnsOption::Padding(_) => "PADDING",
                EdnsOption::ClientSubnet(_) => "SUBNET",
                EdnsOption::TcpKeepalive(_) => "KEEPALIVE",
                EdnsOption::Unknown { .. } => "LOCAL OPT",
            };
            // RFC 5001 §3.3: Display NSID as hex plus printable bytes, preserving the payload.
            write!(f, "\n; {label}: {option}")?;
            if let EdnsOption::Nsid(bytes) = option {
                f.write_str("  ")?;
                for byte in bytes {
                    write!(f, "({})", char::from(*byte))?;
                }
            }
        }
        Ok(())
    }
}

/// CoreDNS's advertised UDP size normalization; TCP always permits 65535 bytes.
#[must_use]
pub const fn normalized_udp_size(size: u16, tcp: bool) -> u16 {
    if tcp {
        u16::MAX
    } else if size < 512 {
        // RFC 6891 §6.2.5: advertised UDP sizes below 512 are treated as 512.
        512
    } else {
        size
    }
}
