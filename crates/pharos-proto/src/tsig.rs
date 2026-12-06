use std::fmt;

use aws_lc_rs::{constant_time, hmac as aws_hmac};

use crate::{Class, Message, Name, NameRef, NameWirePart, Rdata, Type};

/// TSIG algorithms supported for compatibility with CoreDNS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TsigAlgorithm {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl TsigAlgorithm {
    // RFC 8945 §6: Algorithm names and digest sizes follow the TSIG algorithm table.
    fn name(self) -> &'static [u8] {
        match self {
            Self::Sha1 => b"\x09hmac-sha1\0",
            Self::Sha224 => b"\x0bhmac-sha224\0",
            Self::Sha256 => b"\x0bhmac-sha256\0",
            Self::Sha384 => b"\x0bhmac-sha384\0",
            Self::Sha512 => b"\x0bhmac-sha512\0",
        }
    }

    fn len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// TSIG verification and encoding failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TsigError {
    /// Malformed Message, TSIG or prohibited MAC length (FORMERR).
    Format,
    /// Unknown key or algorithm not configured for this key (BADKEY).
    BadKey,
    /// Incorrect MAC or unsupported algorithm for a known key (BADSIG).
    BadSig,
    /// Signature outside its validity interval (BADTIME).
    BadTime,
    /// MAC shorter than local policy (BADTRUNC).
    BadTrunc,
}
impl fmt::Display for TsigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for TsigError {}

/// A configured TSIG key. Secret material is not included in debug output.
pub struct TsigKey {
    name: Name,
    algorithm: TsigAlgorithm,
    key: aws_hmac::Key,
}
impl TsigKey {
    #[must_use]
    pub fn new(name: Name, algorithm: TsigAlgorithm, secret: &[u8]) -> Self {
        // RFC 8945 §6: TSIG algorithm names select the corresponding HMAC.
        // RFC 6234 §7.1: aws-lc-rs supplies RFC 2104 HMAC keys over SHA.
        let key = aws_hmac::Key::new(
            match algorithm {
                TsigAlgorithm::Sha1 => aws_hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
                // RFC 6234 §6.2: HMAC-SHA-224 uses SHA-224's §6.1 initial value.
                TsigAlgorithm::Sha224 => aws_hmac::HMAC_SHA224,
                // RFC 8945 §6: HMAC-SHA-256 is mandatory and implemented.
                TsigAlgorithm::Sha256 => aws_hmac::HMAC_SHA256,
                TsigAlgorithm::Sha384 => aws_hmac::HMAC_SHA384,
                // RFC 6234 §§5.2, 6.4: aws-lc-rs HMAC-SHA-512 uses 80 SHA-512 rounds.
                TsigAlgorithm::Sha512 => aws_hmac::HMAC_SHA512,
            },
            secret,
        );
        Self {
            name,
            algorithm,
            key,
        }
    }

    fn digest(&self) -> aws_hmac::Context {
        aws_hmac::Context::with_key(&self.key)
    }

    fn check_key(&self, owner: NameRef<'_>, algorithm: NameRef<'_>) -> Result<(), TsigError> {
        // RFC 8945 §5.2.1: key checks precede the MAC; CoreDNS maps unknown algorithms to BADSIG.
        if owner != self.name {
            return Err(TsigError::BadKey);
        }
        // RFC 8945 §9: TSIG algorithm names compare case-insensitively as DNS names.
        if algorithm != NameRef::parse(self.algorithm.name(), 0).expect("algorithm name") {
            let known = [
                TsigAlgorithm::Sha1,
                TsigAlgorithm::Sha224,
                TsigAlgorithm::Sha256,
                TsigAlgorithm::Sha384,
                TsigAlgorithm::Sha512,
            ]
            .into_iter()
            .any(|candidate| {
                algorithm == NameRef::parse(candidate.name(), 0).expect("algorithm name")
            });
            // CoreDNS maps miekg/dns's ErrKeyAlg to BADSIG for a known key.
            return Err(if known {
                TsigError::BadKey
            } else {
                TsigError::BadSig
            });
        }
        Ok(())
    }

    /// Appends a full-length TSIG to a Message, chaining the verified Query MAC for a Response.
    /// Set a Response's header ID to the original Query ID before signing.
    pub fn sign(
        &self,
        wire: &mut Vec<u8>,
        time: u64,
        fudge: u16,
        prior_mac: Option<&[u8]>,
    ) -> Result<(), TsigError> {
        // RFC 8945 §7: Responses use a full-length MAC, at least as long as the Query MAC.
        self.sign_truncated(wire, time, fudge, prior_mac, self.algorithm.len())
    }

    /// Appends a TSIG with an RFC-permitted MAC length.
    /// For a Response, set its header ID to the original Query ID and pass its verified MAC.
    pub fn sign_truncated(
        &self,
        wire: &mut Vec<u8>,
        time: u64,
        fudge: u16,
        prior_mac: Option<&[u8]>,
        mac_len: usize,
    ) -> Result<(), TsigError> {
        // RFC 8945 §4.3.1: a Response MAC must include the validated Query MAC.
        if wire.get(2).is_some_and(|flags| flags & 0x80 != 0)
            && prior_mac.is_none_or(|mac| {
                mac.len() < 10.max(self.algorithm.len() / 2) || mac.len() > self.algorithm.len()
            })
        {
            return Err(TsigError::Format);
        }
        let mac_len = if wire.get(2).is_some_and(|flags| flags & 0x80 != 0) {
            // RFC 8945 §7: Response MACs should be at least as long as Query MACs.
            mac_len.max(prior_mac.map_or(0, |mac| mac.len()))
        } else {
            mac_len
        };
        // RFC 8945 §5.2.2.1: truncated MACs have a mandatory minimum size.
        // RFC 8945 §6: The MAC floor permits the recommended 96-bit SHA-1 truncation.
        // RFC 8945 §5.2.2.1: Reject requested MAC lengths longer than the keyed hash output.
        if mac_len > self.algorithm.len() || mac_len < 10.max(self.algorithm.len() / 2) {
            return Err(TsigError::Format);
        }
        self.validate_sign(wire, time, mac_len)?;
        // RFC 8945 §4.3: MAC fields are ordered, with no separators or padding.
        let mut digest = self.digest();
        if let Some(mac) = prior_mac {
            let len = u16::try_from(mac.len()).map_err(|_| TsigError::Format)?;
            digest.update(&len.to_be_bytes());
            digest.update(mac);
        }
        // RFC 8945 §4.3.2: Hash the message before TSIG and ARCOUNT, then its variables.
        digest.update(wire);
        let owner = NameRef::parse(self.name.as_wire(), 0).expect("valid key name");
        let algorithm = NameRef::parse(self.algorithm.name(), 0).expect("valid algorithm name");
        variables(&mut digest, owner, algorithm, time, fudge, 0, &[]);
        let mac = digest.sign();
        // RFC 8945 §5.2.2.1: Truncate by keeping initial octets and discarding trailing octets.
        self.append(wire, time, fudge, &mac.as_ref()[..mac_len]);
        Ok(())
    }

    fn validate_sign(&self, wire: &[u8], time: u64, mac_len: usize) -> Result<(), TsigError> {
        let msg = Message::parse(wire).map_err(|_| TsigError::Format)?;
        // RFC 8945 §4.2 and RFC 1035 §4.1.1: time and section counts have fixed widths.
        if message_end(&msg) != wire.len()
            || time >= (1 << 48)
            || msg.additional_count() == u16::MAX
            || msg
                .answers()
                .chain(msg.authorities())
                .chain(msg.additionals())
                .any(|rr| rr.rtype == Type::TSIG)
        {
            return Err(TsigError::Format);
        }
        let size = self.name.as_wire().len() + 10 + self.algorithm.name().len() + 16 + mac_len;
        if wire.len() + size > usize::from(u16::MAX) {
            return Err(TsigError::Format);
        }
        Ok(())
    }

    // RFC 8945 §§5.1, 5.3: Append TSIG as the final Additional RR and increment ARCOUNT.
    fn append(&self, wire: &mut Vec<u8>, time: u64, fudge: u16, mac: &[u8]) {
        // RFC 8945 §4.2: append the TSIG fields in wire order.
        let id = [wire[0], wire[1]];
        let count = u16::from_be_bytes([wire[10], wire[11]]) + 1;
        wire.extend_from_slice(self.name.as_wire());
        // RFC 8945 §4.3.3: TSIG CLASS is ANY and TTL is 0.
        wire.extend_from_slice(&[0, 250, 0, 255, 0, 0, 0, 0]);
        let rdata_len = self.algorithm.name().len() + 16 + mac.len();
        wire.extend_from_slice(&(rdata_len as u16).to_be_bytes());
        wire.extend_from_slice(self.algorithm.name());
        wire.extend_from_slice(&time.to_be_bytes()[2..]);
        wire.extend_from_slice(&fudge.to_be_bytes());
        wire.extend_from_slice(&(mac.len() as u16).to_be_bytes());
        wire.extend_from_slice(mac);
        wire.extend_from_slice(&id);
        wire.extend_from_slice(&[0, 0, 0, 0]);
        wire[10..12].copy_from_slice(&count.to_be_bytes());
    }

    /// Construct a NOTAUTH Response to a failed TSIG Query.
    /// The Query is verified here so an unauthenticated MAC is never signed.
    pub fn sign_error_response(
        &self,
        response: &mut Vec<u8>,
        query: &[u8],
        now: u64,
        minimum_mac: usize,
    ) -> Result<Option<TsigError>, TsigError> {
        let query_tsig = parse(query)?;
        if query[2] & 0x80 != 0 {
            return Err(TsigError::Format);
        }
        // RFC 8945 §10.1: Verify the Query MAC before signing a TSIG error Response.
        let failure = match self.verify(query, now, None, minimum_mac) {
            Err(
                error @ (TsigError::BadKey
                | TsigError::BadSig
                | TsigError::BadTime
                | TsigError::BadTrunc),
            ) => error,
            Ok(_) => return Ok(None),
            Err(error) => return Err(error),
        };
        self.validate_sign(response, now, 0)?;
        // RFC 8945 §4.2: the server time is an unsigned 48-bit integer.
        if now >= 1 << 48 {
            return Err(TsigError::Format);
        }
        // RFC 8945 §3: TSIG Error values are BADSIG 16, BADKEY 17, BADTIME 18, and BADTRUNC 22.
        let code: u16 = match failure {
            TsigError::BadSig => 16,
            TsigError::BadKey => 17,
            TsigError::BadTime => 18,
            TsigError::BadTrunc => 22,
            TsigError::Format => unreachable!(),
        };
        // RFC 8945 §5.3.2: only an authenticated Query MAC may be chained in an error Response.
        // RFC 8945 §4.3.1: An invalid request MAC must produce an unsigned error.
        let authenticated = matches!(failure, TsigError::BadTime | TsigError::BadTrunc);
        // RFC 8945 §5.2.3: BADTIME echoes the Query time and returns server time in Other Data.
        let time = if failure == TsigError::BadTime {
            query_tsig.time_signed
        } else if authenticated {
            now
        } else {
            0
        };
        // RFC 8945 §4.2: BADTIME Other Data holds server time as a 48-bit unsigned integer.
        let server_time = now.to_be_bytes();
        let other = if failure == TsigError::BadTime {
            &server_time[2..]
        } else {
            &[]
        };
        let owner_len: usize = query_tsig
            .owner
            .labels()
            .map(|label| label.len() + 1)
            .sum::<usize>()
            + 1;
        let algorithm_len: usize = query_tsig
            .algorithm
            .labels()
            .map(|label| label.len() + 1)
            .sum::<usize>()
            + 1;
        // RFC 8945 §10.1: Keep the error Response unsigned until the Query MAC is authenticated.
        let mac_len = if authenticated {
            self.algorithm.len()
        } else {
            0
        };
        if response.len() + owner_len + 10 + algorithm_len + 16 + mac_len + other.len()
            > usize::from(u16::MAX)
        {
            return Err(TsigError::Format);
        }
        // RFC 6895 §2.3: RCODE 9 with a nonzero TSIG Error means Not Authorized.
        response[3] = (response[3] & 0xf0) | 9;
        let mut mac = [0; 64];
        if authenticated {
            // RFC 8945 §5.3.2: Authenticate the response Message and response TSIG variables.
            let mut digest = self.digest();
            digest.update(&(query_tsig.mac.len() as u16).to_be_bytes());
            digest.update(query_tsig.mac);
            digest.update(&query_tsig.original_id.to_be_bytes());
            digest.update(&response[2..]);
            variables(
                &mut digest,
                query_tsig.owner,
                query_tsig.algorithm,
                time,
                query_tsig.fudge,
                code,
                other,
            );
            let tag = digest.sign();
            mac[..mac_len].copy_from_slice(tag.as_ref());
        }
        let count = u16::from_be_bytes([response[10], response[11]]) + 1;
        write_name(response, query_tsig.owner);
        response.extend_from_slice(&[0, 250, 0, 255, 0, 0, 0, 0]);
        response.extend_from_slice(
            &((algorithm_len + 16 + mac_len + other.len()) as u16).to_be_bytes(),
        );
        write_name(response, query_tsig.algorithm);
        response.extend_from_slice(&time.to_be_bytes()[2..]);
        response.extend_from_slice(&query_tsig.fudge.to_be_bytes());
        response.extend_from_slice(&(mac_len as u16).to_be_bytes());
        response.extend_from_slice(&mac[..mac_len]);
        response.extend_from_slice(&query_tsig.original_id.to_be_bytes());
        response.extend_from_slice(&code.to_be_bytes());
        response.extend_from_slice(&(other.len() as u16).to_be_bytes());
        response.extend_from_slice(other);
        response[10..12].copy_from_slice(&count.to_be_bytes());
        Ok(Some(failure))
    }

    // RFC 8945 §5.4: Verify responses using the same TSIG checks as requests.
    /// Verifies a signed Message, requiring the Query MAC for a Response.
    /// `minimum_mac` is the local truncation policy in octets (0 uses RFC minimum).
    pub fn verify<'a>(
        &self,
        wire: &'a [u8],
        now: u64,
        prior_mac: Option<&[u8]>,
        minimum_mac: usize,
    ) -> Result<TsigRecord<'a>, TsigError> {
        let tsig = parse(wire)?;
        // RFC 8945 §4.3.1: a Response MAC must include the validated Query MAC.
        if wire[2] & 0x80 != 0
            && prior_mac.is_none_or(|mac| {
                mac.len() < 10.max(self.algorithm.len() / 2) || mac.len() > self.algorithm.len()
            })
        {
            return Err(TsigError::Format);
        }
        // RFC 8945 §4.2: the Error field in a Query must be zero.
        if wire[2] & 0x80 == 0 && tsig.error != 0 {
            return Err(TsigError::Format);
        }
        // RFC 8945 §5.2: Validate key, MAC, time, and truncation in this order.
        self.check_key(tsig.owner, tsig.algorithm)?;
        let len = tsig.mac.len();
        // RFC 8945 §5.2.2.1: reject MACs shorter than 10 octets or half the hash.
        // RFC 8945 §5.2.2.1: Reject received MACs longer than the keyed hash output.
        if len > self.algorithm.len() || len < 10.max(self.algorithm.len() / 2) {
            return Err(TsigError::Format);
        }
        // RFC 8945 §5.2.2: Calculate and compare the received MAC.
        let mut digest = self.digest();
        if let Some(mac) = prior_mac {
            let n = u16::try_from(mac.len()).map_err(|_| TsigError::Format)?;
            digest.update(&n.to_be_bytes());
            digest.update(mac);
        }
        // RFC 8945 §4.3.2: remove TSIG, decrement ARCOUNT and restore the original ID.
        digest.update(&tsig.original_id.to_be_bytes());
        digest.update(&wire[2..10]);
        let count = u16::from_be_bytes([wire[10], wire[11]]) - 1;
        digest.update(&count.to_be_bytes());
        digest.update(&wire[12..tsig.start]);
        variables(
            &mut digest,
            tsig.owner,
            tsig.algorithm,
            tsig.time_signed,
            tsig.fudge,
            tsig.error,
            tsig.other,
        );
        // RFC 8945 §5.2.2.1: Compare the complete hash or the permitted truncated prefix.
        let tag = digest.sign();
        if constant_time::verify_slices_are_equal(&tag.as_ref()[..len], tsig.mac).is_err() {
            return Err(TsigError::BadSig);
        }
        // RFC 8945 §§5.2, 10.1: Verify the Query MAC before checking Time Signed.
        if now.abs_diff(tsig.time_signed) > u64::from(tsig.fudge) {
            return Err(TsigError::BadTime);
        }
        // RFC 8945 §5.2.4: A MAC below local truncation policy returns BADTRUNC.
        if len < minimum_mac {
            return Err(TsigError::BadTrunc);
        }
        Ok(tsig)
    }
}

/// Running authentication state for a multi-Message Response.
/// The first Message and the final Message must be signed.
pub struct TsigStream<'a> {
    key: &'a TsigKey,
    query_mac: &'a [u8],
    digest: Option<aws_hmac::Context>,
    unsigned: usize,
    last_time: Option<u64>,
    failed: bool,
}

impl<'a> TsigStream<'a> {
    /// Start a Response stream using a previously verified Query MAC.
    #[must_use]
    pub fn new(key: &'a TsigKey, query_mac: &'a [u8]) -> Self {
        Self {
            key,
            query_mac,
            digest: None,
            unsigned: 0,
            last_time: None,
            failed: false,
        }
    }

    fn chain(&mut self, mac: &[u8], time: u64) {
        // RFC 8945 §5.3.1: each running MAC starts with the previous MAC and its length.
        let mut digest = self.key.digest();
        digest.update(&(mac.len() as u16).to_be_bytes());
        digest.update(mac);
        self.digest = Some(digest);
        self.unsigned = 0;
        self.last_time = Some(time);
    }

    /// Add an unsigned intermediate Response from a legacy stream.
    /// RFC 8945 requires senders to sign all Responses; use this only for legacy interoperability.
    pub fn add_unsigned(&mut self, wire: &[u8]) -> Result<(), TsigError> {
        let message = Message::parse(wire).map_err(|_| TsigError::Format)?;
        if self.failed
            || self.digest.is_none()
            || self.unsigned >= 99
            || message_end(&message) != wire.len()
            || message
                .answers()
                .chain(message.authorities())
                .chain(message.additionals())
                .any(|rr| rr.rtype == Type::TSIG)
        {
            return Err(TsigError::Format);
        }
        // RFC 8945 §5.3.1: hash up to 99 unsigned intermediary Messages in order.
        self.digest.as_mut().expect("checked above").update(wire);
        self.unsigned += 1;
        Ok(())
    }

    /// Sign one Response Message, appending TSIG to the caller's buffer.
    /// Set its header ID to the original Query ID before signing.
    pub fn sign(&mut self, wire: &mut Vec<u8>, time: u64, fudge: u16) -> Result<(), TsigError> {
        if self.failed {
            return Err(TsigError::Format);
        }
        if self.digest.is_none() {
            self.key.sign(wire, time, fudge, Some(self.query_mac))?;
            let tsig = parse(wire)?;
            self.chain(tsig.mac, time);
            return Ok(());
        }
        if self.last_time.is_some_and(|last| time < last) {
            return Err(TsigError::BadTime);
        }
        self.key
            .validate_sign(wire, time, self.key.algorithm.len())?;
        let mut digest = self.digest.take().expect("checked above");
        // RFC 8945 §5.3.1: subsequent Messages hash only the running MAC, Message and timers.
        digest.update(wire);
        digest.update(&time.to_be_bytes()[2..]);
        digest.update(&fudge.to_be_bytes());
        let mac = digest.sign();
        self.key.append(wire, time, fudge, mac.as_ref());
        self.chain(mac.as_ref(), time);
        Ok(())
    }

    /// Verify one Response, accepting up to 99 unsigned intermediate Messages.
    pub fn verify<'m>(
        &mut self,
        wire: &'m [u8],
        now: u64,
        minimum_mac: usize,
    ) -> Result<Option<TsigRecord<'m>>, TsigError> {
        if self.failed {
            return Err(TsigError::Format);
        }
        let result = self.verify_inner(wire, now, minimum_mac);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn verify_inner<'m>(
        &mut self,
        wire: &'m [u8],
        now: u64,
        minimum_mac: usize,
    ) -> Result<Option<TsigRecord<'m>>, TsigError> {
        let message = Message::parse(wire).map_err(|_| TsigError::Format)?;
        if message_end(&message) != wire.len() {
            return Err(TsigError::Format);
        }
        let has_tsig = message
            .answers()
            .chain(message.authorities())
            .chain(message.additionals())
            .any(|rr| rr.rtype == Type::TSIG);
        // RFC 8945 §5.3.1: Require TSIG on the first and last stream Messages.
        if !has_tsig {
            self.add_unsigned(wire)?;
            return Ok(None);
        }
        if self.digest.is_none() {
            let tsig = self
                .key
                .verify(wire, now, Some(self.query_mac), minimum_mac)?;
            self.chain(tsig.mac, tsig.time_signed);
            return Ok(Some(tsig));
        }
        let tsig = parse(wire)?;
        // RFC 8945 §5.3.1: later MACs omit Error and Other Data, so reject them.
        if tsig.error != 0 || !tsig.other.is_empty() {
            return Err(TsigError::Format);
        }
        self.key.check_key(tsig.owner, tsig.algorithm)?;
        let len = tsig.mac.len();
        // RFC 8945 §5.2.2.1: enforce the permitted MAC length in every stream Message.
        if len > self.key.algorithm.len() || len < 10.max(self.key.algorithm.len() / 2) {
            return Err(TsigError::Format);
        }
        let mut digest = self.digest.take().expect("checked above");
        digest.update(&tsig.original_id.to_be_bytes());
        digest.update(&wire[2..10]);
        let count = u16::from_be_bytes([wire[10], wire[11]]) - 1;
        digest.update(&count.to_be_bytes());
        digest.update(&wire[12..tsig.start]);
        digest.update(&tsig.time_signed.to_be_bytes()[2..]);
        digest.update(&tsig.fudge.to_be_bytes());
        let tag = digest.sign();
        if constant_time::verify_slices_are_equal(&tag.as_ref()[..len], tsig.mac).is_err() {
            return Err(TsigError::BadSig);
        }
        // RFC 8945 §5.3.1: successive signed stream timestamps do not decrease.
        if now.abs_diff(tsig.time_signed) > u64::from(tsig.fudge)
            || self.last_time.is_some_and(|last| tsig.time_signed < last)
        {
            return Err(TsigError::BadTime);
        }
        if len < minimum_mac {
            return Err(TsigError::BadTrunc);
        }
        self.chain(tsig.mac, tsig.time_signed);
        Ok(Some(tsig))
    }

    // RFC 8945 §5.3.1: The first and final Messages in a Response stream must be signed.
    /// Reject a stream with no signed Response or an unsigned final Message.
    pub fn finish(&self) -> Result<(), TsigError> {
        if self.failed || self.digest.is_none() || self.unsigned != 0 {
            Err(TsigError::Format)
        } else {
            Ok(())
        }
    }
}

/// Parsed TSIG fields borrowing the original Message.
#[derive(Debug)]
pub struct TsigRecord<'a> {
    pub owner: NameRef<'a>,
    pub algorithm: NameRef<'a>,
    pub time_signed: u64,
    pub fudge: u16,
    pub mac: &'a [u8],
    pub original_id: u16,
    pub error: u16,
    pub other: &'a [u8],
    start: usize,
}

impl<'a> TsigRecord<'a> {
    /// Parse a TSIG without authenticating it; do not trust its fields yet.
    pub fn parse(wire: &'a [u8]) -> Result<Self, TsigError> {
        parse(wire)
    }
}

// RFC 1035 §3.1: Encode names as length-prefixed labels ending with the root label.
fn write_name(output: &mut Vec<u8>, name: NameRef<'_>) {
    for label in name.labels() {
        output.push(label.len() as u8);
        output.extend_from_slice(label);
    }
    output.push(0);
}

fn parse(wire: &[u8]) -> Result<TsigRecord<'_>, TsigError> {
    let msg = Message::parse(wire).map_err(|_| TsigError::Format)?;
    // RFC 8945 §5.2: exactly one TSIG is permitted, last in Additional.
    if msg
        .answers()
        .chain(msg.authorities())
        .any(|rr| rr.rtype == Type::TSIG)
    {
        return Err(TsigError::Format);
    }
    let mut found = None;
    for rr in msg.additionals() {
        if found.is_some() {
            return Err(TsigError::Format);
        }
        if rr.rtype != Type::TSIG {
            continue;
        }
        // RFC 8945 §4.3.3: Reject TSIG records whose CLASS is not ANY or TTL is not 0.
        if rr.class != Class::ANY || rr.ttl != 0 || rr.rdata_offset + rr.rdata.len() != wire.len() {
            return Err(TsigError::Format);
        }
        let Rdata::Tsig {
            algorithm,
            time_signed,
            fudge,
            mac,
            original_id,
            error,
            other,
        } = rr.data().map_err(|_| TsigError::Format)?
        else {
            return Err(TsigError::Format);
        };
        // RFC 8945 §4.2: the algorithm name MUST NOT be compressed.
        if algorithm
            .wire_parts()
            .any(|part| matches!(part, NameWirePart::Pointer { .. }))
        {
            return Err(TsigError::Format);
        }
        found = Some(TsigRecord {
            owner: rr.name,
            algorithm,
            time_signed,
            fudge,
            mac,
            original_id,
            error,
            other,
            start: rr.name.offset(),
        });
    }
    found.ok_or(TsigError::Format)
}

fn message_end(message: &Message<'_>) -> usize {
    // RFC 1035 §4.1: sections occupy the complete encoded Message in order.
    if let Some(record) = message
        .answers()
        .chain(message.authorities())
        .chain(message.additionals())
        .last()
    {
        record.rdata_offset + record.rdata.len()
    } else if let Some(question) = message.questions().last() {
        question.name.offset() + question.name.wire_len() + 4
    } else {
        12
    }
}

fn canonical(digest: &mut aws_hmac::Context, name: NameRef<'_>) {
    // RFC 8945 §4.3.3: names in TSIG variables use canonical wire form.
    for label in name.labels() {
        digest.update(&[label.len() as u8]);
        let mut lower = [0; 63];
        for (out, byte) in lower.iter_mut().zip(label) {
            *out = byte.to_ascii_lowercase();
        }
        digest.update(&lower[..label.len()]);
    }
    digest.update(&[0]);
}

// RFC 8945 §4.3.3: Hash TSIG variables in the specified field order.
fn variables(
    digest: &mut aws_hmac::Context,
    owner: NameRef<'_>,
    algorithm: NameRef<'_>,
    time: u64,
    fudge: u16,
    error: u16,
    other: &[u8],
) {
    // RFC 8945 §4.3.3: Hash canonical variables, excluding RDLENGTH, MAC Size, and Original ID.
    canonical(digest, owner);
    digest.update(&[0, 255, 0, 0, 0, 0]);
    canonical(digest, algorithm);
    // RFC 8945 §4.3.3.1: Hash Time Signed followed by Fudge in network byte order.
    digest.update(&time.to_be_bytes()[2..]);
    digest.update(&fudge.to_be_bytes());
    digest.update(&error.to_be_bytes());
    digest.update(&(other.len() as u16).to_be_bytes());
    digest.update(other);
}
