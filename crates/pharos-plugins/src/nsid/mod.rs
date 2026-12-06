//! NSID Directive.

pub(crate) mod setup;

use pharos_corefile::{Cursor, Error as CorefileError};
use pharos_proto::{EdnsOption, Message, Type};
use pharos_server::{Context, Error, Next, Outcome, Plugin};

#[derive(Debug)]
pub struct Nsid {
    data: Vec<u8>,
}

impl Nsid {
    pub(crate) fn parse(cursor: &mut Cursor<'_>) -> Result<Self, CorefileError> {
        let mut data = nix::unistd::gethostname()
            .ok()
            .map(|value| value.into_encoded_bytes())
            .unwrap_or_else(|| b"localhost".to_vec());
        if cursor.next() {
            let args = cursor.remaining_args();
            if !args.is_empty() {
                // RFC 5001 §3.1: The administrator chooses NSID content; use the text as payload.
                data = args.join(" ").into_bytes();
            }
        }
        if cursor.next() {
            return Err(cursor.error("nsid can only be used once"));
        }
        Ok(Self { data })
    }
}

impl Plugin for Nsid {
    async fn serve<N: Next + Send>(&self, cx: &mut Context<'_, '_>, next: N) -> Outcome {
        // RFC 5001 §2.2: return NSID only when the Query contains the NSID option.
        let requested = cx.query.opt().is_some_and(|opt| {
            opt.options()
                .iter()
                .any(|option| matches!(option, EdnsOption::Nsid(_)))
        });
        // RFC 5001 §3.2: NSID is hop-by-hop; replace Next's NSID with ours or remove it.
        let outcome = next.run(cx).await;
        if outcome == Outcome::Response
            && let Err(error) = update_nsid(cx, requested.then_some(self.data.as_slice()))
        {
            return Outcome::Error(error);
        }
        outcome
    }
}

fn update_nsid(cx: &mut Context<'_, '_>, data: Option<&[u8]>) -> Result<(), Error> {
    let message = Message::parse(cx.response).map_err(|_| Error::InvalidQuery)?;
    // RFC 5001 §2.2: an NSID from Next must not reach a client that did not request it.
    if data.is_none()
        && !message.opt().is_some_and(|opt| {
            opt.options()
                .iter()
                .any(|option| matches!(option, EdnsOption::Nsid(_)))
        })
    {
        return Ok(());
    }
    let record = message
        .additionals()
        .enumerate()
        .find(|(_, record)| record.rtype == Type::OPT);
    let mut options = [0u8; 65535];
    let mut len = 0;
    let mut found = false;
    if let Some((_, record)) = record {
        let mut remaining = record.rdata;
        while !remaining.is_empty() {
            let code = u16::from_be_bytes([remaining[0], remaining[1]]);
            let size = usize::from(u16::from_be_bytes([remaining[2], remaining[3]])) + 4;
            let option = &remaining[..size];
            if code == 3 {
                if let Some(data) = data {
                    append_option(&mut options, &mut len, data)?;
                }
                found = true;
            } else {
                let end = len
                    .checked_add(size)
                    .filter(|end| *end <= options.len())
                    .ok_or(Error::ResponseBufferTooSmall)?;
                options[len..end].copy_from_slice(option);
                len = end;
            }
            remaining = &remaining[size..];
        }
    }
    if !found && let Some(data) = data {
        append_option(&mut options, &mut len, data)?;
    }
    // RFC 6891 §6.1.2: OPT RDLENGTH is the combined length of its options.
    let len_wire = u16::try_from(len).map_err(|_| Error::ResponseBufferTooSmall)?;
    let (start, old_end) = record.map_or((cx.response.len(), cx.response.len()), |(_, rr)| {
        (rr.rdata_offset, rr.rdata_offset + rr.rdata.len())
    });
    // RFC 1035 §4.2.2: The two-byte TCP length prefix caps a message at 65535 octets.
    let new_len = start
        .checked_add(len + if record.is_none() { 11 } else { 0 })
        .filter(|n| *n <= 65535 && *n <= cx.response.capacity())
        .ok_or(Error::ResponseBufferTooSmall)?;
    // RFC 6891 §6.1.1: Return an OPT record when honoring an EDNS option request.
    if record.is_none() {
        let count = message
            .additional_count()
            .checked_add(1)
            .ok_or(Error::ResponseBufferTooSmall)?;
        let size = cx
            .query
            .opt()
            .ok_or(Error::InvalidQuery)?
            .udp_payload_size();
        // RFC 6891 §6.1.2: Encode OPT owner, type, class, and option data in wire fields.
        cx.response.extend_from_slice(&[0, 0, 41]);
        cx.response.extend_from_slice(&size.to_be_bytes());
        // RFC 6891 §6.1.3: Set EDNS extended RCODE and version fields to zero.
        cx.response.extend_from_slice(&0x8000_u32.to_be_bytes());
        cx.response.extend_from_slice(&len_wire.to_be_bytes());
        cx.response.extend_from_slice(&options[..len]);
        cx.response[10..12].copy_from_slice(&count.to_be_bytes());
    } else {
        let (index, _) = record.ok_or(Error::InvalidQuery)?;
        if old_end < cx.response.len() {
            // shortcut: records after OPT are dropped; re-encode the Message to retain them.
            // RFC 1035 §4.1.4: removing later records avoids invalidating compression pointers.
            // RFC 1035 §4.1.1: Set TC when truncating the response.
            cx.response[2] |= 0x02;
            cx.response[10..12].copy_from_slice(&((index + 1) as u16).to_be_bytes());
        }
        if new_len > cx.response.len() {
            cx.response.resize(new_len, 0);
        }
        cx.response.truncate(new_len);
        cx.response[start - 2..start].copy_from_slice(&len_wire.to_be_bytes());
        cx.response[start..start + len].copy_from_slice(&options[..len]);
    }
    Ok(())
}

fn append_option(options: &mut [u8], len: &mut usize, data: &[u8]) -> Result<(), Error> {
    let end = len
        .checked_add(4)
        .and_then(|n| n.checked_add(data.len()))
        .filter(|end| *end <= options.len())
        .ok_or(Error::ResponseBufferTooSmall)?;
    let size = u16::try_from(data.len()).map_err(|_| Error::ResponseBufferTooSmall)?;
    // RFC 5001 §2.3: NSID is EDNS option code 3 with an opaque byte payload.
    options[*len..*len + 2].copy_from_slice(&3_u16.to_be_bytes());
    options[*len + 2..*len + 4].copy_from_slice(&size.to_be_bytes());
    // RFC 5001 §2.4: Copy NSID payload bytes without assuming null termination.
    options[*len + 4..end].copy_from_slice(data);
    *len = end;
    Ok(())
}

#[cfg(test)]
mod tests;
