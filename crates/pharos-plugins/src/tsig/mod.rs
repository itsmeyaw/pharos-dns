pub(crate) mod setup;

use pharos_proto::{
    Message, MessageBuilder, Name, NameRef, Opcode, Rcode, TsigError, TsigKey, TsigRecord, Type,
};
use pharos_server::{Context, Error, Next, Outcome, Plugin};
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};

#[derive(Debug)]
pub struct Tsig {
    zones: Vec<Name>,
    secrets: Vec<Arc<Secret>>,
    listeners: Vec<(pharos_server::ListenerKey, SharedKeys)>,
    types: Vec<Type>,
    opcodes: Vec<Opcode>,
    all_types: bool,
    all_opcodes: bool,
}

type SharedKeys = Arc<OnceLock<Vec<Arc<Secret>>>>;

#[derive(Default)]
pub(crate) struct KeyRings(HashMap<pharos_server::ListenerKey, (SharedKeys, Vec<Arc<Secret>>)>);

impl KeyRings {
    pub(crate) fn finish(self) {
        for (_, (ring, keys)) in self.0 {
            let _ = ring.set(keys);
        }
    }
}

struct Secret {
    name: Name,
    keys: Option<[Arc<TsigKey>; 5]>,
}

/// Return the normalized TSIG key name authenticated for this Query.
#[must_use]
pub fn validated_key_name<'a>(cx: &'a Context<'_, '_>) -> Option<NameRef<'a>> {
    cx.metadata.validated_tsig()
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

fn tsig_presence_with_valid_placement(query: &Message<'_>) -> Option<bool> {
    // RFC 8945 §5.2: TSIG may appear only once, as the final Additional RR.
    let mut tsig_seen = false;
    for (records, additional) in [
        (query.answers(), false),
        (query.authorities(), false),
        (query.additionals(), true),
    ] {
        for rr in records {
            if additional && tsig_seen {
                return None;
            }
            if rr.rtype == Type::TSIG {
                if !additional {
                    return None;
                }
                tsig_seen = true;
            }
        }
    }
    Some(tsig_seen)
}

impl Plugin for Tsig {
    async fn serve<N: Next + Send>(&self, cx: &mut Context<'_, '_>, next: N) -> Outcome {
        let Some(tsig_seen) = tsig_presence_with_valid_placement(&cx.query) else {
            return Outcome::Unanswered(Rcode::FORMERR);
        };
        let Some(question) = cx.query.questions().next() else {
            // RFC 8945 §5.2: Reject malformed TSIGs even without a Question.
            if tsig_seen && TsigRecord::parse(cx.query.as_wire()).is_err() {
                return Outcome::Unanswered(Rcode::FORMERR);
            }
            return next.run(cx).await;
        };
        // RFC 1034 §3.1: Domain membership follows the case-insensitive label suffix.
        let matches = self.zones.iter().any(|zone| {
            let zone = NameRef::parse(zone.as_wire(), 0).expect("valid Domain");
            let count = question.name.labels().count();
            let suffix = zone.labels().count();
            // RFC 4343 §3: compare DNS label ASCII letters case-insensitively.
            count >= suffix
                && question
                    .name
                    .labels()
                    .skip(count - suffix)
                    .zip(zone.labels())
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
        });
        if !matches {
            // RFC 8945 §5.2: Reject malformed TSIGs even outside configured zones.
            if tsig_seen && TsigRecord::parse(cx.query.as_wire()).is_err() {
                return Outcome::Unanswered(Rcode::FORMERR);
            }
            return next.run(cx).await;
        }
        // RFC 8945 §5.3: only TSIG-bearing Queries request a signed Response.
        if tsig_seen {
            return self.signed(cx, next).await;
        }
        // RFC 5936 §5: reject unsigned AXFRs when TSIG access control is configured.
        if self.all_types
            || self.types.contains(&question.qtype)
            || self.all_opcodes
            || self.opcodes.contains(&cx.query.opcode())
        {
            return Outcome::Unanswered(Rcode::REFUSED);
        }
        next.run(cx).await
    }
}

impl Tsig {
    pub(crate) fn register(
        &mut self,
        listeners: impl Iterator<Item = pharos_server::ListenerKey>,
        rings: &mut KeyRings,
    ) {
        for listener in listeners {
            if self.listeners.iter().any(|(key, _)| *key == listener) {
                continue;
            }
            let (ring, keys) = rings.0.entry(listener).or_default();
            for secret in &self.secrets {
                if let Some(previous) = keys
                    .iter_mut()
                    .find(|previous| previous.name == secret.name)
                {
                    *previous = Arc::clone(secret);
                } else {
                    keys.push(Arc::clone(secret));
                }
            }
            self.listeners.push((listener, Arc::clone(ring)));
        }
    }

    // RFC 5936 §5: TSIG can authenticate AXFR clients for transfer access control.
    async fn signed<N: Next + Send>(&self, cx: &mut Context<'_, '_>, next: N) -> Outcome {
        let wire = cx.query.as_wire();
        // RFC 8945 §5.2: parse the TSIG RR before processing; malformed TSIG requires FORMERR.
        let Ok(record) = TsigRecord::parse(wire) else {
            return Outcome::Unanswered(Rcode::FORMERR);
        };
        let listener = pharos_server::ListenerKey {
            transport: cx.transport,
            address: cx.local,
        };
        let secrets = self
            .listeners
            .iter()
            .find(|(key, _)| *key == listener)
            .and_then(|(_, ring)| ring.get())
            .unwrap_or(&self.secrets);
        // RFC 8945 §5.2.1: In-zone unknown keys return unsigned NOTAUTH/BADKEY.
        let Some(secret) = secrets.iter().find(|secret| record.owner == secret.name) else {
            pharos_server::logging::log_debug("tsig", format_args!("unknown key {}", record.owner));
            return tsig_error(cx, &record, 17, None, 0);
        };
        let Some(keys) = &secret.keys else {
            pharos_server::logging::log_debug(
                "tsig",
                format_args!("key {} has no usable secret", record.owner),
            );
            return tsig_error(cx, &record, 16, None, 0);
        };
        let names = [
            b"\x09hmac-sha1\0".as_slice(),
            b"\x0bhmac-sha224\0",
            b"\x0bhmac-sha256\0",
            b"\x0bhmac-sha384\0",
            b"\x0bhmac-sha512\0",
        ];
        let algorithm = names
            .iter()
            .position(|name| record.algorithm == NameRef::parse(name, 0).expect("valid algorithm"));
        let Some(key) = algorithm.map(|i| &keys[i]) else {
            // RFC 8945 §5.2.1: log TSIG errors for unsupported algorithms.
            pharos_server::logging::log_debug(
                "tsig",
                format_args!(
                    "unsupported algorithm {} for key {}",
                    record.algorithm, record.owner
                ),
            );
            return tsig_error(cx, &record, 16, None, 0);
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        match key.verify(wire, now, None, 0) {
            Ok(_) => {}
            // RFC 8945 §5.2.3: Sign BADTIME with the key, request time, server time, and fudge.
            Err(TsigError::BadTime) => {
                pharos_server::logging::log_debug(
                    "tsig",
                    format_args!("BADTIME for key {}", record.owner),
                );
                return tsig_error(cx, &record, 18, Some(key), now);
            }
            Err(TsigError::Format) => return Outcome::Unanswered(Rcode::FORMERR),
            // RFC 8945 §5.2.2: A failed MAC gets unsigned NOTAUTH/BADSIG.
            Err(_) => {
                pharos_server::logging::log_debug(
                    "tsig",
                    format_args!("MAC verification failed for key {}", record.owner),
                );
                return tsig_error(cx, &record, 16, None, 0);
            }
        }
        cx.metadata.set_validated_tsig(&secret.name);
        let index = algorithm.expect("checked above");
        let size =
            secret.name.as_wire().len() + 26 + names[index].len() + [20, 28, 32, 48, 64][index];
        // RFC 8945 §5.3: use the validated key and algorithm to sign the response.
        cx.metadata
            .set_tsig_signing(pharos_server::TsigSigning::Signed {
                key: Arc::clone(key),
                time: now,
                fudge: record.fudge,
                reserved: size,
            });
        // RFC 8945 §5.2: remove the TSIG RR, decrement ARCOUNT, then pass the Query downstream.
        let query = cx.query.without_final_tsig().expect("verified TSIG");
        cx.run_with_query_view(query, next).await
    }
}

fn tsig_error(
    cx: &mut Context<'_, '_>,
    record: &TsigRecord<'_>,
    code: u16,
    key: Option<&Arc<TsigKey>>,
    now: u64,
) -> Outcome {
    let owner_len = record.owner.labels().map(|l| l.len() + 1).sum::<usize>() + 1;
    let algorithm_len = record
        .algorithm
        .labels()
        .map(|l| l.len() + 1)
        .sum::<usize>()
        + 1;
    // RFC 8945 §5.3.2: a keyed error may carry a MAC of up to 64 octets and 6 octets of Other Data.
    let size = owner_len + algorithm_len + 26 + if key.is_some() { 70 } else { 0 };
    // RFC 8945 §5.2: return NOTAUTH when TSIG validation fails.
    let flags = 0x8000 | (cx.query.flags() & 0x7910) | Rcode::NOTAUTH.0;
    let Ok(mut builder) = MessageBuilder::new(
        cx.response,
        cx.max_response_size.max(512),
        cx.query.id(),
        flags,
    ) else {
        return Outcome::Error(Error::ResponseBufferTooSmall);
    };
    if let Some(q) = cx.query.questions().next()
        && builder.question(q.name, q.qtype, q.qclass).is_err()
    {
        return Outcome::Error(Error::ResponseBufferTooSmall);
    }
    let _ = builder.finish();
    // RFC 8945 §5.2.3: Sign BADTIME with the validated key and include server time.
    cx.metadata
        .set_tsig_signing(pharos_server::TsigSigning::Error {
            key: key.cloned(),
            time: now,
            code,
            reserved: size,
        });
    Outcome::Response
}
