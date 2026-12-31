//! Authoritative Zones retrieved from Primary Servers.

mod catalog;
pub(crate) mod setup;
#[cfg(test)]
mod tests;
#[cfg(feature = "plugin-transfer")]
mod transfer;
mod update;

use crate::zone::{ZoneHolder, contains};
use pharos_corefile::{Cursor, Error};
use pharos_proto::{Class, MessageBuilder, Name, NameRef, Opcode, Rcode, Type};
use pharos_server::{Context, Next, Outcome, Plugin};
use std::net::SocketAddr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

/// Bounds on one AXFR so a large or stalled Primary Server cannot exhaust memory or hold the task.
#[derive(Debug, Clone, Copy)]
struct TransferLimits {
    max_records: usize,
    /// Owner wire octets plus RDATA octets, excluding per-record overhead.
    max_bytes: usize,
    timeout: std::time::Duration,
}

impl Default for TransferLimits {
    fn default() -> Self {
        Self {
            max_records: 4_000_000,
            max_bytes: 1 << 30,
            timeout: std::time::Duration::from_secs(600),
        }
    }
}

#[derive(Debug, Clone)]
struct ZoneConfig {
    apex: Name,
    from: Vec<String>,
    catalog: Option<Vec<Name>>,
    limits: TransferLimits,
}

#[derive(Debug)]
struct SecondaryZone {
    config: ZoneConfig,
    current: ZoneHolder,
    expired: AtomicBool,
    // When EXPIRE lapses unless a check or transfer confirms the copy first.
    expire_at: Mutex<tokio::time::Instant>,
    // Re-arms the expiry timer after a confirmation moves `expire_at`.
    confirmed: tokio::sync::Notify,
    notify: tokio::sync::Notify,
    // Wakes the refresh loop after a NOTIFY-triggered check or transfer fails.
    retry: tokio::sync::Notify,
    unknown_notify: AtomicU64,
    notify_source: Mutex<Option<SocketAddr>>,
    task: Mutex<Option<tokio::task::AbortHandle>>,
    transfer_lock: tokio::sync::Mutex<()>,
}

impl SecondaryZone {
    fn new(config: ZoneConfig) -> Self {
        Self {
            config,
            current: ZoneHolder::empty(),
            expired: AtomicBool::new(false),
            expire_at: Mutex::new(tokio::time::Instant::now()),
            confirmed: tokio::sync::Notify::new(),
            notify: tokio::sync::Notify::new(),
            retry: tokio::sync::Notify::new(),
            unknown_notify: AtomicU64::new(0),
            notify_source: Mutex::new(None),
            task: Mutex::new(None),
            transfer_lock: tokio::sync::Mutex::new(()),
        }
    }
}

#[derive(Debug)]
struct Shared {
    zones: arc_swap::ArcSwap<Vec<Arc<SecondaryZone>>>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    running: AtomicBool,
    catalogs: Mutex<catalog::State>,
    #[cfg(feature = "plugin-transfer")]
    notifier: crate::zone::ZoneNotifier,
}

/// Retrieves and serves secondary Zones.
#[derive(Debug)]
pub struct Secondary {
    shared: Arc<Shared>,
    fallthrough: Vec<Name>,
}

impl Secondary {
    fn parse(cursor: &mut Cursor<'_>, domains: &[&str]) -> Result<Self, Error> {
        let (zones, fallthrough) = setup::parse(cursor, domains)?;
        Ok(Self {
            shared: Arc::new(Shared {
                zones: arc_swap::ArcSwap::from_pointee(
                    zones
                        .into_iter()
                        .map(|zone| Arc::new(SecondaryZone::new(zone)))
                        .collect(),
                ),
                tasks: Mutex::new(Vec::new()),
                running: AtomicBool::new(false),
                catalogs: Mutex::new(catalog::State::default()),
                #[cfg(feature = "plugin-transfer")]
                notifier: crate::zone::ZoneNotifier::default(),
            }),
            fallthrough,
        })
    }

    fn register_hooks(&self, lifecycle: &mut pharos_server::Lifecycle) {
        let shared = Arc::clone(&self.shared);
        let start = move || {
            let shared = Arc::clone(&shared);
            async move {
                let mut tasks = shared.tasks.lock().unwrap();
                shared.running.store(true, Ordering::Relaxed);
                for task in tasks.drain(..) {
                    task.abort();
                }
                for zone in shared.zones.load().iter() {
                    let task = tokio::spawn(update::run(Arc::clone(&shared), Arc::clone(zone)));
                    *zone.task.lock().unwrap() = Some(task.abort_handle());
                    tasks.push(task);
                }
                Ok(())
            }
        };
        lifecycle.register(pharos_server::Phase::Startup, start.clone());
        lifecycle.register(pharos_server::Phase::RestartFailed, start);
        let shared = Arc::clone(&self.shared);
        let stop = move || {
            let mut locked = shared.tasks.lock().unwrap();
            shared.running.store(false, Ordering::Relaxed);
            let tasks = std::mem::take(&mut *locked);
            drop(locked);
            async move {
                for task in tasks {
                    task.abort();
                    let _ = task.await;
                }
                Ok(())
            }
        };
        lifecycle.register(pharos_server::Phase::Restart, stop.clone());
        lifecycle.register(pharos_server::Phase::Shutdown, stop);
    }

    pub(crate) async fn serve_with<N: Next + Send>(
        &self,
        cx: &mut Context<'_, '_>,
        next: N,
        has_next: bool,
    ) -> Outcome {
        let Some(question) = cx.query.questions().next() else {
            if cx.query.opcode() == Opcode::NOTIFY {
                // RFC 1996 §3.7: A NOTIFY request has QDCOUNT greater than zero.
                return Outcome::Drop;
            }
            return next.run(cx).await;
        };
        let mut wire = [0u8; 255];
        let mut len = 0;
        for label in question.name.labels() {
            wire[len] = label.len() as u8;
            len += 1;
            wire[len..len + label.len()].copy_from_slice(label);
            len += label.len();
        }
        let name = &wire[..len + 1];
        let zone = self
            .shared
            // RFC 1034 §4.3.2: Select the authoritative zone nearest to QNAME.
            .zones
            .load()
            .iter()
            .filter(|zone| contains(name, &zone.config.apex))
            .max_by_key(|zone| zone.config.apex.label_count())
            .cloned();
        let Some(zone) = zone else {
            // RFC 6761 §§6.1–6.4: terminal fallback answers unmatched special names.
            if has_next || crate::special_use(question.name).is_some() {
                return next.run(cx).await;
            }
            return Outcome::Unanswered(Rcode::REFUSED);
        };
        if cx.query.opcode() == Opcode::NOTIFY {
            return handle_notify(&zone, cx);
        }
        if matches!(question.qtype, Type::AXFR | Type::IXFR) {
            return Outcome::Unanswered(Rcode::REFUSED);
        }
        // RFC 6781 §4.4.1: Return SERVFAIL when the secondary's SOA expire timer lapses.
        if zone.expired.load(Ordering::Relaxed) {
            return Outcome::Unanswered(Rcode::SERVFAIL);
        }
        let Some(snapshot) = zone.current.load_full() else {
            return Outcome::Unanswered(Rcode::SERVFAIL);
        };
        snapshot.lookup(cx, next, &self.fallthrough).await
    }
}

// Spoofed UDP must not flood the log: keep the first entry and then one per 1024 attempts.
fn log_unknown_notify(seen: u64) -> bool {
    seen.is_multiple_of(1024)
}

// RFC 1996 §3.8: Do not use NOTIFY Answer data to update the local Zone.
fn handle_notify(zone: &SecondaryZone, cx: &mut Context<'_, '_>) -> Outcome {
    // RFC 1996 §3.10: Ignore NOTIFY from unconfigured Primary Servers.
    let Some(primary) = zone
        .config
        .from
        .iter()
        .find_map(|address| update::primary_address(address, cx.client))
    else {
        // RFC 1996 §3.10: Record NOTIFY attempts from unknown Primary Servers.
        let seen = zone.unknown_notify.fetch_add(1, Ordering::Relaxed);
        if log_unknown_notify(seen) {
            pharos_server::logging::log_bounded(
                "WARN",
                "secondary",
                format_args!(
                    "NOTIFY from unknown Primary Server {} ({} so far for {})",
                    cx.client,
                    seen + 1,
                    zone.config.apex
                ),
            );
        }
        return Outcome::Drop;
    };
    let Some(question) = cx.query.questions().next() else {
        return Outcome::Drop;
    };
    // RFC 1996 §§3.2, 3.3: NOTIFY uses AA, an IN SOA Question, and zero undefined fields.
    if cx.query.flags() & 0x83ff != 0
        || cx.query.flags() & 0x0400 == 0
        // RFC 1996 §3.7: a NOTIFY request has QDCOUNT>0; the first Question names the zone.
        || cx.query.question_count() == 0
        || question.qtype != Type::SOA
        || question.qclass != Class::IN
        || question.name != zone.config.apex
    {
        return Outcome::Drop;
    }
    let max = cx.max_response_size.max(512);
    if cx.response.capacity() < max {
        if cx.protocol == pharos_server::Protocol::Tcp {
            cx.response.reserve(max.saturating_sub(cx.response.len()));
        } else {
            return Outcome::Error(pharos_server::Error::ResponseBufferTooSmall);
        }
    }
    // RFC 1996 §3.3: Acknowledge receipt with a QR-set NOTIFY Response.
    let result = (|| {
        let mut builder = MessageBuilder::new(cx.response, max, cx.query.id(), 0xa400)?;
        builder.question(question.name, question.qtype, question.qclass)?;
        let _ = builder.finish();
        Ok::<(), pharos_proto::BuildError>(())
    })();
    // RFC 1996 §4.7: After valid NOTIFY, schedule or coalesce a refresh from its master.
    if result.is_ok() {
        let mut pending = zone.notify_source.lock().unwrap();
        if pending.is_none() {
            *pending = Some(primary);
            zone.notify.notify_one();
        }
    }
    result.map_or_else(
        |error| Outcome::Error(pharos_server::Error::Build(error)),
        |()| Outcome::Response,
    )
}

impl Plugin for Secondary {
    async fn serve<N: Next + Send>(&self, cx: &mut Context<'_, '_>, next: N) -> Outcome {
        self.serve_with(cx, next, true).await
    }
}
