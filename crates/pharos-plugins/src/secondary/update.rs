use super::*;
use crate::serial::serial_at_least;
use pharos_proto::{Message, MessageBuilder, NameRef, Record, Section, Type, zone::ZoneRecord};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::io::AsyncReadExt;

pub(super) fn primary_matches(address: &str, client: SocketAddr) -> bool {
    let host = if let Some(value) = address.strip_prefix('[') {
        match value.split_once(']') {
            Some((host, _)) => host,
            None => return false,
        }
    } else {
        match address.rsplit_once(':') {
            Some((host, _)) => host,
            None => return false,
        }
    };
    let (host, scope) = host
        .split_once('%')
        .map_or((host, None), |(host, scope)| (host, Some(scope)));
    // RFC 5952 §4 and RFC 4291 §2.5.5.2: Compare addresses, including IPv4-mapped forms.
    if !host
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.to_canonical() == client.ip().to_canonical())
    {
        return false;
    }
    match (client, scope) {
        (SocketAddr::V4(_), None) => true,
        (SocketAddr::V6(client), None) => client.scope_id() == 0,
        (SocketAddr::V6(client), Some(scope)) => {
            // RFC 4007 §11.2: Numeric zone IDs are ASCII decimal scope indexes; names identify interfaces.
            if scope.bytes().all(|byte| byte.is_ascii_digit()) {
                scope.parse::<u32>().ok() == Some(client.scope_id())
            } else if scope
                .strip_prefix('+')
                .or_else(|| scope.strip_prefix('-'))
                .is_some_and(|digits| {
                    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
                })
            {
                false
            } else {
                // RFC 4007 §11.2: Match textual zones to the peer's interface name.
                client.scope_id() != 0
                    && nix::net::if_::if_indextoname(client.scope_id())
                        .is_ok_and(|name| name.as_bytes() == scope.as_bytes())
            }
        }
        (SocketAddr::V4(_), Some(_)) => false,
    }
}

// RFC 1996 §3.11: Query the master that sent the NOTIFY. Pharos keeps its IP and uses the configured port.
pub(super) fn primary_address(address: &str, client: SocketAddr) -> Option<SocketAddr> {
    if !primary_matches(address, client) {
        return None;
    }
    let port = if let Some(value) = address.strip_prefix('[') {
        value.split_once(']')?.1.strip_prefix(':')?.parse().ok()?
    } else {
        address.rsplit_once(':')?.1.parse().ok()?
    };
    // RFC 4007 §7: Keep the NOTIFY sender's scope ID when querying the primary.
    let mut primary = client;
    primary.set_port(port);
    Some(primary)
}

// RFC 1035 §4.1.1: DNS query IDs are 16-bit identifiers assigned by the query generator.
fn random_id() -> u16 {
    let mut bytes = [0; 2];
    let _ = getrandom::getrandom(&mut bytes);
    u16::from_ne_bytes(bytes)
}

#[cfg(not(test))]
fn random_delay(bound: u16) -> u16 {
    random_id() % bound
}

#[cfg(test)]
fn random_delay(_: u16) -> u16 {
    0
}

// RFC 1034 §4.3.5: A secondary obtains a new Zone copy from its primary by zone transfer.
pub(super) async fn transfer(shared: &Arc<Shared>, zone: &SecondaryZone) -> io::Result<()> {
    let transfer = zone.transfer_lock.lock().await;
    transfer_inner(shared, zone, None, None, transfer).await
}

pub(super) async fn transfer_on_connection(
    shared: &Arc<Shared>,
    zone: &SecondaryZone,
    primary: SocketAddr,
    socket: tokio::net::TcpStream,
    transfer: Option<tokio::sync::MutexGuard<'_, ()>>,
) -> io::Result<()> {
    let (transfer, connection) = match transfer {
        Some(transfer) => (transfer, Some(socket)),
        None => match zone.transfer_lock.try_lock() {
            Ok(transfer) => (transfer, Some(socket)),
            Err(_) => {
                // RFC 9103 §6.3.1: Drop a reused socket rather than hold it idle while waiting for the Zone lock.
                drop(socket);
                (zone.transfer_lock.lock().await, None)
            }
        },
    };
    transfer_inner(shared, zone, Some(primary), connection, transfer).await
}

// RFC 3597 §4: only these types are known to carry no domain names in RDATA.
fn has_no_names(rtype: Type) -> bool {
    matches!(
        rtype,
        Type::A
            | Type::AAAA
            | Type::TXT
            | Type::HINFO
            | Type::CAA
            | Type::URI
            | Type::DS
            | Type::CDS
            | Type::DNSKEY
            | Type::CDNSKEY
            | Type::TLSA
            | Type::SSHFP
            | Type::NSEC3PARAM
            | Type::ZONEMD
    )
}

// Offset of RDATA in a one-record Message with a root owner: header, owner, TYPE, CLASS, TTL, RDLENGTH.
const ROOT_RDATA_OFFSET: usize = 12 + 1 + 10;

fn zone_record(record: Record<'_>, scratch: &mut Vec<u8>) -> io::Result<ZoneRecord> {
    let data = record.data().map_err(io::Error::other)?;
    let rdata = if has_no_names(record.rtype) {
        record.rdata.to_vec()
    } else {
        // RFC 5936 §3.4: re-encode RDATA without compressed names.
        let mut builder =
            MessageBuilder::new(&mut *scratch, 65535, 0, 0).map_err(io::Error::other)?;
        let written = builder
            .record_with(
                Section::Answer,
                NameRef::parse(&[0], 0).map_err(io::Error::other)?,
                record.rtype,
                record.class,
                record.ttl,
                |writer| {
                    writer.disable_compression();
                    data.write(writer)
                },
            )
            .map_err(io::Error::other)?;
        if !written {
            return Err(io::Error::other("record exceeds Message limit"));
        }
        let _ = builder.finish();
        scratch
            .get(ROOT_RDATA_OFFSET..)
            .ok_or_else(|| io::Error::other("missing record"))?
            .to_vec()
    };
    Ok(ZoneRecord {
        owner: record.name.to_name(),
        rtype: record.rtype,
        class: record.class,
        ttl: record.ttl,
        rdata,
    })
}

fn over_limit(name: &str, limit: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("AXFR exceeds {name} {limit}; raise it in the secondary block"),
    )
}

fn older_serial() -> io::Error {
    io::Error::other("Primary Server serial is older than the local copy")
}

type Built = (crate::zone::Zone, Option<super::catalog::Catalog>);

fn build(apex: Name, mut records: Vec<ZoneRecord>, want_catalog: bool) -> Result<Built, String> {
    // RFC 5936 §2.2: Sort and remove duplicate RRs without a second full-size index.
    records.sort_unstable_by(|a, b| {
        a.owner
            .cmp(&b.owner)
            .then(a.rtype.cmp(&b.rtype))
            .then(a.class.cmp(&b.class))
            .then(a.ttl.cmp(&b.ttl))
            .then(a.rdata.cmp(&b.rdata))
    });
    records.dedup();
    // RFC 9432 §5.1: Parse the catalog from borrowed records before the Zone takes them.
    let catalog = if want_catalog {
        Some(super::catalog::parse(&apex, &records).map_err(str::to_owned)?)
    } else {
        None
    };
    // RFC 1034 §4.3.5: replace the Zone only with a complete, valid transfer.
    let zone = crate::zone::Zone::from_transferred_records(apex, records)?;
    Ok((zone, catalog))
}

async fn transfer_inner(
    shared: &Arc<Shared>,
    zone: &SecondaryZone,
    primary: Option<SocketAddr>,
    mut connection: Option<tokio::net::TcpStream>,
    _transfer: tokio::sync::MutexGuard<'_, ()>,
) -> io::Result<()> {
    let mut error = io::Error::other("no Primary Server");
    let mut addresses = Vec::new();
    if let Some(primary) = primary {
        addresses.push(primary);
    } else {
        for primary in &zone.config.from {
            match tokio::net::lookup_host(primary).await {
                Ok(found) => addresses.extend(found),
                Err(err) => error = err,
            }
        }
    }
    for address in addresses {
        let mut records = Vec::new();
        let mut scratch = Vec::with_capacity(512);
        let mut bytes = 0usize;
        let limits = zone.config.limits;
        let mut on_message = |message: Message<'_>| {
            // RFC 5936 §2.2: Ignore duplicate resource records in an AXFR stream.
            for record in message.answers() {
                // Refuse before allocating once the Zone outgrows its memory budget.
                if records.len() >= limits.max_records {
                    return Err(over_limit("max_records", limits.max_records));
                }
                let item = zone_record(record, &mut scratch)?;
                bytes = bytes.saturating_add(item.owner.as_wire().len() + item.rdata.len());
                if bytes > limits.max_bytes {
                    return Err(over_limit("max_bytes", limits.max_bytes));
                }
                records.push(item);
            }
            Ok(())
        };
        // RFC 5936 §2.1.1: The AXFR client selects the request Message ID.
        let id = random_id();
        // Bound the whole transfer: the per-frame deadline lets a slow Primary Server hold it open.
        let result = tokio::time::timeout(limits.timeout, async {
            match connection.take() {
                Some(socket) => {
                    pharos_server::transfer::axfr_on_connection(
                        socket,
                        address,
                        &zone.config.apex,
                        id,
                        Duration::from_secs(5),
                        &mut on_message,
                    )
                    .await
                }
                None => {
                    pharos_server::transfer::axfr(
                        address,
                        &zone.config.apex,
                        id,
                        Duration::from_secs(5),
                        &mut on_message,
                    )
                    .await
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "AXFR exceeded its total deadline",
            ))
        });
        match result {
            Ok(()) => {
                // RFC 1982 §3.2: never replace a Zone with one whose serial is not newer.
                let local = zone.current.load().as_ref().and_then(|zone| zone.serial());
                let fetched = records
                    .first()
                    .filter(|record| record.rtype == Type::SOA)
                    .and_then(|record| soa_field(&record.rdata, 0));
                if let (Some(local), Some(fetched)) = (local, fetched)
                    && serial_at_least(local, fetched)
                    && !zone.expired.load(Ordering::Relaxed)
                {
                    // RFC 1982 §3.2: only an equal serial confirms the copy.
                    if local == fetched {
                        confirm(zone, None);
                        return Ok(());
                    }
                    error = older_serial();
                    continue;
                }
                let apex = zone.config.apex.clone();
                let want_catalog = zone.config.catalog.is_some();
                // Sorting and indexing a large Zone would stall the async worker's other tasks.
                // RFC 1035 §6.1.1: Build refreshed Zone snapshots away from query-serving tasks.
                let built = tokio::task::spawn_blocking(move || build(apex, records, want_catalog))
                    .await
                    .map_err(io::Error::other);
                let (next, catalog) = match built {
                    Ok(Ok(built)) => built,
                    // RFC 9432 §4.1: Invalidate a broken catalog to block member changes.
                    Ok(Err(err)) => {
                        if want_catalog {
                            super::catalog::invalidate(shared, zone);
                        }
                        error = io::Error::other(err);
                        continue;
                    }
                    Err(err) => {
                        error = err;
                        continue;
                    }
                };
                confirm(zone, Some(Arc::new(next)));
                if let Some(catalog) = catalog {
                    super::catalog::apply(shared, zone, catalog);
                }
                #[cfg(feature = "plugin-transfer")]
                if let Some(notifier) = shared.notifier.get() {
                    // RFC 1996 §3.1: notify downstream Secondary Servers after a transfer.
                    // RFC 1996 §4.2: Forward NOTIFY only after the Zone transfer succeeds.
                    if let Err(err) = notifier.notify(&zone.config.apex).await {
                        pharos_server::logging::log(
                            "WARN",
                            "secondary",
                            &format!("NOTIFY {}: {err}", zone.config.apex),
                        );
                    }
                }
                return Ok(());
            }
            Err(err) => error = err,
        }
    }
    Err(error)
}

// RFC 1034 §4.3.5: poll the primary SOA serial to detect Zone changes.
pub(super) async fn should_transfer(
    zone: &SecondaryZone,
) -> io::Result<Option<(SocketAddr, tokio::net::TcpStream)>> {
    let mut error = None;
    for primary in &zone.config.from {
        match tokio::net::lookup_host(primary).await {
            Ok(addresses) => {
                for address in addresses {
                    match should_transfer_at(zone, address).await {
                        Ok((true, socket)) => return Ok(Some((address, socket))),
                        Ok((false, _)) => return Ok(None),
                        Err(err) => error = Some(err),
                    }
                }
            }
            Err(err) => error = Some(err),
        }
    }
    error.map_or(Ok(None), Err)
}

pub(super) async fn should_transfer_from(
    zone: &SecondaryZone,
    primary: SocketAddr,
) -> io::Result<Option<tokio::net::TcpStream>> {
    should_transfer_at(zone, primary)
        .await
        .map(|(changed, socket)| changed.then_some(socket))
}

// RFC 9103 §6.3.1: Return the SOA-check socket only when a transfer is needed.
async fn should_transfer_at(
    zone: &SecondaryZone,
    primary: SocketAddr,
) -> io::Result<(bool, tokio::net::TcpStream)> {
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut socket = tokio::net::TcpStream::connect(primary).await?;
        let mut query = Vec::with_capacity(512);
        let id = random_id();
        let mut builder = MessageBuilder::new(&mut query, 512, id, 0).map_err(io::Error::other)?;
        builder
            // RFC 1035 §4.1.2: The Question section carries QNAME, QTYPE, and QCLASS.
            .question(
                NameRef::parse(zone.config.apex.as_wire(), 0).map_err(io::Error::other)?,
                Type::SOA,
                Class::IN,
            )
            .map_err(io::Error::other)?;
        let _ = builder.finish();
        // RFC 1035 §4.2.2: TCP DNS messages use a two-octet length prefix.
        pharos_server::write_tcp_frame(&mut socket, &query).await?;
        let len = socket.read_u16().await?;
        let mut response = vec![0; usize::from(len)];
        socket.read_exact(&mut response).await?;
        let message = Message::parse(&response).map_err(io::Error::other)?;
        // RFC 1035 §4.1.1: A Response carries the Query ID and opcode.
        // RFC 5452 §4.2: Match every Question field before using the SOA answer.
        if message.id() != id
            || message.flags() & 0xf800 != 0x8000
            || message.question_count() != 1
            || message.questions().next().is_none_or(|question| {
                question.name != zone.config.apex
                    || question.qtype != Type::SOA
                    || question.qclass != Class::IN
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOA Response does not match Query",
            ));
        }
        if message.rcode() != Rcode::NOERROR {
            // RFC 1034 §4.3.5: A failed SOA check must enter the RETRY state.
            return Err(io::Error::other("SOA check returned non-NOERROR"));
        }
        for answer in message.answers() {
            if answer.name == zone.config.apex
                && answer.class == Class::IN
                && let Ok(pharos_proto::Rdata::Soa { serial, .. }) = answer.data()
            {
                let local = zone.current.load().as_ref().and_then(|zone| zone.serial());
                let changed = match local {
                    // RFC 1034 §4.3.5: A successful unchanged SOA check renews this secondary copy.
                    // A newer serial does not: RFC 1035 §3.3.13 makes EXPIRE an upper limit until the transfer completes.
                    Some(local) if local == serial => {
                        confirm(zone, None);
                        false
                    }
                    // RFC 1982 §3.2: an older serial confirms nothing, so the check failed.
                    // RFC 1034 §4.3.5: an expired copy is obsolete; take whatever the Primary holds.
                    Some(local)
                        if serial_at_least(local, serial)
                            && !zone.expired.load(Ordering::Relaxed) =>
                    {
                        return Err(older_serial());
                    }
                    // RFC 1996 §3.11: Compare the master SOA serial after NOTIFY.
                    _ => true,
                };
                return Ok((changed, socket));
            }
        }
        Err(io::Error::other("SOA Response has no apex SOA"))
    })
    .await;
    result.map_err(|err| io::Error::new(io::ErrorKind::TimedOut, err))?
}

// RFC 1035 §3.3.13: SOA RDATA ends with SERIAL, REFRESH, RETRY, EXPIRE and MINIMUM.
fn soa_field(rdata: &[u8], offset: usize) -> Option<u32> {
    let tail = rdata.get(rdata.len().checked_sub(20)? + offset..)?;
    Some(u32::from_be_bytes(tail.get(..4)?.try_into().ok()?))
}

// RFC 1035 §3.3.13: SOA supplies refresh, retry and expire intervals.
pub(super) fn timers(zone: &SecondaryZone) -> (Duration, Duration, Duration) {
    let current = zone.current.load();
    let soa = current
        .as_ref()
        .and_then(|zone| zone.records().iter().find(|rr| rr.rtype == Type::SOA));
    let value = |offset: usize| {
        // RFC 1034 §4.3.5: shortcut: 1s floor avoids hot polling; upgrade once a bounded zero-timer policy exists (conf/secondary #98).
        soa.and_then(|rr| soa_field(&rr.rdata, offset))
            .unwrap_or(1)
            .max(1)
    };
    (
        // RFC 1035 §6.1.3: Use 32-bit second counts for Zone refresh, retry and expire timers.
        Duration::from_secs(u64::from(value(4))),
        Duration::from_secs(u64::from(value(8))),
        Duration::from_secs(u64::from(value(12))),
    )
}

// RFC 1034 §4.3.5; RFC 1996 §3.11: a check or transfer confirming the copy restarts EXPIRE, NOTIFY ones too.
// The `expire_at` lock keeps the copy, its deadline and `expired` one state.
pub(super) fn confirm(zone: &SecondaryZone, next: Option<Arc<crate::zone::Zone>>) {
    let mut expire_at = zone.expire_at.lock().unwrap();
    if let Some(next) = next {
        // RFC 1035 §6.1.2: Publish a complete refreshed Zone snapshot atomically.
        zone.current.store(Some(next));
    }
    let expire = timers(zone).2;
    *expire_at = tokio::time::Instant::now() + expire;
    zone.expired.store(false, Ordering::Relaxed);
    zone.confirmed.notify_one();
}

// RFC 1034 §4.3.5: a migrated copy keeps its deadline and expiry.
pub(super) fn preserve(old: &SecondaryZone, new: &SecondaryZone) {
    let expire_at = old.expire_at.lock().unwrap();
    new.current.store(old.current.load_full());
    new.expired
        .store(old.expired.load(Ordering::Relaxed), Ordering::Relaxed);
    *new.expire_at.lock().unwrap() = *expire_at;
}

/// Expire a copy that is due; otherwise return its deadline.
pub(super) fn expire_if_due(zone: &SecondaryZone) -> Option<tokio::time::Instant> {
    let expire_at = zone.expire_at.lock().unwrap();
    zone.current.load().as_ref()?;
    if tokio::time::Instant::now() < *expire_at {
        return Some(*expire_at);
    }
    zone.expired.store(true, Ordering::Relaxed);
    None
}

// RFC 1035 §3.3.13: EXPIRE is an upper limit, so its timer runs beside the refresh loop and its work in flight.
async fn expire(zone: &SecondaryZone) {
    loop {
        match expire_if_due(zone) {
            Some(deadline) => tokio::select! {
                () = tokio::time::sleep_until(deadline) => {}
                () = zone.confirmed.notified() => {}
            },
            None => zone.confirmed.notified().await,
        }
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) async fn run(shared: Arc<Shared>, zone: Arc<SecondaryZone>) {
    tokio::join!(expire(&zone), refresh(&shared, &zone));
}

// RFC 5936 §1.2: maintain zone coherence through periodic AXFR and NOTIFY-triggered transfers.
async fn refresh(shared: &Arc<Shared>, zone: &Arc<SecondaryZone>) {
    let notify_shared = Arc::clone(shared);
    let notify_zone = Arc::clone(zone);
    let _notify_task = AbortOnDrop(tokio::spawn(async move {
        loop {
            notify_zone.notify.notified().await;
            let Some(source) = notify_zone.notify_source.lock().unwrap().take() else {
                continue;
            };
            // RFC 1996 §4.4: Defer duplicate NOTIFY work until current check completes.
            // RFC 1996 §3.11: Query and transfer from the master that sent NOTIFY.
            let transfer = notify_zone.transfer_lock.lock().await;
            // RFC 1996 §3.7: Query the NOTIFY source's SOA before deciding whether to transfer.
            let failed = match should_transfer_from(&notify_zone, source).await {
                Ok(Some(socket)) => transfer_on_connection(
                    &notify_shared,
                    &notify_zone,
                    source,
                    socket,
                    Some(transfer),
                )
                .await
                .inspect_err(|error| {
                    pharos_server::logging::log(
                        "WARN",
                        "secondary",
                        &format!("NOTIFY transfer {}: {error}", notify_zone.config.apex),
                    );
                })
                .is_err(),
                Ok(None) => {
                    drop(transfer);
                    false
                }
                Err(error) => {
                    drop(transfer);
                    pharos_server::logging::log(
                        "WARN",
                        "secondary",
                        &format!("NOTIFY check {}: {error}", notify_zone.config.apex),
                    );
                    true
                }
            };
            if failed {
                // RFC 1996 §3.11: a NOTIFY acts as an expired REFRESH; a failed one enters RETRY (RFC 1034 §4.3.5).
                notify_zone.retry.notify_one();
            }
        }
    }));
    let mut delay = Duration::from_millis(250);
    // RFC 9432 §5.1: Retry transfers so catalog processing resumes after success.
    loop {
        let kept = zone.current.load().is_some();
        // RFC 1034 §4.3.5: a copy kept over a Restart or migration is transferred only if the serial changed.
        let result = if kept {
            match should_transfer(zone).await {
                Ok(Some((primary, socket))) => {
                    transfer_on_connection(shared, zone, primary, socket, None).await
                }
                checked => checked.map(drop),
            }
        } else {
            transfer(shared, zone).await
        };
        let Err(error) = result else { break };
        // RFC 1035 §3.3.13: a kept copy backs off up to RETRY, so a short outage ends soon after a Restart.
        let limit = if zone.current.load().is_some() {
            timers(zone).1
        } else {
            Duration::from_secs(10)
        };
        let wait = delay.min(limit);
        // RFC 9432 §5.1: Log transfer failures with errors to identify broken catalogs.
        pharos_server::logging::log(
            "WARN",
            "secondary",
            &format!(
                "Transfer {} failed; retrying in {wait:?}: {error}",
                zone.config.apex
            ),
        );
        tokio::time::sleep(wait).await;
        delay = (delay * 2).min(limit);
    }
    'restart: loop {
        let (refresh, retry, _) = timers(zone);
        // RFC 1034 §4.3.5: wait REFRESH before checking for a new serial.
        let mut next = tokio::time::Instant::now() + refresh;
        let mut retry_active = false;
        loop {
            let jitter = tokio::select! {
                _ = tokio::time::sleep_until(next) => if retry_active { 2000 } else { 5000 },
                _ = zone.retry.notified() => {
                    // RFC 1035 §3.3.13: RETRY elapses after the failure; a later NOTIFY does not postpone it.
                    if !retry_active {
                        retry_active = true;
                        next = tokio::time::Instant::now() + retry;
                    }
                    continue;
                }
            };
            if jitter > 0 {
                tokio::time::sleep(Duration::from_millis(u64::from(random_delay(jitter)))).await;
            }
            match should_transfer(zone).await {
                Ok(Some((primary, socket))) => {
                    // RFC 9103 §6.3.1: Reuse the checked socket when the Zone lock is available.
                    match transfer_on_connection(shared, zone, primary, socket, None).await {
                        Ok(()) => continue 'restart,
                        Err(error) => pharos_server::logging::log(
                            "WARN",
                            "secondary",
                            &format!("Transfer {}: {error}", zone.config.apex),
                        ),
                    }
                }
                Ok(None) => continue 'restart,
                Err(error) => pharos_server::logging::log(
                    "WARN",
                    "secondary",
                    &format!("SOA check {}: {error}", zone.config.apex),
                ),
            }
            // RFC 1034 §4.3.5: start the next check RETRY seconds after this failure.
            retry_active = true;
            next = tokio::time::Instant::now() + retry;
        }
    }
}
