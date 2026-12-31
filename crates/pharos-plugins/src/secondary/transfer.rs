use super::*;
use crate::transfer::{Transfer, TransferRequest, Transferer};
use pharos_server::{Error, Stream};

impl Transferer for Secondary {
    fn bind_transfer(&self, transfer: Option<&Transfer>) {
        self.shared.notifier.bind(transfer);
    }

    fn transfer(&self, request: TransferRequest<'_>) -> Result<Option<Stream>, Error> {
        let zones = self.shared.zones.load();
        let Some(zone) = zones.iter().find(|zone| {
            NameRef::parse(zone.config.apex.as_wire(), 0).is_ok_and(|apex| apex == request.zone)
        }) else {
            return Ok(None);
        };
        // RFC 1034 §4.3.5: an expired copy is obsolete, so it is not transferred onwards.
        let snapshot = zone
            .current
            .load_full()
            .filter(|_| !zone.expired.load(Ordering::Relaxed))
            .ok_or(Error::InvalidQuery)?;
        // RFC 1995 §4: Delegate IXFR response generation to the Zone snapshot.
        Ok(Some(snapshot.transfer(request)?))
    }
}
