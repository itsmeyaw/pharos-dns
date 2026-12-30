use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
    hash::BuildHasher,
    io::{BufReader, Read},
    net::IpAddr,
};

use pharos_proto::Name;

#[derive(Debug, Default)]
pub(super) struct Map {
    pub(super) v4: HashMap<Vec<u8>, Vec<IpAddr>>,
    pub(super) v6: HashMap<Vec<u8>, Vec<IpAddr>>,
    pub(super) reverse: HashMap<IpAddr, Vec<Name>>,
    // Parents of host names, and PTR owners with their parents. Hashes only, to keep big block
    // lists small: a collision, which also ends `insert_existing` early, can turn one NXDOMAIN
    // into NODATA or the reverse.
    existing: HashSet<u64>,
}

impl Map {
    pub(super) fn len(&self) -> usize {
        self.v4
            .values()
            .chain(self.v6.values())
            .map(Vec::len)
            .sum::<usize>()
            + self.reverse.values().map(Vec::len).sum::<usize>()
    }
    pub(super) fn parse(
        input: impl Read,
        domains: &[Name],
        auto_reverse: bool,
        source: &str,
    ) -> Self {
        const INVALID_NAME_LOG_LIMIT: usize = 10;
        let mut map = Self::default();
        let mut field = Vec::new();
        let mut oversized = false;
        let mut index = 0;
        let mut line = 1;
        let mut comment = false;
        let mut address = None;
        let mut invalid_names = 0;
        for result in BufReader::new(input)
            .bytes()
            .chain(std::iter::once(Ok(b'\n')))
        {
            let byte = match result {
                Ok(byte) => byte,
                Err(error) => {
                    pharos_server::logging::log(
                        "ERROR",
                        "hosts",
                        &format!("Failed to parse {source}: {error}"),
                    );
                    break;
                }
            };
            if !comment && byte == b'#' {
                comment = true;
            }
            if matches!(byte, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r') || comment {
                if !field.is_empty() || oversized {
                    index += 1;
                    if oversized {
                        pharos_server::logging::log(
                            "ERROR",
                            "hosts",
                            &format!(
                                "{source}, line {line}: {} longer than 1024 bytes, dropping {}",
                                if index == 1 { "address" } else { "name" },
                                if index == 1 { "the line" } else { "the name" }
                            ),
                        );
                    } else if index == 1 {
                        // RFC 4291 §2.2: IPv6 uses conventional textual address forms.
                        address = std::str::from_utf8(&field)
                            .ok()
                            // RFC 4007 §11.2: Zone identifiers are local and never sent on wire.
                            .and_then(|s| s.split('%').next())
                            .and_then(|s| s.parse::<IpAddr>().ok())
                            .map(|ip| match ip {
                                // RFC 4291 §2.5.5.2: Use embedded IPv4 from IPv4-mapped IPv6.
                                IpAddr::V6(ip) => {
                                    ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4)
                                }
                                ip => ip,
                            });
                    } else if let Some(ip) = address {
                        // RFC 4343 §2.1: Report host names whose ASCII presentation is invalid.
                        if let Err(reason) = map.add(&field, ip, domains, auto_reverse) {
                            if invalid_names < INVALID_NAME_LOG_LIMIT {
                                let skipped = String::from_utf8_lossy(&field);
                                pharos_server::logging::log(
                                    "ERROR",
                                    "hosts",
                                    &format!(
                                        "{source}, line {line}: {reason}, skipping name {skipped:?}"
                                    ),
                                );
                            }
                            invalid_names += 1;
                        }
                    }
                    field.clear();
                    oversized = false;
                }
                if byte == b'\n' {
                    index = 0;
                    address = None;
                    comment = false;
                    line += 1;
                }
            } else if !oversized {
                if field.len() == 1024 {
                    field.clear();
                    oversized = true;
                } else {
                    field.push(byte);
                }
            }
        }
        if invalid_names > INVALID_NAME_LOG_LIMIT {
            pharos_server::logging::log(
                "ERROR",
                "hosts",
                &format!(
                    "{source}: skipped {invalid_names} invalid names; suppressed {} further entries",
                    invalid_names - INVALID_NAME_LOG_LIMIT
                ),
            );
        }
        map
    }

    fn add(
        &mut self,
        field: &[u8],
        ip: IpAddr,
        domains: &[Name],
        auto_reverse: bool,
    ) -> Result<(), &'static str> {
        let text = std::str::from_utf8(field).map_err(|_| "invalid UTF-8 host name")?;
        // RFC 4343 §3: DNS name lookup compares ASCII letters case-insensitively.
        let text = text.to_ascii_lowercase();
        let text = if text.ends_with('.') {
            text
        } else {
            format!("{text}.")
        };
        // RFC 4343 §2.1: DNS presentation requires escapes for non-ASCII label octets.
        let name = text
            .parse::<Name>()
            .map_err(|_| "invalid DNS presentation name")?;
        // RFC 1034 §3.1: a subdomain is contained within its parent domain.
        if !domains.iter().any(|domain| name.is_subdomain_of(domain)) {
            return Ok(());
        }
        let wildcard = text.starts_with("*.");
        let key = name.as_wire().to_ascii_lowercase();
        // RFC 8020 §3.1: every ancestor of an owner name exists.
        if let Some(&len) = key.first()
            && len > 0
        {
            self.insert_existing(&key[1 + usize::from(len)..]);
        }
        match ip {
            IpAddr::V4(_) => self.v4.entry(key).or_default().push(ip),
            IpAddr::V6(_) => self.v6.entry(key).or_default().push(ip),
        }
        if auto_reverse && !wildcard {
            // RFC 8020 §3.1: the PTR owner and its ancestors exist too.
            if !self.reverse.contains_key(&ip)
                && let Some(owner) = reverse_name(ip)
                && domains.iter().any(|domain| owner.is_subdomain_of(domain))
            {
                self.insert_existing(owner.as_wire());
            }
            self.reverse.entry(ip).or_default().push(name);
        }
        Ok(())
    }

    fn insert_existing(&mut self, mut key: &[u8]) {
        // A hash already present means its ancestors are present as well.
        while self.existing.insert(self.existing.hasher().hash_one(key)) && key[0] != 0 {
            key = &key[1 + usize::from(key[0])..];
        }
    }

    pub(super) fn exists(&self, key: &[u8]) -> bool {
        self.existing
            .contains(&self.existing.hasher().hash_one(key))
    }

    pub(super) fn lookup_key(&self, key: &[u8], v4: bool) -> &[IpAddr] {
        let map = if v4 { &self.v4 } else { &self.v6 };
        if let Some(ips) = map.get(key) {
            return ips;
        }
        let Some(&len) = key.first() else { return &[] };
        if len == 0 {
            return &[];
        }
        let mut wildcard = [0u8; 255];
        let suffix = &key[1 + usize::from(len)..];
        // RFC 4592 §2.1.1: an asterisk label has wire encoding 0x01 0x2a.
        wildcard[0] = 1;
        wildcard[1] = b'*';
        wildcard[2..2 + suffix.len()].copy_from_slice(suffix);
        map.get(&wildcard[..2 + suffix.len()])
            .map_or(&[], Vec::as_slice)
    }

    #[cfg(test)]
    fn lookup(&self, text: &str, v4: bool) -> &[IpAddr] {
        let name: Name = text.parse().unwrap();
        self.lookup_key(&name.as_wire().to_ascii_lowercase(), v4)
    }
}

// RFC 1035 §3.5 and RFC 3596 §2.5: the owner name of an address's PTR records.
fn reverse_name(ip: IpAddr) -> Option<Name> {
    let mut text = String::with_capacity(73);
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            write!(text, "{d}.{c}.{b}.{a}.in-addr.arpa.").ok()?;
        }
        IpAddr::V6(ip) => {
            for byte in ip.octets().iter().rev() {
                write!(text, "{:x}.{:x}.", byte & 15, byte >> 4).ok()?;
            }
            text.push_str("ip6.arpa.");
        }
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests;
