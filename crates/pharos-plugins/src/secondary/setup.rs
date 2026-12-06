use pharos_corefile::{Cursor, Error, origins_from_args_or_server_block};
use pharos_proto::Name;

pub(crate) fn setup(
    cursor: &mut Cursor<'_>,
    block: &mut pharos_corefile::BlockContext<crate::Chain>,
) -> Result<(), Error> {
    let domains = block
        .keys()
        .iter()
        .map(|key| key.domain.as_str())
        .collect::<Vec<_>>();
    let secondary = super::Secondary::parse(cursor, &domains)?;
    secondary.register_hooks(&mut block.config.lifecycle);
    block.config.secondary = Some(secondary);
    Ok(())
}

pub(super) fn parse(
    cursor: &mut Cursor<'_>,
    domains: &[&str],
) -> Result<(Vec<super::ZoneConfig>, Vec<Name>), Error> {
    let mut zones = Vec::new();
    let mut fallthrough = Vec::new();
    while cursor.next() {
        let args = cursor.remaining_args();
        let origins = origins_from_args_or_server_block(
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            domains,
        );
        let mut from = Vec::new();
        let mut catalog: Option<Vec<Name>> = None;
        let mut has_transfer = false;
        let mut limits = super::TransferLimits::default();
        while cursor.next_block() {
            let option = cursor.val().to_owned();
            let args = cursor.remaining_args();
            match option.as_str() {
                "transfer" => {
                    if args.first().map(String::as_str) != Some("from") || args.len() < 2 {
                        return Err(cursor.arg_err());
                    }
                    has_transfer = true;
                    for address in &args[1..] {
                        from.push(normalize_address(address).ok_or_else(|| cursor.arg_err())?);
                    }
                }
                // RFC 9432 §6: Configure each consumer manually with its catalog option.
                "catalog" => {
                    // RFC 9432 §7: Require an admissible suffix scope for catalog members.
                    if args.is_empty() {
                        return Err(cursor.arg_err());
                    }
                    let names = args
                        .iter()
                        .map(|arg| {
                            let names = origins_from_args_or_server_block(&[arg.as_str()], &[]);
                            names
                                .into_iter()
                                .next()
                                .and_then(|name| name.parse().ok())
                                .ok_or_else(|| cursor.arg_err())
                        })
                        .collect::<Result<Vec<Name>, Error>>()?;
                    match &mut catalog {
                        Some(existing) => {
                            for name in names {
                                if !existing.contains(&name) {
                                    existing.push(name);
                                }
                            }
                        }
                        None => catalog = Some(names),
                    }
                }
                // Pharos extension: bound memory used by one AXFR.
                "max_records" | "max_bytes" => {
                    let [value] = args.as_slice() else {
                        return Err(cursor.arg_err());
                    };
                    let value = value
                        .parse::<usize>()
                        .ok()
                        .filter(|value| *value > 0)
                        .ok_or_else(|| cursor.arg_err())?;
                    if option == "max_records" {
                        limits.max_records = value;
                    } else {
                        limits.max_bytes = value;
                    }
                }
                "fallthrough" => {
                    fallthrough.clear();
                    let names = if args.is_empty() {
                        vec![".".to_owned()]
                    } else {
                        origins_from_args_or_server_block(
                            &args.iter().map(String::as_str).collect::<Vec<_>>(),
                            &[],
                        )
                    };
                    for name in names {
                        fallthrough.push(name.parse().map_err(|_| cursor.arg_err())?);
                    }
                }
                _ => return Err(cursor.error(format!("unknown property '{option}'"))),
            }
        }
        if !has_transfer {
            return Err(cursor.error("secondary zones require a transfer from property"));
        }
        for origin in origins {
            let apex = origin.parse().map_err(|_| cursor.error("invalid Zone"))?;
            zones.retain(|zone: &super::ZoneConfig| zone.apex != apex);
            zones.push(super::ZoneConfig {
                apex,
                from: from.clone(),
                catalog: catalog.clone(),
                limits,
            });
        }
    }
    Ok((zones, fallthrough))
}

fn normalize_address(value: &str) -> Option<String> {
    if let Ok(ip) = value.parse::<std::net::IpAddr>() {
        return Some(match ip {
            std::net::IpAddr::V4(_) => format!("{value}:53"),
            std::net::IpAddr::V6(_) => format!("[{value}]:53"),
        });
    }
    // RFC 4007 §11.2: Preserve the scoped IPv6 zone identifier in the Primary endpoint.
    if let Some((host, _)) = value.rsplit_once('%')
        && host.parse::<std::net::Ipv6Addr>().is_ok()
    {
        return Some(format!("[{value}]:53"));
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        (host, rest.strip_prefix(':')?)
    } else {
        value.rsplit_once(':')?
    };
    host.split('%').next()?.parse::<std::net::IpAddr>().ok()?;
    let port = if port.is_empty() { "53" } else { port };
    // RFC 5952 §6: Normalize IPv6 endpoints to bracketed address-and-port syntax.
    Some(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}
