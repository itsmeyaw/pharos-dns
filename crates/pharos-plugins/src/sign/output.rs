use std::{
    fmt::Write as _,
    fs::{File, OpenOptions},
    io::{BufReader, ErrorKind, Write as _},
    path::Path,
};

use pharos_dnssec::digest::signature_valid_at;
use pharos_proto::{
    Name, Rdata, Type,
    zone::{ZoneParser, ZoneRecord},
};

fn read(path: &Path, file: File) -> ZoneParser<BufReader<File>> {
    let root: Name = ".".parse().expect("root");
    let mut parser = ZoneParser::new(BufReader::new(file), root, path.to_string_lossy());
    parser.set_include_allowed(true);
    parser
}

/// Whether `path` holds signatures, or cannot be read far enough to tell.
pub(super) fn may_be_signed(path: &Path) -> bool {
    match File::open(path) {
        Ok(file) => {
            read(path, file).any(|record| record.map_or(true, |record| record.rtype == Type::RRSIG))
        }
        Err(error) => error.kind() != ErrorKind::NotFound,
    }
}

/// Seconds until `path` is due for re-signing: `None` if it is due now, `u32::MAX` if it has no SOA
/// signature that ages.
pub(super) fn due_in(path: &Path, now: u32) -> Option<u32> {
    let file = File::open(path).ok()?;
    let mut due = u32::MAX;
    let mut count = 0;
    for record in read(path, file) {
        let record = record.ok()?;
        if record.rtype == Type::RRSIG {
            let data = record.rdata.get(..18)?;
            if data[..2] != Type::SOA.0.to_be_bytes() {
                continue;
            }
            let expiration = u32::from_be_bytes(data[8..12].try_into().unwrap());
            let inception = u32::from_be_bytes(data[12..16].try_into().unwrap());
            // RFC 6781 §4.4.2.2: Re-sign when under seven days of validity remain.
            // RFC 4034 §3.1.5; RFC 1982 §3: signature times compare and subtract modulo 2^32.
            if !signature_valid_at(inception, expiration, now) {
                return None;
            }
            let young = (6 * 86400_u32).checked_sub(now.wrapping_sub(inception))?;
            let left = expiration.wrapping_sub(now).checked_sub(7 * 86400)?;
            due = due.min(young).min(left);
        }
        count += 1;
        if count > 100 {
            return None;
        }
    }
    Some(due)
}

pub(super) fn write(directory: &Path, target: &Path, records: &[ZoneRecord]) -> Result<(), String> {
    let mut random = [0u8; 8];
    getrandom::getrandom(&mut random).map_err(|error| error.to_string())?;
    let temp = directory.join(format!("signed-{:016x}", u64::from_ne_bytes(random)));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| error.to_string())?;
        for record in records
            .iter()
            .filter(|rr| rr.rtype == Type::SOA)
            .chain(records.iter().filter(|rr| rr.rtype != Type::SOA))
        {
            // Invalid RDATA has no text form of its own type, so it is written generically below.
            if matches!(record.rtype, Type::CAA | Type::URI)
                && Rdata::parse(record.rtype, &record.rdata).is_ok()
            {
                // RFC 8659 §4 and RFC 7553 §4.4 and §4.5: These fields contain literal octets.
                // CoreDNS writes plain octets as-is and reads backslashes as escapes, so only other octets are escaped.
                let octets = |bytes: &[u8], plain: bool| {
                    if plain {
                        return bytes.iter().map(|&b| char::from(b)).collect::<String>();
                    }
                    let mut text = String::new();
                    for byte in bytes {
                        let _ = write!(text, "\\{byte:03}");
                    }
                    text
                };
                let plain_text = |bytes: &[u8]| {
                    bytes
                        .iter()
                        .all(|&b| matches!(b, b' '..=b'~') && !matches!(b, b'"' | b'\\' | b';'))
                };
                let text = if record.rtype == Type::CAA {
                    let flags = *record.rdata.first().ok_or("truncated CAA")?;
                    let length = usize::from(*record.rdata.get(1).ok_or("truncated CAA")?);
                    let tag = record.rdata.get(2..2 + length).ok_or("truncated CAA tag")?;
                    let value = &record.rdata[2 + length..];
                    format!(
                        "CAA {flags} {} \"{}\"",
                        octets(tag, true),
                        octets(value, plain_text(value))
                    )
                } else {
                    let prefix = record.rdata.get(..4).ok_or("truncated URI")?;
                    let priority = u16::from_be_bytes([prefix[0], prefix[1]]);
                    let weight = u16::from_be_bytes([prefix[2], prefix[3]]);
                    let target = &record.rdata[4..];
                    format!(
                        "URI {priority} {weight} \"{}\"",
                        octets(target, plain_text(target))
                    )
                };
                writeln!(
                    file,
                    "{} {} CLASS{} {text}",
                    record.owner, record.ttl, record.class.0
                )
                .map_err(|error| error.to_string())?;
                continue;
            }
            // RFC 3597 §5: generic RDATA presents arbitrary records as wire-format hexadecimal.
            let mut line = String::new();
            writeln!(
                line,
                "{} {} CLASS{} TYPE{} {}",
                record.owner,
                record.ttl,
                record.class.0,
                record.rtype.0,
                Rdata::Unknown(record.rtype, &record.rdata)
            )
            .map_err(|error| error.to_string())?;
            file.write_all(line.as_bytes())
                .map_err(|error| error.to_string())?;
        }
        file.flush().map_err(|error| error.to_string())?;
        std::fs::rename(&temp, target).map_err(|error| error.to_string())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resign_checks_soa_signature_age_and_expiration() {
        let dir = std::env::temp_dir().join(format!("pharos-sign-resign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("zone");
        // RFC 4034 §3.1.5: the same ages hold when either time is across the 2^32 wrap from `now`.
        for now in [1_600_000_000_u32, u32::MAX - 3600, 3600] {
            let before = |seconds: u32| now.wrapping_sub(seconds);
            let after = |seconds: u32| now.wrapping_add(seconds);
            for (inception, expiration, expected) in [
                (before(86400), after(8 * 86400), Some(86400)),
                (before(6 * 86400), after(7 * 86400), Some(0)),
                (before(6 * 86400 + 1), after(7 * 86400), None),
                (before(86400), after(7 * 86400 - 1), None),
                (after(1), after(8 * 86400), None),
                (before(7 * 86400), after(8 * 86400), None),
                (before(86400), after(6 * 86400), None),
                (before(2 * 86400), before(86400), None),
            ] {
                let mut data = vec![0, 6, 13, 2, 0, 0, 0, 60];
                data.extend_from_slice(&expiration.to_be_bytes());
                data.extend_from_slice(&inception.to_be_bytes());
                data.extend_from_slice(&[0, 1, 0, 1]);
                let record = ZoneRecord {
                    owner: "example.org.".parse().unwrap(),
                    ttl: 60,
                    class: pharos_proto::Class::IN,
                    rtype: Type::RRSIG,
                    rdata: data,
                };
                write(&dir, &path, &[record]).unwrap();
                assert_eq!(
                    due_in(&path, now),
                    expected,
                    "now {now} inception {inception} expiration {expiration}"
                );
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn written_caa_and_uri_preserve_literal_backslashes() {
        let dir = std::env::temp_dir().join(format!("pharos-sign-escapes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("zone");
        let owner: Name = "example.org.".parse().unwrap();
        let records = [
            ZoneRecord {
                owner: owner.clone(),
                ttl: 60,
                class: pharos_proto::Class::IN,
                rtype: Type::CAA,
                rdata: b"\x00\x05issuea\\123z".to_vec(),
            },
            ZoneRecord {
                owner: owner.clone(),
                ttl: 60,
                class: pharos_proto::Class::IN,
                rtype: Type::URI,
                rdata: b"\x00\x01\x00\x02a\\123z".to_vec(),
            },
        ];
        write(&dir, &path, &records).unwrap();
        let parsed: Vec<_> = ZoneParser::new(
            BufReader::new(std::fs::File::open(&path).unwrap()),
            owner,
            path.to_string_lossy(),
        )
        .map(Result::unwrap)
        .collect();
        assert_eq!(parsed, records);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn written_plain_caa_and_uri_match_coredns_text() {
        let dir = std::env::temp_dir().join(format!("pharos-sign-plain-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("zone");
        let owner: Name = "example.org.".parse().unwrap();
        let records = [
            ZoneRecord {
                owner: owner.clone(),
                ttl: 60,
                class: pharos_proto::Class::IN,
                rtype: Type::CAA,
                rdata: b"\x00\x05issueletsencrypt.org".to_vec(),
            },
            ZoneRecord {
                owner: owner.clone(),
                ttl: 60,
                class: pharos_proto::Class::IN,
                rtype: Type::URI,
                rdata: b"\x00\x01\x00\x02https://example.org/".to_vec(),
            },
        ];
        write(&dir, &path, &records).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "example.org. 60 CLASS1 CAA 0 issue \"letsencrypt.org\"\nexample.org. 60 CLASS1 URI 1 2 \"https://example.org/\"\n"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn coredns_resign_scans_at_most_100_records() {
        let dir =
            std::env::temp_dir().join(format!("pharos-sign-resign-limit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("zone");
        let row = "example.org. 60 IN A 192.0.2.1\n";
        std::fs::write(&path, row.repeat(100)).unwrap();
        assert_eq!(due_in(&path, 1_600_000_000), Some(u32::MAX));
        std::fs::write(&path, row.repeat(101)).unwrap();
        assert_eq!(due_in(&path, 1_600_000_000), None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
