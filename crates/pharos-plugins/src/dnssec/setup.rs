use std::path::{Path, PathBuf};

use pharos_corefile::{BlockContext, Cursor, Error};
use pharos_dnssec::{keys::KeyPair, sign::SigningKey};
use pharos_proto::Name;

use super::Dnssec;

pub(crate) fn setup(
    cursor: &mut Cursor<'_>,
    block: &mut BlockContext<crate::Chain>,
) -> Result<(), Error> {
    cursor.next();
    let args = cursor.remaining_args();
    let server_domains = block
        .keys()
        .iter()
        .map(|key| key.domain.as_str())
        .collect::<Vec<_>>();
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    let domains = pharos_corefile::origins_from_args_or_server_block(&args, &server_domains);
    let root: Name = ".".parse().expect("root name");
    let zones: Vec<Name> = domains
        .iter()
        .map(|domain| Name::parse(domain, &root).map_err(|_| cursor.error("invalid dnssec domain")))
        .collect::<Result<_, _>>()?;
    let mut keys = Vec::new();
    let mut capacity: isize = 10_000;
    while cursor.next_block() {
        match cursor.val() {
            "cache_capacity" => {
                let args = cursor.remaining_args();
                capacity = args
                    .first()
                    .ok_or_else(|| cursor.arg_err())?
                    .parse()
                    .map_err(|_| cursor.error("invalid cache capacity"))?;
            }
            "key" => {
                let args = cursor.remaining_args();
                let kind = args.first().ok_or_else(|| cursor.arg_err())?;
                match kind.as_str() {
                    "file" | "aws_secretsmanager" => {
                        if args.len() < 2 {
                            return Err(cursor.arg_err());
                        }
                        for name in &args[1..] {
                            let key = if kind == "file" {
                                let base = name
                                    .strip_suffix(".key")
                                    .or_else(|| name.strip_suffix(".private"))
                                    .unwrap_or(name);
                                let base = crate::resolve_path(
                                    PathBuf::from(base),
                                    crate::root_path(&block.config),
                                );
                                load_file(&base).map_err(|err| cursor.error(err))?
                            } else {
                                #[cfg(feature = "dnssec-aws")]
                                {
                                    super::aws::load(name).map_err(|err| cursor.error(err))?
                                }
                                #[cfg(not(feature = "dnssec-aws"))]
                                {
                                    return Err(cursor.error(
                                        "aws_secretsmanager requires the dnssec-aws feature",
                                    ));
                                }
                            };
                            keys.push(key);
                        }
                    }
                    _ => {}
                }
            }
            _ => return Err(cursor.error("unknown dnssec property")),
        }
    }
    // RFC 4033 §3.1: Bind each signing key to the zone identified by its DNSKEY owner.
    for key in &keys {
        // RFC 4035 §2.1: A key that signs zone data MUST have the Zone Key bit set.
        if key.public.flags & 0x0100 == 0 {
            return Err(cursor.error("DNSKEY Zone Key bit must be set"));
        }
        // RFC 4035 §2.1: A zone key signs only authoritative RRsets in its zone.
        if !zones.iter().any(|zone| zone == &key.public.owner) {
            return Err(cursor.error("DNSKEY owner must match a configured DNSSEC zone"));
        }
    }
    // RFC 4035 §2.1: Prepare private keys used to sign this zone's authoritative RRsets.
    let signers = keys
        .iter()
        .map(|key| {
            let der = key
                .private
                .to_pkcs8_der()
                .map_err(|error| cursor.error(error.to_string()))?;
            SigningKey::from_pkcs8(key.public.algorithm, &der)
                .map_err(|error| cursor.error(error.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    // RFC 4034 §2.1: DNSKEY RDATA is flags, protocol, algorithm, then the public key.
    let public = keys
        .iter()
        .map(|key| {
            let mut data = key.public.flags.to_be_bytes().to_vec();
            data.extend_from_slice(&[key.public.protocol, key.public.algorithm]);
            data.extend_from_slice(&key.public.public_key);
            data
        })
        .collect();
    block.config.dnssec = Some(Dnssec {
        zones,
        keys,
        signers,
        public,
        // CoreDNS plugin/pkg/cache: 256 shards each have at least four entries.
        capacity: ((capacity / 256).max(4) as usize) * 256,
        cache: Default::default(),
        metrics: Vec::new(),
    });
    Ok(())
}

fn load_file(base: &Path) -> Result<KeyPair, String> {
    let mut public = base.as_os_str().to_os_string();
    public.push(".key");
    let mut private = base.as_os_str().to_os_string();
    private.push(".private");
    KeyPair::from_files(public, private).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use pharos_corefile::{configure, parse};
    use std::{path::PathBuf, process};

    struct TempKeyFiles {
        key: PathBuf,
        private: PathBuf,
    }

    impl Drop for TempKeyFiles {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.key);
            let _ = std::fs::remove_file(&self.private);
        }
    }

    #[test]
    fn keeps_a_key_bound_to_its_zone_in_multi_zone_setup() {
        let base = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
        );
        let text = format!("miek.nl example.org {{\n dnssec {{\n key file {base}\n }}\n}}");
        let blocks = parse("Corefile", &text).unwrap();
        let chain = configure::<crate::Chain>(&blocks, crate::directives()).unwrap();
        let dnssec = chain[0].config.dnssec.as_ref().unwrap();
        assert_eq!(dnssec.zones.len(), 2);
        assert_eq!(dnssec.keys.len(), 1);
        assert_eq!(dnssec.keys[0].public.owner.to_string(), "miek.nl.");
    }

    #[test]
    fn rejects_key_without_zone_key_bit_and_key_outside_configured_zone() {
        let source = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/dnssec/Kmiek.nl.+013+59725"
        );
        let base =
            std::env::temp_dir().join(format!("pharos-dnssec-invalid-key-{}", process::id()));
        let files = TempKeyFiles {
            key: base.with_extension("key"),
            private: base.with_extension("private"),
        };
        let key = std::fs::read_to_string(format!("{source}.key")).unwrap();
        let private = std::fs::read_to_string(format!("{source}.private")).unwrap();
        std::fs::write(&files.private, private).unwrap();
        for (zone, key_text, expected) in [
            ("miek.nl", key.replace("257 3 13", "1 3 13"), "Zone Key"),
            ("example.org", key.clone(), "configured DNSSEC zone"),
        ] {
            std::fs::write(&files.key, key_text).unwrap();
            let text = format!(
                "{zone} {{\n dnssec {{\n key file {}\n }}\n}}",
                base.display()
            );
            let result =
                configure::<crate::Chain>(&parse("Corefile", &text).unwrap(), crate::directives());
            let error = result.unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn cache_capacity_matches_coredns_effective_shard_capacity() {
        let minimum = isize::MIN.to_string();
        for (input, expected) in [
            (minimum.as_str(), 1024),
            ("-1", 1024),
            ("0", 1024),
            ("500", 1024),
            ("1024", 1024),
            ("1279", 1024),
            ("1280", 1280),
        ] {
            let text = format!("example.org {{\n dnssec {{\n cache_capacity {input}\n }}\n}}");
            let blocks = parse("Corefile", &text).unwrap();
            let chain = configure::<crate::Chain>(&blocks, crate::directives()).unwrap();
            assert_eq!(
                chain[0].config.dnssec.as_ref().unwrap().capacity,
                expected,
                "{input}"
            );
        }
    }
}
