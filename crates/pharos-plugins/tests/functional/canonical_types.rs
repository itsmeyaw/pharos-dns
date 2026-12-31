//! Every name-bearing type of RFC 4034 §6.2 signs through both `sign` and `dnssec`.

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use pharos_corefile::{configure, parse};
use pharos_dnssec::denial::Nsec;
use pharos_plugins::{Chain, directives};
use pharos_proto::{
    Class, Message, MessageBuilder, Name, NameRef, Rdata, Section, Type,
    zone::{ZoneParser, ZoneRecord},
};
use pharos_server::{Context, Metadata, Next, Outcome, Phase, Plugin, Protocol, Transport};

#[derive(Clone, Copy)]
enum Part {
    Octets(&'static [u8]),
    /// A name that the canonical form lowercases.
    Folded(&'static str),
    /// A name that the canonical form keeps as written.
    Kept(&'static str),
}
use Part::{Folded, Kept, Octets};

const HOST: Part = Folded("Host.MIEK.nl.");
const MAIL: Part = Folded("Mail.Miek.NL.");

// RFC 4034 §6.2 item 3 as changed by RFC 6840 §5.1, then types it does not list (RFC 3597 §7).
const CASES: &[(u16, &[Part])] = &[
    (2, &[HOST]),                         // NS, at the apex
    (3, &[HOST]),                         // MD
    (4, &[HOST]),                         // MF
    (5, &[HOST]),                         // CNAME
    (6, &[HOST, MAIL, Octets(&[0; 20])]), // SOA
    (7, &[HOST]),                         // MB
    (8, &[HOST]),                         // MG
    (9, &[HOST]),                         // MR
    (12, &[HOST]),                        // PTR
    (13, &[Octets(b"\x03CPU\x02Os")]),    // HINFO
    (14, &[HOST, MAIL]),                  // MINFO
    (15, &[Octets(&[0, 10]), HOST]),      // MX
    (17, &[HOST, MAIL]),                  // RP
    (18, &[Octets(&[0, 1]), HOST]),       // AFSDB
    (21, &[Octets(&[0, 1]), HOST]),       // RT
    (
        24,
        &[
            Octets(&[0, 1, 15, 2, 0, 0, 0, 60, 0, 0, 0, 2, 0, 0, 0, 1, 0, 9]),
            HOST,
            Octets(b"Sig"),
        ],
    ),
    (26, &[Octets(&[0, 10]), HOST, MAIL]),       // PX
    (30, &[HOST, Octets(&[0x40, 0, 0, 0x02])]),  // NXT
    (33, &[Octets(&[0, 1, 0, 2, 0, 53]), HOST]), // SRV
    (35, &[Octets(b"\x00\x01\x00\x02\x01S\x03SIP\x00"), HOST]), // NAPTR
    (36, &[Octets(&[0, 10]), HOST]),             // KX
    (38, &[Octets(b"\x40ABCDEFGH"), HOST]),      // A6 with a prefix name
    (39, &[HOST]),                               // DNAME
    (23, &[Kept("Host.MIEK.nl.")]),              // NSAP-PTR
    (107, &[Octets(&[0, 10]), Kept("Host.MIEK.nl.")]), // LP
    (64, &[Octets(&[0, 1]), Kept("Host.MIEK.nl.")]), // SVCB
    (65280, &[Octets(b"\x03ABC\x00")]),
];

fn rdata(parts: &[Part], canonical: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        match part {
            Octets(octets) => out.extend_from_slice(octets),
            Folded(name) | Kept(name) => {
                let name: Name = name.parse().unwrap();
                if canonical && matches!(part, Folded(_)) {
                    out.extend(name.as_wire().to_ascii_lowercase());
                } else {
                    out.extend_from_slice(name.as_wire());
                }
            }
        }
    }
    out
}

fn owner(rtype: u16) -> Name {
    if matches!(rtype, 2 | 6) {
        "miek.nl.".parse().unwrap()
    } else {
        format!("t{rtype}.miek.nl.").parse().unwrap()
    }
}

const KEY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/dnssec/miek-ed25519-ksk"
);

// RFC 4034 §3.1.8.1: RRSIG fields, then the RR with the Original TTL and its canonical RDATA.
// The expected octets come from `CASES`, not from the serializer under test.
fn verify(rrsig: &[u8], rtype: u16, canonical: &[u8]) {
    let key =
        pharos_dnssec::keys::parse_dnskey(&std::fs::read_to_string(format!("{KEY}.key")).unwrap())
            .unwrap();
    let (prefix, signature) = rrsig.split_at(rrsig.len() - 64);
    let mut data = prefix.to_vec();
    data.extend(owner(rtype).as_wire());
    data.extend(rtype.to_be_bytes());
    data.extend(1_u16.to_be_bytes());
    data.extend(&rrsig[4..8]);
    data.extend((canonical.len() as u16).to_be_bytes());
    data.extend(canonical);
    UnparsedPublicKey::new(&ED25519, &key.public_key)
        .verify(&data, signature)
        .unwrap_or_else(|_| panic!("TYPE{rtype} signature is not over its canonical form"));
}

// Runs `sign` once over a master file of `(type, RDATA)` records and returns the signed Zone.
async fn signed_zone(entries: &[(u16, Vec<u8>)]) -> Vec<ZoneRecord> {
    let directory = tempfile::tempdir().unwrap();
    let mut zone = String::from("$ORIGIN miek.nl.\n$TTL 1H\n");
    for (rtype, raw) in entries {
        let hex: String = raw.iter().map(|byte| format!("{byte:02x}")).collect();
        // RFC 3597 §5: generic RDATA holds any type.
        zone.push_str(&format!(
            "{} IN TYPE{rtype} \\# {} {hex}\n",
            owner(*rtype),
            raw.len()
        ));
    }
    let source = directory.path().join("db.miek.nl");
    std::fs::write(&source, zone).unwrap();
    let text = format!(
        "miek.nl {{\n sign {} {{\n key file {KEY}\n directory {}\n }}\n}}",
        source.display(),
        directory.path().display()
    );
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let lifecycle = &chain[0].config.lifecycle;
    lifecycle.run(Phase::Startup).await.unwrap();
    let path = directory.path().join("db.miek.nl.signed");
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !path.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("signed Zone");
    lifecycle.run(Phase::Shutdown).await.unwrap();
    let records: Vec<_> = ZoneParser::new(
        std::io::BufReader::new(std::fs::File::open(&path).unwrap()),
        "miek.nl.".parse().unwrap(),
        "signed",
    )
    .map(Result::unwrap)
    .collect();
    // `file` must load what `sign` wrote.
    pharos_plugins::zone::Zone::load("miek.nl.".parse().unwrap(), &path).unwrap();
    records
}

fn signature(records: &[ZoneRecord], rtype: u16) -> Option<&ZoneRecord> {
    records.iter().find(|rr| {
        rr.owner == owner(rtype)
            && rr.rtype == Type::RRSIG
            && rr.rdata.starts_with(&rtype.to_be_bytes())
    })
}

#[tokio::test]
async fn sign_covers_every_canonical_name_type() {
    // RFC 1035 §§3.3.4-5: MD and MF are not accepted from a master file.
    let cases = || CASES.iter().filter(|(rtype, _)| !matches!(rtype, 3 | 4));
    let entries: Vec<_> = cases()
        .map(|&(rtype, parts)| (rtype, rdata(parts, false)))
        .collect();
    let records = signed_zone(&entries).await;
    for &(rtype, parts) in cases() {
        let mut canonical = rdata(parts, true);
        if rtype == 6 {
            // `sign` sets the SOA serial.
            let soa = records.iter().find(|rr| rr.rtype == Type::SOA).unwrap();
            canonical.truncate(canonical.len() - 20);
            canonical.extend(&soa.rdata[soa.rdata.len() - 20..]);
        }
        let rrsig = signature(&records, rtype).unwrap_or_else(|| panic!("TYPE{rtype} is unsigned"));
        verify(&rrsig.rdata, rtype, &canonical);
    }
}

// RFC 3597 §7: RDATA that does not decode is still canonical when its type holds no names.
#[tokio::test]
async fn undecodable_rrset_does_not_stop_signing() {
    // CAA with an empty tag, A6 with prefix 129, NAPTR flags "!".
    let opaque = [(257, vec![0, 0])];
    let unsigned = [
        (38, vec![129; 17]),
        (35, b"\x00\x01\x00\x02\x01!\x00\x00\x00".to_vec()),
    ];
    let mut entries: Vec<_> = CASES
        .iter()
        .filter(|(rtype, _)| matches!(rtype, 2 | 6))
        .map(|&(rtype, parts)| (rtype, rdata(parts, false)))
        .collect();
    entries.extend(opaque.iter().chain(&unsigned).cloned());
    let records = signed_zone(&entries).await;
    for (rtype, raw) in &opaque {
        let rrsig =
            signature(&records, *rtype).unwrap_or_else(|| panic!("TYPE{rtype} is unsigned"));
        verify(&rrsig.rdata, *rtype, raw);
    }
    for (rtype, raw) in &unsigned {
        assert!(signature(&records, *rtype).is_none(), "TYPE{rtype}");
        assert!(
            records
                .iter()
                .any(|rr| rr.rtype == Type(*rtype) && rr.rdata == *raw),
            "TYPE{rtype} record is kept"
        );
        // RFC 4035 §2.3: the NSEC bitmap still lists the type.
        let nsec = records
            .iter()
            .filter(|rr| rr.owner == owner(*rtype) && rr.rtype == Type::NSEC)
            .find_map(|rr| match Rdata::parse(Type::NSEC, &rr.rdata) {
                Ok(Rdata::Nsec { next, bitmap }) => Some(Nsec {
                    owner: rr.owner.clone(),
                    next: next.to_name(),
                    bitmap: bitmap.to_vec(),
                }),
                _ => None,
            })
            .unwrap();
        assert!(nsec.bitmap_contains(Type(*rtype)), "TYPE{rtype}");
    }
}

struct Answer(u16, Vec<u8>);
impl Next for Answer {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let mut builder =
            MessageBuilder::new(cx.response, cx.max_response_size, cx.query.id(), 0x8400).unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        builder
            .record(
                Section::Answer,
                q.name,
                Type(self.0),
                Class::IN,
                60,
                &self.1,
            )
            .unwrap();
        let _ = builder.finish();
        Outcome::Response
    }
}

#[tokio::test]
async fn dnssec_covers_every_canonical_name_type() {
    let text = format!("miek.nl {{\n dnssec {{\n key file {KEY}\n }}\n}}");
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let dnssec = chain[0].config.dnssec.as_ref().unwrap();
    let domain: Name = "miek.nl.".parse().unwrap();
    for &(rtype, parts) in CASES {
        let name = owner(rtype);
        let mut wire = Vec::with_capacity(1232);
        let mut builder = MessageBuilder::new(&mut wire, 1232, 1, 0x100).unwrap();
        builder
            .question(name.as_name_ref(), Type(rtype), Class::IN)
            .unwrap();
        builder
            .record(
                Section::Additional,
                NameRef::parse(&[0], 0).unwrap(),
                Type::OPT,
                Class(1232),
                0x8000,
                &[],
            )
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(1232);
        let mut slots = [];
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:1".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &domain,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 1232,
        };
        assert_eq!(
            dnssec
                .serve(&mut cx, Answer(rtype, rdata(parts, false)))
                .await,
            Outcome::Response,
            "TYPE{rtype}"
        );
        let reply = Message::parse(&response).unwrap();
        let rrsig = reply
            .answers()
            .find(|rr| rr.rtype == Type::RRSIG)
            .unwrap_or_else(|| panic!("TYPE{rtype} is unsigned"));
        // The signer's name is never compressed, so the record's RDATA stands alone.
        let rrsig = pharos_dnssec::canonical::canonical_rdata(&rrsig.data().unwrap()).unwrap();
        verify(&rrsig, rtype, &rdata(parts, true));
    }
}
