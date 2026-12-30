#![forbid(unsafe_code)]
#![cfg(feature = "plugin-rewrite")]

use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives};
use pharos_proto::{
    Class, Message, MessageBuilder, Name, NameRef, Rdata, Section, TsigAlgorithm, TsigKey, Type,
};
use pharos_server::{
    Context, Handler, ListenerKey, Next, Outcome, Plugin, Protocol, Router, Server, Transport,
    TsigSigning,
};
use std::sync::Arc;

struct Case {
    question: &'static str,
    qtype: Type,
    aliases: &'static [(&'static str, &'static str, u32)],
    target: &'static str,
    lookup_alias: Option<(&'static str, &'static str, u32)>,
    addresses: &'static [&'static str],
    ttl: u32,
    truncated: bool,
}

struct Scripted {
    rewrite: pharos_plugins::rewrite::Rewrite,
    case: Case,
}
impl pharos_server::Chain for Scripted {
    async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
        self.rewrite.serve(cx, Backend(&self.case)).await
    }
    fn is_empty(&self) -> bool {
        false
    }
}
struct Backend<'a>(&'a Case);
impl Next for Backend<'_> {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let lookup = q.name.to_string() != self.0.question;
        let mut builder = MessageBuilder::new(
            cx.response,
            512,
            cx.query.id(),
            if lookup && self.0.truncated {
                0x8380
            } else {
                0x8180
            },
        )
        .unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        if lookup {
            assert_eq!(q.name.to_string(), self.0.target);
            if let Some((owner, target, ttl)) = self.0.lookup_alias {
                cname(&mut builder, owner, target, ttl);
            }
            let owner = self
                .0
                .lookup_alias
                .map_or(self.0.target, |(_, target, _)| target);
            let owner: Name = owner.parse().unwrap();
            for address in self.0.addresses {
                let data = address.parse::<std::net::IpAddr>().unwrap();
                match data {
                    std::net::IpAddr::V4(ip) => builder
                        .record(
                            Section::Answer,
                            NameRef::parse(owner.as_wire(), 0).unwrap(),
                            Type::A,
                            Class::IN,
                            self.0.ttl,
                            &ip.octets(),
                        )
                        .unwrap(),
                    std::net::IpAddr::V6(ip) => builder
                        .record(
                            Section::Answer,
                            NameRef::parse(owner.as_wire(), 0).unwrap(),
                            Type::AAAA,
                            Class::IN,
                            self.0.ttl,
                            &ip.octets(),
                        )
                        .unwrap(),
                };
            }
        } else {
            for (owner, target, ttl) in self.0.aliases {
                cname(&mut builder, owner, target, *ttl);
            }
            if !self.0.truncated {
                let owner: Name = self.0.aliases.last().unwrap().1.parse().unwrap();
                let data: &[u8] = if self.0.qtype == Type::A {
                    &[1, 2, 3, 4]
                } else {
                    &[0; 16]
                };
                builder
                    .record(
                        Section::Answer,
                        NameRef::parse(owner.as_wire(), 0).unwrap(),
                        self.0.qtype,
                        Class::IN,
                        5,
                        data,
                    )
                    .unwrap();
            }
        }
        let _ = builder.finish();
        Outcome::Response
    }
}
fn cname(builder: &mut MessageBuilder<'_>, owner: &str, target: &str, ttl: u32) {
    let owner: Name = owner.parse().unwrap();
    let target: Name = target.parse().unwrap();
    builder
        .record_with(
            Section::Answer,
            NameRef::parse(owner.as_wire(), 0).unwrap(),
            Type::CNAME,
            Class::IN,
            ttl,
            |w| w.write_name(NameRef::parse(target.as_wire(), 0).unwrap()),
        )
        .unwrap();
}

struct DropLookup(pharos_plugins::rewrite::Rewrite);
impl pharos_server::Chain for DropLookup {
    async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
        self.0.serve(cx, DropLookupBackend).await
    }
    fn is_empty(&self) -> bool {
        false
    }
}
struct DropLookupBackend;
impl Next for DropLookupBackend {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        if q.name.to_string() == "good.target." {
            return Outcome::Drop;
        }
        let mut builder = MessageBuilder::new(cx.response, 512, cx.query.id(), 0x8180).unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        cname(&mut builder, "bad.test.", "bad.target.", 60);
        let _ = builder.finish();
        Outcome::Response
    }
}

// Derived from CoreDNS v1.15.0 plugin/rewrite/cname_target_test.go TestCNAMETargetRewrite_upstreamFailurePaths.
#[tokio::test]
async fn coredns_cname_dropped_lookup_preserves_target() {
    let config = ".:53 {\n rewrite cname bad.target. good.target.\n}";
    let mut chain = configure::<Chain>(&parse("Corefile", config).unwrap(), directives())
        .unwrap()
        .remove(0)
        .config;
    let key = ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let mut router = Router::default();
    router.add(
        key,
        ".".parse().unwrap(),
        Some(DropLookup(chain.rewrite.take().unwrap())),
        vec![],
    );
    let server = Server::new(router, key);
    let name: Name = "bad.test.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(65535);
    assert_eq!(
        server
            .handle(
                &wire,
                "127.0.0.1:1234".parse().unwrap(),
                Protocol::Udp,
                &mut response
            )
            .await,
        pharos_server::Action::Respond
    );
    let response = Message::parse(&response).unwrap();
    let Rdata::Cname(target) = response.answers().next().unwrap().data().unwrap() else {
        panic!("expected CNAME")
    };
    assert_eq!(target.to_string(), "bad.target.");
}

// Derived from CoreDNS v1.15.0 plugin/rewrite/cname_target_test.go TestCNameTargetRewrite.
#[tokio::test]
async fn coredns_cname_target_rows() {
    let config = r".:53 {
 rewrite continue cname exact def.example.com xyz.example.com
 rewrite continue cname prefix chat.openai.com bard.google.com
 rewrite continue cname suffix uvw. xyz.
 rewrite continue cname substring efgh zzzz.www
 rewrite continue cname regex (.*)\.web\.(.*)\.site\. {1}.webapp.{2}.org.
 rewrite continue cname exact music.truncated.spotify.com. music.truncated.spotify.com.
 rewrite continue cname suffix prod. staging.
}";
    let cases = [
        Case {
            question: "abc.example.com.",
            qtype: Type::A,
            aliases: &[("abc.example.com.", "def.example.com.", 5)],
            target: "xyz.example.com.",
            lookup_alias: None,
            addresses: &["3.4.5.6"],
            ttl: 3600,
            truncated: false,
        },
        Case {
            question: "abc.example.com.",
            qtype: Type::AAAA,
            aliases: &[("abc.example.com.", "def.example.com.", 5)],
            target: "xyz.example.com.",
            lookup_alias: None,
            addresses: &["3a01:7e00::f03c:91ff:fe79:234c"],
            ttl: 3600,
            truncated: false,
        },
        Case {
            question: "chat.openai.com.",
            qtype: Type::A,
            aliases: &[(
                "chat.openai.com.",
                "chat.openai.com.cdn.cloudflare.net.",
                20,
            )],
            target: "bard.google.com.cdn.cloudflare.net.",
            lookup_alias: None,
            addresses: &["9.7.2.1"],
            ttl: 1800,
            truncated: false,
        },
        Case {
            question: "coredns.io.",
            qtype: Type::A,
            aliases: &[("coredns.io.", "www.hosting.uvw.", 100)],
            target: "www.hosting.xyz.",
            lookup_alias: None,
            addresses: &["20.30.40.50"],
            ttl: 500,
            truncated: false,
        },
        Case {
            question: "core.dns.rocks.",
            qtype: Type::A,
            aliases: &[("core.dns.rocks.", "abcd.efgh.pqrst.", 200)],
            target: "abcd.zzzz.www.pqrst.",
            lookup_alias: None,
            addresses: &["101.20.5.1", "101.20.5.2"],
            ttl: 120,
            truncated: false,
        },
        Case {
            question: "order.service.eu.",
            qtype: Type::A,
            aliases: &[("order.service.eu.", "orders.web.eu.site.", 200)],
            target: "orders.webapp.eu.org.",
            lookup_alias: None,
            addresses: &["20.0.0.9"],
            ttl: 120,
            truncated: false,
        },
        Case {
            question: "music.spotify.com.",
            qtype: Type::A,
            aliases: &[("music.spotify.com.", "music.truncated.spotify.com.", 200)],
            target: "music.truncated.spotify.com.",
            lookup_alias: None,
            addresses: &["10.1.0.9"],
            ttl: 120,
            truncated: true,
        },
        Case {
            question: "cname-chain.org.",
            qtype: Type::A,
            aliases: &[
                ("cname-chain.org.", "intermediate-1.com.", 200),
                ("intermediate-1.com.", "intermediate-2.prod.", 200),
                ("intermediate-2.prod.", "final.prod.net.", 200),
            ],
            target: "intermediate-2.staging.",
            lookup_alias: Some(("intermediate-2.staging.", "final.staging.net.", 200)),
            addresses: &["5.6.7.8"],
            ttl: 120,
            truncated: false,
        },
    ];
    for case in cases {
        let mut chain = configure::<Chain>(&parse("Corefile", config).unwrap(), directives())
            .unwrap()
            .remove(0)
            .config;
        let key = ListenerKey {
            transport: Transport::Dns,
            address: "127.0.0.1:53".parse().unwrap(),
        };
        let mut router = Router::default();
        let question = case.question;
        let qtype = case.qtype;
        let aliases = case.aliases;
        let target = case.target;
        let expected_lookup_alias = case.lookup_alias;
        let expected_addresses = case.addresses;
        let ttl = case.ttl;
        let truncated = case.truncated;
        router.add(
            key,
            ".".parse().unwrap(),
            Some(Scripted {
                rewrite: chain.rewrite.take().unwrap(),
                case,
            }),
            vec![],
        );
        let server = Server::new(router, key);
        let name: Name = question.parse().unwrap();
        let mut query = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut query, 512, 1, 0x100).unwrap();
        builder
            .question(NameRef::parse(name.as_wire(), 0).unwrap(), qtype, Class::IN)
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(65535);
        assert_eq!(
            server
                .handle(
                    &query,
                    "127.0.0.1:1234".parse().unwrap(),
                    Protocol::Udp,
                    &mut response
                )
                .await,
            pharos_server::Action::Respond,
            "{question}"
        );
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.tc(), truncated, "{question}");
        let mut records = response.answers();
        let retained = if question == "cname-chain.org." { 2 } else { 1 };
        for (index, (owner, original, expected_ttl)) in aliases.iter().take(retained).enumerate() {
            let record = records.next().unwrap();
            assert_eq!(record.name.to_string(), *owner);
            assert_eq!(record.ttl, *expected_ttl);
            let Rdata::Cname(value) = record.data().unwrap() else {
                panic!("expected CNAME")
            };
            assert_eq!(
                value.to_string(),
                if index + 1 == retained {
                    target
                } else {
                    original
                }
            );
        }
        if let Some((owner, alias_target, expected_ttl)) = expected_lookup_alias {
            let record = records.next().unwrap();
            assert_eq!(record.name.to_string(), owner);
            assert_eq!(record.ttl, expected_ttl);
            let Rdata::Cname(value) = record.data().unwrap() else {
                panic!("expected CNAME")
            };
            assert_eq!(value.to_string(), alias_target);
        }
        for address in expected_addresses {
            let record = records.next().unwrap();
            assert_eq!(record.ttl, ttl);
            let expected: std::net::IpAddr = address.parse().unwrap();
            match (record.data().unwrap(), expected) {
                (Rdata::A(actual), std::net::IpAddr::V4(expected)) => assert_eq!(actual, expected),
                (Rdata::Aaaa(actual), std::net::IpAddr::V6(expected)) => {
                    assert_eq!(actual, expected)
                }
                _ => panic!("address type mismatch"),
            }
        }
        assert!(records.next().is_none());
    }
}

const PADDING: Type = Type(65280);

struct Extended {
    rewrite: pharos_plugins::rewrite::Rewrite,
    alias: u16,
    lookup: u16,
    tsig: Option<Arc<TsigKey>>,
    /// Octets of an option in the alias Response's OPT.
    alias_option: usize,
}
impl pharos_server::Chain for Extended {
    async fn serve(&self, cx: &mut Context<'_, '_>) -> Outcome {
        let outcome = self.rewrite.serve(cx, ExtendedBackend(self)).await;
        if let Some(key) = &self.tsig
            && cx.self_lookup_depth() == 0
        {
            cx.metadata.set_tsig_signing(TsigSigning::Signed {
                key: Arc::clone(key),
                time: 1_000,
                fudge: 300,
                reserved: 5 + 26 + 13 + 32,
            });
        }
        outcome
    }
    fn is_empty(&self) -> bool {
        false
    }
}
struct ExtendedBackend<'a>(&'a Extended);
impl Next for ExtendedBackend<'_> {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        let q = cx.query.questions().next().unwrap();
        let lookup = q.name.to_string() == "good.target.";
        let rcode = if lookup { self.0.lookup } else { self.0.alias };
        let mut builder =
            MessageBuilder::new(cx.response, 4096, cx.query.id(), 0x8180 | (rcode & 15)).unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        if !lookup {
            cname(&mut builder, "bad.test.", "bad.target.", 60);
        } else if q.qtype == PADDING {
            // The Query ID sets the answer size, so that a test can sweep it across the limit.
            builder
                .record(
                    Section::Answer,
                    q.name,
                    PADDING,
                    Class::IN,
                    60,
                    &vec![0; cx.query.id().into()],
                )
                .unwrap();
        }
        // An alias Response without an extended RCODE carries no OPT.
        if lookup || rcode > 15 {
            let len = if lookup { 0 } else { self.0.alias_option };
            let mut option = vec![0; len];
            if len >= 4 {
                option[..2].copy_from_slice(&65001u16.to_be_bytes());
                option[2..4].copy_from_slice(&(len as u16 - 4).to_be_bytes());
            }
            builder
                .record(
                    Section::Additional,
                    NameRef::parse(&[0], 0).unwrap(),
                    Type::OPT,
                    Class(4096),
                    u32::from(rcode >> 4) << 24,
                    &option,
                )
                .unwrap();
        }
        let _ = builder.finish();
        Outcome::Response
    }
}

// RFC 6891 §6.1.3: all 12 RCODE bits of the final CNAME lookup reach the client.
#[tokio::test]
async fn cname_response_keeps_final_lookup_extended_rcode() {
    for (alias, lookup) in [(0, 23), (23, 3), (16, 23)] {
        let config = ".:53 {\n rewrite cname bad.target. good.target.\n}";
        let mut chain = configure::<Chain>(&parse("Corefile", config).unwrap(), directives())
            .unwrap()
            .remove(0)
            .config;
        let key = ListenerKey {
            transport: Transport::Dns,
            address: "127.0.0.1:53".parse().unwrap(),
        };
        let mut router = Router::default();
        router.add(
            key,
            ".".parse().unwrap(),
            Some(Extended {
                rewrite: chain.rewrite.take().unwrap(),
                alias,
                lookup,
                tsig: None,
                alias_option: 0,
            }),
            vec![],
        );
        let server = Server::new(router, key);
        let name: Name = "bad.test.".parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x100).unwrap();
        builder
            .question(
                NameRef::parse(name.as_wire(), 0).unwrap(),
                Type::A,
                Class::IN,
            )
            .unwrap();
        builder
            .record(
                Section::Additional,
                NameRef::parse(&[0], 0).unwrap(),
                Type::OPT,
                Class(1232),
                0,
                &[],
            )
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(65535);
        assert_eq!(
            server
                .handle(
                    &wire,
                    "127.0.0.1:1234".parse().unwrap(),
                    Protocol::Udp,
                    &mut response
                )
                .await,
            pharos_server::Action::Respond
        );
        let response = Message::parse(&response).unwrap();
        assert_eq!(response.rcode().0, lookup, "alias {alias}");
        assert!(response.opt().is_some(), "alias {alias}");
    }
}

/// Sweeps the final answer across the 512-octet limit; the Response must keep RCODE 23.
async fn sweep_extended_rcode(alias: u16, question: &str, rule: &str, tsig: Option<&Arc<TsigKey>>) {
    let case = format!("alias {alias}, {question}, tsig {}", tsig.is_some());
    let config = format!(".:53 {{\n{rule} rewrite cname bad.target. good.target.\n}}");
    let mut chain = configure::<Chain>(&parse("Corefile", &config).unwrap(), directives())
        .unwrap()
        .remove(0)
        .config;
    let listener = ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let mut router = Router::default();
    router.add(
        listener,
        ".".parse().unwrap(),
        Some(Extended {
            rewrite: chain.rewrite.take().unwrap(),
            alias,
            lookup: 23,
            tsig: tsig.cloned(),
            alias_option: 0,
        }),
        vec![],
    );
    let server = Server::new(router, listener);
    let name: Name = question.parse().unwrap();
    let (mut whole, mut truncated) = (false, false);
    for size in 300..480 {
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, size, 0x100).unwrap();
        builder
            .question(
                NameRef::parse(name.as_wire(), 0).unwrap(),
                PADDING,
                Class::IN,
            )
            .unwrap();
        builder
            .record(
                Section::Additional,
                NameRef::parse(&[0], 0).unwrap(),
                Type::OPT,
                Class(512),
                0,
                &[],
            )
            .unwrap();
        let _ = builder.finish();
        if let Some(key) = tsig {
            key.sign(&mut wire, 1_000, 300, None).unwrap();
        }
        let mut response = Vec::with_capacity(65535);
        assert_eq!(
            server
                .handle(
                    &wire,
                    "127.0.0.1:1234".parse().unwrap(),
                    Protocol::Udp,
                    &mut response
                )
                .await,
            pharos_server::Action::Respond
        );
        assert!(response.len() <= 512, "{case}, size {size}");
        let response = Message::parse(&response).unwrap();
        // RFC 8945 §5.3: with no room for the TSIG, only the Question and TSIG remain,
        // with TC set and RCODE 0.
        if tsig.is_some() && response.tc() && response.answer_count() == 0 {
            assert_eq!(response.rcode().0, 0, "{case}, size {size}");
            truncated = true;
            continue;
        }
        assert_eq!(response.rcode().0, 23, "{case}, size {size}");
        assert!(response.opt().is_some(), "{case}, size {size}");
        assert_eq!(
            response.tc(),
            response.answer_count() < 2,
            "{case}, size {size}"
        );
        whole |= !response.tc();
        truncated |= response.tc();
    }
    assert!(whole && truncated, "{case}: the sweep must cross the limit");
}

// RFC 6891 §7: a truncated Response keeps its OPT, and with it the extended RCODE.
#[tokio::test]
async fn cname_response_at_the_limit_keeps_extended_rcode() {
    sweep_extended_rcode(0, "bad.test.", "", None).await;
}

// RFC 6891 §7: the OPT of the earlier Response is not dropped with the records before it.
#[tokio::test]
async fn cname_response_at_the_limit_keeps_extended_rcode_with_earlier_opt() {
    sweep_extended_rcode(16, "bad.test.", "", None).await;
}

// RFC 6891 §7: restoring a longer original QNAME must not push the OPT out.
#[tokio::test]
async fn restored_cname_response_at_the_limit_keeps_extended_rcode() {
    let question = "a-much-longer-original-name-than-the-rewritten.test.";
    let rule = format!(" rewrite continue name exact {question} bad.test.\n");
    for alias in [0, 16] {
        sweep_extended_rcode(alias, question, &rule, None).await;
    }
}

// RFC 8945 §5.3: with TSIG space reserved, the Response is whole or TSIG-truncated, never RCODE 7.
#[tokio::test]
async fn signed_cname_response_at_the_limit_keeps_extended_rcode() {
    let key = Arc::new(TsigKey::new(
        "key.".parse().unwrap(),
        TsigAlgorithm::Sha256,
        b"secret",
    ));
    for alias in [0, 16] {
        sweep_extended_rcode(alias, "bad.test.", "", Some(&key)).await;
    }
}

// RFC 6891 §7: options too big for the limit are left out, the OPT and RCODE are not.
#[tokio::test]
async fn cname_response_keeps_extended_rcode_without_oversized_options() {
    let config = ".:53 {\n rewrite cname bad.target. good.target.\n}";
    let mut chain = configure::<Chain>(&parse("Corefile", config).unwrap(), directives())
        .unwrap()
        .remove(0)
        .config;
    let listener = ListenerKey {
        transport: Transport::Dns,
        address: "127.0.0.1:53".parse().unwrap(),
    };
    let mut router = Router::default();
    router.add(
        listener,
        ".".parse().unwrap(),
        Some(Extended {
            rewrite: chain.rewrite.take().unwrap(),
            alias: 16,
            lookup: 23,
            tsig: None,
            alias_option: 600,
        }),
        vec![],
    );
    let server = Server::new(router, listener);
    let name: Name = "bad.test.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    builder
        .record(
            Section::Additional,
            NameRef::parse(&[0], 0).unwrap(),
            Type::OPT,
            Class(512),
            0,
            &[],
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(65535);
    assert_eq!(
        server
            .handle(
                &wire,
                "127.0.0.1:1234".parse().unwrap(),
                Protocol::Udp,
                &mut response
            )
            .await,
        pharos_server::Action::Respond
    );
    let response = Message::parse(&response).unwrap();
    assert_eq!(response.rcode().0, 23);
    assert!(!response.tc());
    assert!(response.opt().unwrap().options().as_bytes().is_empty());
}
