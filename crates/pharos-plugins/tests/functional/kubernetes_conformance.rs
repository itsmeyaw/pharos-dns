#![forbid(unsafe_code)]
#![cfg(all(feature = "plugin-kubernetes", feature = "plugin-transfer"))]

use crate::support;

use pharos_corefile::{configure, parse};
use pharos_plugins::{
    Chain, directives,
    transfer::{TransferRequest, Transferer},
};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Rcode, Rdata, Type};
use pharos_server::{Context, Metadata, Outcome, Phase, Protocol, Transport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// JSON array bodies of the lists the fake API serves; every object is in Namespace `prod`.
#[derive(Clone, Copy, Default)]
struct Objects {
    services: &'static str,
    slices: &'static str,
    imports: &'static str,
    multicluster_slices: &'static str,
}

async fn api(objects: Objects) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", support::free_port()))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut request = [0; 8192];
                let n = socket.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..n]);
                if request.contains("watch=true") {
                    if socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n").await.is_ok() {
                        let _ = socket.read(&mut [0; 1]).await;
                    }
                    return;
                }
                let (version, kind, items) = if request.contains("/serviceimports") {
                    (
                        "multicluster.x-k8s.io/v1alpha1",
                        "ServiceImportList",
                        objects.imports,
                    )
                } else if request.contains("/api/v1/services") {
                    ("v1", "ServiceList", objects.services)
                } else if request.contains("/endpointslices") {
                    let items = if request.contains("multicluster.kubernetes.io") {
                        objects.multicluster_slices
                    } else {
                        objects.slices
                    };
                    ("discovery.k8s.io/v1", "EndpointSliceList", items)
                } else if request.contains("/api/v1/pods") {
                    ("v1", "PodList", "")
                } else {
                    ("v1", "NamespaceList", r#"{"metadata":{"name":"prod"}}"#)
                };
                let body = format!(
                    r#"{{"apiVersion":"{version}","kind":"{kind}","metadata":{{"resourceVersion":"1"}},"items":[{items}]}}"#
                );
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    (format!("http://{address}"), task)
}

async fn chain(objects: Objects) -> (Chain, tokio::task::JoinHandle<()>) {
    let (endpoint, server) = api(objects).await;
    let multicluster = if objects.imports.is_empty() {
        ""
    } else {
        "multicluster clusterset.local"
    };
    let text = format!(
        ".:53 {{\n kubernetes cluster.local clusterset.local in-addr.arpa ip6.arpa {{\n  endpoint {endpoint}\n  startup_timeout 3s\n  {multicluster}\n }}\n}}"
    );
    let chain = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives())
        .unwrap()
        .remove(0)
        .config;
    chain.lifecycle.run(Phase::Startup).await.unwrap();
    (chain, server)
}

async fn query(chain: &Chain, name: &str, kind: Type) -> Vec<u8> {
    let name: Name = name.parse().unwrap();
    let root: Name = ".".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x100).unwrap();
    builder
        .question(NameRef::parse(name.as_wire(), 0).unwrap(), kind, Class::IN)
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(4096);
    let mut slots = [None; 8];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &root,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 4096,
    };
    assert_eq!(
        Box::pin(chain.serve(&mut cx)).await,
        Outcome::Response,
        "{name}"
    );
    response
}

fn type_name(rtype: Type) -> &'static str {
    match rtype {
        Type::A => "A",
        Type::AAAA => "AAAA",
        Type::CNAME => "CNAME",
        Type::NS => "NS",
        Type::PTR => "PTR",
        Type::SOA => "SOA",
        Type::SRV => "SRV",
        Type::TXT => "TXT",
        _ => "other",
    }
}

fn text(data: Rdata<'_>) -> String {
    match data {
        Rdata::A(ip) => ip.to_string(),
        Rdata::Aaaa(ip) => ip.to_string(),
        Rdata::Ns(name) | Rdata::Cname(name) | Rdata::Ptr(name) => name.to_string(),
        // Weight is left out: RFC 2782 lets equal records differ in it.
        Rdata::Srv { port, target, .. } => format!("{port} {target}"),
        Rdata::Soa { serial, .. } => serial.to_string(),
        _ => String::new(),
    }
}

/// The response code and the `owner TYPE data` lines of the Answer section, sorted.
async fn answers(chain: &Chain, name: &str, kind: Type) -> (Rcode, Vec<String>) {
    let wire = query(chain, name, kind).await;
    let message = Message::parse(&wire).unwrap();
    let mut records: Vec<_> = message
        .answers()
        .map(|rr| {
            format!(
                "{} {} {}",
                rr.name,
                type_name(rr.rtype),
                text(rr.data().unwrap())
            )
        })
        .collect();
    records.sort();
    (message.rcode(), records)
}

fn transfer(chain: &Chain, zone: &str) -> Vec<String> {
    let zone: Name = zone.parse().unwrap();
    let mut stream = chain
        .kubernetes
        .as_ref()
        .unwrap()
        .transfer(TransferRequest {
            zone: NameRef::parse(zone.as_wire(), 0).unwrap(),
            serial: 0,
            id: 1,
            flags: 0,
            protocol: Protocol::Tcp,
            qtype: Type::AXFR,
            qclass: Class::IN,
        })
        .unwrap()
        .unwrap();
    let mut wire = Vec::new();
    let mut records = Vec::new();
    while stream.next(&mut wire).unwrap() {
        for rr in Message::parse(&wire).unwrap().answers() {
            records.push(format!(
                "{} {} {}",
                rr.name,
                type_name(rr.rtype),
                text(rr.data().unwrap())
            ));
        }
    }
    records
}

async fn stop(chain: Chain, server: tokio::task::JoinHandle<()>) {
    chain.lifecycle.run(Phase::Shutdown).await.unwrap();
    server.abort();
}

const HEADLESS: &str = r#"{"metadata":{"name":"web","namespace":"prod"},"spec":{"type":"ClusterIP","clusterIP":"None","ports":[{"name":"http","protocol":"TCP","port":80,"targetPort":8080}]}}"#;

// Kubernetes DNS spec 1.1.0 §2.4.2 and RFC 2782: the client connects to the Pod, on the slice port.
#[tokio::test]
async fn headless_srv_port_is_the_endpoint_port() {
    let (chain, server) = chain(Objects {
        services: HEADLESS,
        slices: r#"{"metadata":{"name":"web","namespace":"prod","labels":{"kubernetes.io/service-name":"web"}},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":8080}],"endpoints":[{"addresses":["10.1.0.1"],"hostname":"a"}]}"#,
        ..Objects::default()
    })
    .await;
    let (_, records) = answers(&chain, "_http._tcp.web.prod.svc.cluster.local.", Type::SRV).await;
    assert_eq!(
        records,
        ["_http._tcp.web.prod.svc.cluster.local. SRV 8080 a.web.prod.svc.cluster.local."]
    );
    stop(chain, server).await;
}

// Kubernetes DNS spec 1.1.0 §2.4.2: every ready endpoint and named Service port has an SRV record.
#[tokio::test]
async fn headless_srv_uses_service_port_when_slice_port_has_no_number() {
    let (chain, server) = chain(Objects {
        services: HEADLESS,
        slices: r#"{"metadata":{"name":"web","namespace":"prod","labels":{"kubernetes.io/service-name":"web"}},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP"}],"endpoints":[{"addresses":["10.1.0.1"],"hostname":"a"}]}"#,
        imports: r#"{"apiVersion":"multicluster.x-k8s.io/v1alpha1","kind":"ServiceImport","metadata":{"name":"web","namespace":"prod"},"spec":{"type":"Headless","ports":[{"name":"http","protocol":"TCP","port":81}]}}"#,
        multicluster_slices: r#"{"metadata":{"name":"mc","namespace":"prod","labels":{"multicluster.kubernetes.io/service-name":"web","multicluster.kubernetes.io/source-cluster":"east"}},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP"}],"endpoints":[{"addresses":["10.2.0.1"],"hostname":"a"}]}"#,
    })
    .await;
    for (zone, expected) in [
        ("cluster.local.", "80 a.web.prod.svc.cluster.local."),
        (
            "clusterset.local.",
            "81 a.east.web.prod.svc.clusterset.local.",
        ),
    ] {
        let name = format!("_http._tcp.web.prod.svc.{zone}");
        let expected = format!("{name} SRV {expected}");
        let (_, records) = answers(&chain, &name, Type::SRV).await;
        assert_eq!(records, std::slice::from_ref(&expected), "query {zone}");
        assert!(transfer(&chain, zone).contains(&expected), "AXFR {zone}");
    }
    stop(chain, server).await;
}

// Kubernetes DNS spec 1.1.0 §§2.3.3, 2.4.3: any spelling of an IPv6 address has a PTR record.
#[tokio::test]
async fn reverse_lookup_finds_non_canonical_ipv6_addresses() {
    let (chain, server) = chain(Objects {
        services: r#"{"metadata":{"name":"web","namespace":"prod"},"spec":{"clusterIP":"None"}},{"metadata":{"name":"vip","namespace":"prod"},"spec":{"clusterIPs":["2001:DB8:0:0::5"]}}"#,
        slices: r#"{"metadata":{"name":"web","namespace":"prod","labels":{"kubernetes.io/service-name":"web"}},"addressType":"IPv6","endpoints":[{"addresses":["2001:0DB8:0000:0000:0000:0000:0000:0001"],"hostname":"a"}]}"#,
        ..Objects::default()
    })
    .await;
    for (nibble, target) in [
        ('1', "a.web.prod.svc.cluster.local."),
        ('5', "vip.prod.svc.cluster.local."),
    ] {
        let name = format!("{nibble}.{}8.b.d.0.1.0.0.2.ip6.arpa.", "0.".repeat(23));
        let (_, records) = answers(&chain, &name, Type::PTR).await;
        assert_eq!(records, [format!("{name} PTR {target}")]);
    }
    stop(chain, server).await;
}

// KEP-1645 MCS DNS §2.3.4: a ClusterSetIP Service has no record that selects one cluster.
#[tokio::test]
async fn cluster_set_ip_has_no_per_cluster_records() {
    let (chain, server) = chain(Objects {
        imports: r#"{"apiVersion":"multicluster.x-k8s.io/v1alpha1","kind":"ServiceImport","metadata":{"name":"web","namespace":"prod"},"spec":{"type":"ClusterSetIP","ips":["10.0.0.1"],"ports":[{"name":"http","protocol":"TCP","port":80}]}},{"apiVersion":"multicluster.x-k8s.io/v1alpha1","kind":"ServiceImport","metadata":{"name":"pending","namespace":"prod"},"spec":{"type":"ClusterSetIP","ports":[{"name":"http","protocol":"TCP","port":80}]}}"#,
        multicluster_slices: r#"{"metadata":{"name":"mc","namespace":"prod","labels":{"multicluster.kubernetes.io/service-name":"web","multicluster.kubernetes.io/source-cluster":"east"}},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":80}],"endpoints":[{"addresses":["10.2.0.1"],"hostname":"a"}]},{"metadata":{"name":"mc-pending","namespace":"prod","labels":{"multicluster.kubernetes.io/service-name":"pending","multicluster.kubernetes.io/source-cluster":"east"}},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":80}],"endpoints":[{"addresses":["10.2.0.2"],"hostname":"a"}]}"#,
        ..Objects::default()
    })
    .await;
    for name in [
        "a.east.web.prod.svc.clusterset.local.",
        "east.web.prod.svc.clusterset.local.",
    ] {
        assert_eq!(
            answers(&chain, name, Type::A).await,
            (Rcode::NXDOMAIN, Vec::new()),
            "{name}"
        );
    }
    assert_eq!(
        answers(&chain, "web.prod.svc.clusterset.local.", Type::A)
            .await
            .1,
        ["web.prod.svc.clusterset.local. A 10.0.0.1"]
    );
    let records = transfer(&chain, "clusterset.local.");
    assert!(
        !records.iter().any(|record| record.contains("east")),
        "{records:#?}"
    );
    stop(chain, server).await;
}

// RFC 5936 §2.2: each RR is transmitted only once.
#[tokio::test]
async fn zone_transfer_sends_each_record_once() {
    let (chain, server) = chain(Objects {
        // A dual-stack headless Service, and one port number on two protocols.
        services: r#"{"metadata":{"name":"web","namespace":"prod"},"spec":{"type":"ClusterIP","clusterIP":"None","ports":[{"name":"http","protocol":"TCP","port":80}]}},{"metadata":{"name":"dns","namespace":"prod"},"spec":{"type":"ClusterIP","clusterIP":"10.0.0.10","ports":[{"name":"dns","protocol":"UDP","port":53},{"name":"dns-tcp","protocol":"TCP","port":53}]}}"#,
        slices: r#"{"metadata":{"name":"v4","namespace":"prod","labels":{"kubernetes.io/service-name":"web"}},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":80}],"endpoints":[{"addresses":["10.1.0.1"],"hostname":"a"}]},{"metadata":{"name":"v4-again","namespace":"prod","labels":{"kubernetes.io/service-name":"web"}},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":80}],"endpoints":[{"addresses":["10.1.0.1"],"hostname":"a"}]},{"metadata":{"name":"v6","namespace":"prod","labels":{"kubernetes.io/service-name":"web"}},"addressType":"IPv6","ports":[{"name":"http","protocol":"TCP","port":80}],"endpoints":[{"addresses":["2001:db8::1"],"hostname":"a"}]}"#,
        ..Objects::default()
    })
    .await;
    let mut records = transfer(&chain, "cluster.local.");
    // The closing SOA repeats the opening one by design (RFC 5936 §2.2).
    records.pop();
    records.sort();
    let mut unique = records.clone();
    unique.dedup();
    assert_eq!(records, unique);
    for record in [
        "web.prod.svc.cluster.local. A 10.1.0.1",
        "a.web.prod.svc.cluster.local. A 10.1.0.1",
        "a.web.prod.svc.cluster.local. AAAA 2001:db8::1",
        "_http._tcp.web.prod.svc.cluster.local. SRV 80 a.web.prod.svc.cluster.local.",
        "dns.prod.svc.cluster.local. SRV 53 dns.prod.svc.cluster.local.",
    ] {
        assert!(
            records.iter().any(|sent| sent == record),
            "missing {record}: {records:#?}"
        );
    }
    stop(chain, server).await;
}

// RFC 1034 §4.3.5: a Secondary Server compares the SOA Query serial with the transferred one.
#[tokio::test]
async fn multicluster_transfer_serial_matches_soa_query() {
    let (chain, server) = chain(Objects {
        imports: r#"{"apiVersion":"multicluster.x-k8s.io/v1alpha1","kind":"ServiceImport","metadata":{"name":"web","namespace":"prod"},"spec":{"type":"ClusterSetIP","ips":["10.0.0.1"]}}"#,
        ..Objects::default()
    })
    .await;
    let (_, soa) = answers(&chain, "clusterset.local.", Type::SOA).await;
    assert_ne!(soa, ["clusterset.local. SOA 0"]);
    assert_eq!(transfer(&chain, "clusterset.local.").first(), soa.first());
    stop(chain, server).await;
}
