#![forbid(unsafe_code)]
#![cfg(feature = "plugin-k8s-external")]

use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives, servers};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Rcode, Rdata, Record, Type};
use pharos_server::{Action, Handler, Phase, Protocol};
use std::net::IpAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// CoreDNS v1.15.0 plugin/k8s_external/external_test.go fixtures.
// KEP-563 §Proposal > kube-proxy Operation: Services can expose ExternalIPs over IPv4 and IPv6.
const SERVICES: &str = r#"[
 {"metadata":{"name":"svc1","namespace":"testns"},"spec":{"type":"ClusterIP","clusterIP":"10.0.0.1","externalIPs":["1.2.3.4"],"ports":[{"name":"http","protocol":"TCP","port":80}]}},
 {"metadata":{"name":"svc6","namespace":"testns"},"spec":{"type":"ClusterIP","clusterIP":"10.0.0.3","externalIPs":["1:2::5"],"ports":[{"name":"http","protocol":"TCP","port":80}]}},
 {"metadata":{"name":"svc11","namespace":"testns"},"spec":{"type":"LoadBalancer","clusterIP":"10.0.0.3","externalIPs":["2.3.4.5"],"ports":[{"name":"http","protocol":"TCP","port":80}]}},
 {"metadata":{"name":"svc12","namespace":"testns"},"spec":{"type":"LoadBalancer","clusterIP":"10.0.0.3","externalIPs":["dummy.hostname"],"ports":[{"name":"http","protocol":"TCP","port":80}]}},
 {"metadata":{"name":"svc-multi-host","namespace":"testns"},"spec":{"type":"LoadBalancer","clusterIP":"10.0.0.5","externalIPs":["lb.example.net"],"ports":[{"name":"http","protocol":"TCP","port":80},{"name":"https","protocol":"TCP","port":443}]}},
 {"metadata":{"name":"mixed","namespace":"testns"},"spec":{"type":"LoadBalancer","clusterIP":"10.0.0.4","externalIPs":["192.0.2.1"],"ports":[{"name":"http","protocol":"TCP","port":80},{"name":"https","protocol":"TCP","port":443}]},"status":{"loadBalancer":{"ingress":[{"hostname":"one.target.test"},{"ip":"2001:db8::1"},{"ip":"192.0.2.2"},{"ip":"2001:0db8:0:0:0:0:0:1"},{"hostname":"two.target.test"},{"ip":"2001:db8::2"},{"ip":"192.0.2.1"}]}}},
 {"metadata":{"name":"aliases","namespace":"testns"},"spec":{"type":"LoadBalancer","clusterIP":"10.0.0.6","ports":[{"name":"http","protocol":"TCP","port":80}]},"status":{"loadBalancer":{"ingress":[{"hostname":"z.target.test"},{"hostname":""},{"hostname":"B.target.test"},{"hostname":"a.target.test"}]}}},
 {"metadata":{"name":"spelled","namespace":"testns"},"spec":{"type":"LoadBalancer","clusterIP":"10.0.0.7","externalIPs":["2001:0DB8:0:0:0:0:0:99","::ffff:192.0.2.99"]},"status":{"loadBalancer":{"ingress":[{"ip":"2001:db8::99"},{"ip":"192.0.2.99"}]}}},
 {"metadata":{"name":"svc-headless","namespace":"testns"},"spec":{"type":"ClusterIP","clusterIP":"None","ports":[{"name":"http","protocol":"TCP","port":80}]}},
 {"metadata":{"name":"dns-service","namespace":"kube-system"},"spec":{"clusterIP":"10.0.0.111","externalIPs":["127.0.0.1"]}}
]"#;

async fn api(local: IpAddr) -> (String, tokio::task::JoinHandle<()>) {
    let family = if local.is_ipv4() { "IPv4" } else { "IPv6" };
    // KEP-752 §Proposal > EndpointSlice API: Endpoints have addresses and optional hostnames.
    let endpoints = format!(
        r#"[
     {{"metadata":{{"name":"svc-headless-slice","namespace":"testns","labels":{{"kubernetes.io/service-name":"svc-headless"}}}},"addressType":"IPv4","ports":[{{"name":"http","protocol":"TCP","port":80}}],"endpoints":[{{"addresses":["1.2.3.4"],"hostname":"endpoint-svc-0","nodeName":"test-node","targetRef":{{"name":"endpoint-svc-0"}}}},{{"addresses":["1.2.3.5"],"hostname":"endpoint-svc-1","nodeName":"test-node","targetRef":{{"name":"endpoint-svc-1"}}}}]}},
     {{"metadata":{{"name":"dns-service-slice","namespace":"kube-system","labels":{{"kubernetes.io/service-name":"dns-service"}}}},"addressType":"{family}","endpoints":[{{"addresses":["{local}"]}}]}}
    ]"#
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let endpoints = endpoints.clone();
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
                let (kind, items) = if request.contains("/api/v1/services") {
                    ("ServiceList", SERVICES)
                } else if request.contains("/endpointslices") {
                    ("EndpointSliceList", endpoints.as_str())
                } else if request.contains("/api/v1/pods") {
                    ("PodList", "[]")
                } else {
                    (
                        "NamespaceList",
                        r#"[{"metadata":{"name":"testns"}},{"metadata":{"name":"kube-system"}}]"#,
                    )
                };
                let body = format!(
                    r#"{{"apiVersion":"v1","kind":"{kind}","metadata":{{"resourceVersion":"1"}},"items":{items}}}"#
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

fn local_ip() -> IpAddr {
    nix::ifaddrs::getifaddrs()
        .unwrap()
        .filter_map(|item| {
            item.netmask?;
            let address = item.address?;
            address
                .as_sockaddr_in()
                .map(|a| IpAddr::V4(a.ip()))
                .or_else(|| address.as_sockaddr_in6().map(|a| IpAddr::V6(a.ip())))
        })
        .find(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .expect("nameserver fixture requires a non-loopback interface")
}

fn record(rr: Record<'_>) -> String {
    // RFC 1035 §3.2.1 and RFC 2782 §The format of the SRV RR: Check RR fields.
    // RFC 1035 §3.2.4: IN denotes the Internet class.
    assert_eq!(rr.class, Class::IN);
    assert_eq!(rr.ttl, 5);
    let data = match rr.data().unwrap() {
        Rdata::A(ip) => format!("A {ip}"),
        Rdata::Aaaa(ip) => format!("AAAA {ip}"),
        Rdata::Ns(name) => format!("NS {name}"),
        Rdata::Cname(name) => format!("CNAME {name}"),
        Rdata::Ptr(name) => format!("PTR {name}"),
        Rdata::Srv {
            priority,
            weight,
            port,
            target,
        } => format!("SRV {priority} {weight} {port} {target}"),
        // RFC 1035 §3.3.13: SOA RDATA has MNAME, RNAME, SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM.
        Rdata::Soa {
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        } => {
            assert!(serial == 0 || serial > 1_000_000_000);
            format!("SOA {mname} {rname} {refresh} {retry} {expire} {minimum}")
        }
        data => panic!("unexpected RR: {data:?}"),
    };
    format!("{} {data}", rr.name)
}

struct Case {
    name: &'static str,
    kind: Type,
    code: Rcode,
    answer: &'static [&'static str],
    authority: &'static [&'static str],
    additional: &'static [&'static str],
}

const SOA: &str =
    "example.com. SOA ns1.dns.example.com. hostmaster.dns.example.com. 7200 1800 86400 5";

async fn check(server: &pharos_server::Server<std::sync::Arc<Chain>>, case: &Case) -> Option<u32> {
    let name: Name = case.name.parse().unwrap();
    let mut request = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut request, 512, 123, 0x100).unwrap();
    builder
        .question(
            NameRef::parse(name.as_wire(), 0).unwrap(),
            case.kind,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(65535);
    assert_eq!(
        server
            .handle(
                &request,
                "127.0.0.1:1234".parse().unwrap(),
                Protocol::Udp,
                &mut response
            )
            .await,
        Action::Respond,
        "{} {:?}",
        case.name,
        case.kind
    );
    let msg = Message::parse(&response).unwrap();
    // RFC 2308 §2.1: NXDOMAIN indicates that the queried domain does not exist.
    assert_eq!(msg.rcode(), case.code, "{} {:?}", case.name, case.kind);
    // RFC 1035 §4.1.1: an authoritative response sets AA.
    assert!(msg.aa(), "{} {:?}", case.name, case.kind);
    // RFC 1035 §4.1.1: Assert TC is clear for this complete Response.
    assert!(!msg.tc(), "{} {:?}", case.name, case.kind);
    let mut actual = [
        msg.answers().map(record).collect::<Vec<_>>(),
        msg.authorities().map(record).collect(),
        msg.additionals().map(record).collect(),
    ];
    let mut expected = [
        case.answer.to_vec(),
        case.authority.to_vec(),
        case.additional.to_vec(),
    ];
    for section in &mut actual {
        section.sort();
    }
    for section in &mut expected {
        section.sort();
    }
    assert_eq!(actual, expected, "{} {:?}", case.name, case.kind);
    msg.answers().chain(msg.authorities()).find_map(|rr| {
        if let Rdata::Soa { serial, .. } = rr.data().unwrap() {
            Some(serial)
        } else {
            None
        }
    })
}

macro_rules! case {
    ($name:literal, $kind:ident, $code:ident, [$($answer:expr),* $(,)?], [$($authority:expr),* $(,)?], [$($additional:expr),* $(,)?]) => {
        Case { name: $name, kind: Type::$kind, code: Rcode::$code, answer: &[$($answer),*], authority: &[$($authority),*], additional: &[$($additional),*] }
    };
}

// CoreDNS v1.15.0 external_test.go TestExternal and apex_test.go TestApex.
#[tokio::test]
async fn coredns_external_and_apex_responses() {
    coredns_scenario().await;
}

async fn coredns_scenario() {
    let (endpoint, task) = api(local_ip()).await;
    let config = format!(
        ".:53 {{\n k8s_external example.com in-addr.arpa {{\n  headless\n }}\n kubernetes cluster.local {{\n  endpoint {endpoint}\n  namespaces testns\n  startup_timeout 3s\n }}\n}}"
    );
    let (mut configured, lifecycle) =
        servers(configure::<Chain>(&parse("Corefile", &config).unwrap(), directives()).unwrap())
            .unwrap();
    lifecycle.run(Phase::Startup).await.unwrap();
    let (_, server) = configured.drain().next().unwrap();
    // RFC 2308 §3: authoritative NXDOMAIN and NODATA responses include the zone SOA in Authority.
    let cases = [
        // RFC 1035 §3.3.12: PTR RDATA identifies another domain name.
        // RFC 1035 §3.5: IPv4 reverse names use reversed decimal address octets.
        case!(
            "4.3.2.1.in-addr.arpa.",
            PTR,
            NOERROR,
            ["4.3.2.1.in-addr.arpa. PTR svc1.testns.example.com."],
            [],
            []
        ),
        case!("svc1.testns.example.com.", PTR, NOERROR, [], [SOA], []),
        case!(
            "not-existing.testns.example.com.",
            PTR,
            NXDOMAIN,
            [],
            [SOA],
            []
        ),
        case!(
            "svc1.testns.example.com.",
            A,
            NOERROR,
            ["svc1.testns.example.com. A 1.2.3.4"],
            [],
            []
        ),
        case!(
            "svc1.testns.example.com.",
            SRV,
            NOERROR,
            ["svc1.testns.example.com. SRV 0 100 80 svc1.testns.example.com."],
            [],
            ["svc1.testns.example.com. A 1.2.3.4"]
        ),
        case!(
            "*._not-udp-or-tcp.svc1.testns.example.com.",
            SRV,
            NXDOMAIN,
            [],
            [SOA],
            []
        ),
        case!(
            "_http._tcp.svc1.testns.example.com.",
            SRV,
            NOERROR,
            ["_http._tcp.svc1.testns.example.com. SRV 0 100 80 svc1.testns.example.com."],
            [],
            ["svc1.testns.example.com. A 1.2.3.4"]
        ),
        // RFC 2308 §2.2: NODATA uses NOERROR with no relevant answer records.
        case!("svc1.testns.example.com.", AAAA, NOERROR, [], [SOA], []),
        case!("svc0.testns.example.com.", AAAA, NXDOMAIN, [], [SOA], []),
        case!("svc0.testns.example.com.", A, NXDOMAIN, [], [SOA], []),
        case!("svc0.svc-nons.example.com.", A, NXDOMAIN, [], [SOA], []),
        case!(
            "svc6.testns.example.com.",
            AAAA,
            NOERROR,
            ["svc6.testns.example.com. AAAA 1:2::5"],
            [],
            []
        ),
        case!(
            "_http._tcp.svc6.testns.example.com.",
            SRV,
            NOERROR,
            ["_http._tcp.svc6.testns.example.com. SRV 0 100 80 svc6.testns.example.com."],
            [],
            ["svc6.testns.example.com. AAAA 1:2::5"]
        ),
        case!(
            "svc6.testns.example.com.",
            SRV,
            NOERROR,
            ["svc6.testns.example.com. SRV 0 100 80 svc6.testns.example.com."],
            [],
            ["svc6.testns.example.com. AAAA 1:2::5"]
        ),
        case!("testns.example.com.", A, NOERROR, [], [SOA], []),
        case!("testns.example.com.", SOA, NOERROR, [], [SOA], []),
        case!(
            "svc11.testns.example.com.",
            A,
            NOERROR,
            ["svc11.testns.example.com. A 2.3.4.5"],
            [],
            []
        ),
        case!(
            "_http._tcp.svc11.testns.example.com.",
            SRV,
            NOERROR,
            ["_http._tcp.svc11.testns.example.com. SRV 0 100 80 svc11.testns.example.com."],
            [],
            ["svc11.testns.example.com. A 2.3.4.5"]
        ),
        case!(
            "svc11.testns.example.com.",
            SRV,
            NOERROR,
            ["svc11.testns.example.com. SRV 0 100 80 svc11.testns.example.com."],
            [],
            ["svc11.testns.example.com. A 2.3.4.5"]
        ),
        // RFC 1035 §3.3.1: CNAME RDATA names the canonical name.
        case!(
            "svc12.testns.example.com.",
            A,
            SERVFAIL,
            ["svc12.testns.example.com. CNAME dummy.hostname."],
            [],
            []
        ),
        case!(
            "_http._tcp.svc12.testns.example.com.",
            SRV,
            NOERROR,
            [],
            [SOA],
            []
        ),
        // RFC 1034 §3.6.2: an alias owner answers every QTYPE with its CNAME.
        case!(
            "svc12.testns.example.com.",
            SRV,
            NOERROR,
            ["svc12.testns.example.com. CNAME dummy.hostname."],
            [],
            []
        ),
        // Kubernetes DNS spec 1.1.0 §2.4.1: Headless answers include ready endpoint A and AAAA.
        case!(
            "svc-headless.testns.example.com.",
            A,
            NOERROR,
            [
                "svc-headless.testns.example.com. A 1.2.3.4",
                "svc-headless.testns.example.com. A 1.2.3.5"
            ],
            [],
            []
        ),
        // Kubernetes DNS spec 1.1.0 §2.4.2: Each ready endpoint with a named port has an SRV.
        case!(
            "svc-headless.testns.example.com.",
            SRV,
            NOERROR,
            [
                "svc-headless.testns.example.com. SRV 0 50 80 endpoint-svc-0.svc-headless.testns.example.com.",
                "svc-headless.testns.example.com. SRV 0 50 80 endpoint-svc-1.svc-headless.testns.example.com."
            ],
            [],
            [
                "endpoint-svc-0.svc-headless.testns.example.com. A 1.2.3.4",
                "endpoint-svc-1.svc-headless.testns.example.com. A 1.2.3.5"
            ]
        ),
        case!(
            "_http._tcp.svc-headless.testns.example.com.",
            SRV,
            NOERROR,
            [
                "_http._tcp.svc-headless.testns.example.com. SRV 0 50 80 endpoint-svc-0.svc-headless.testns.example.com.",
                "_http._tcp.svc-headless.testns.example.com. SRV 0 50 80 endpoint-svc-1.svc-headless.testns.example.com."
            ],
            [],
            [
                "endpoint-svc-0.svc-headless.testns.example.com. A 1.2.3.4",
                "endpoint-svc-1.svc-headless.testns.example.com. A 1.2.3.5"
            ]
        ),
        // Kubernetes DNS spec 1.1.0 §2.4.1: Endpoint hostnames resolve to ready endpoint IPs.
        case!(
            "endpoint-svc-0.svc-headless.testns.example.com.",
            SRV,
            NOERROR,
            [
                "endpoint-svc-0.svc-headless.testns.example.com. SRV 0 100 80 endpoint-svc-0.svc-headless.testns.example.com."
            ],
            [],
            ["endpoint-svc-0.svc-headless.testns.example.com. A 1.2.3.4"]
        ),
        case!(
            "endpoint-svc-1.svc-headless.testns.example.com.",
            SRV,
            NOERROR,
            [
                "endpoint-svc-1.svc-headless.testns.example.com. SRV 0 100 80 endpoint-svc-1.svc-headless.testns.example.com."
            ],
            [],
            ["endpoint-svc-1.svc-headless.testns.example.com. A 1.2.3.5"]
        ),
        case!(
            "endpoint-svc-0.svc-headless.testns.example.com.",
            A,
            NOERROR,
            ["endpoint-svc-0.svc-headless.testns.example.com. A 1.2.3.4"],
            [],
            []
        ),
        case!(
            "endpoint-svc-1.svc-headless.testns.example.com.",
            A,
            NOERROR,
            ["endpoint-svc-1.svc-headless.testns.example.com. A 1.2.3.5"],
            [],
            []
        ),
        // RFC 1035 §3.1: Apex is the Zone root; it is handled before relative-name parsing.
        // RFC 1035 §3.2.2: SOA marks the start of a zone of authority.
        case!("example.com.", A, NOERROR, [], [SOA], []),
        case!("example.com.", SOA, NOERROR, [SOA], [], []),
        // RFC 1035 §3.3.11: NS records trigger additional address lookup for the target.
        case!(
            "example.com.",
            NS,
            NOERROR,
            ["example.com. NS ns1.dns.example.com."],
            [],
            ["ns1.dns.example.com. A 127.0.0.1"]
        ),
        case!("example.com.", SRV, NOERROR, [], [SOA], []),
        case!("dns.example.com.", SRV, NOERROR, [], [SOA], []),
        case!("dns.example.com.", NS, NOERROR, [], [SOA], []),
        case!("ns1.dns.example.com.", SRV, NOERROR, [], [SOA], []),
        case!("ns1.dns.example.com.", NS, NOERROR, [], [SOA], []),
        case!("ns1.dns.example.com.", AAAA, NOERROR, [], [SOA], []),
        case!(
            "ns1.dns.example.com.",
            A,
            NOERROR,
            ["ns1.dns.example.com. A 127.0.0.1"],
            [],
            []
        ),
    ];
    let mut serial = None;
    for case in &cases {
        if let Some(actual) = check(&server, case).await {
            assert_eq!(*serial.get_or_insert(actual), actual, "SOA serial changed");
        }
    }
    lifecycle.run(Phase::Shutdown).await.unwrap();
    task.abort();
}

#[tokio::test]
#[cfg(feature = "plugin-hosts")]
async fn multi_port_hostname_srv_is_served_at_the_port_names() {
    let (endpoint, task) = api(local_ip()).await;
    let text = format!(
        ".:0 {{\n k8s_external example.com\n kubernetes cluster.local {{\n  endpoint {endpoint}\n  startup_timeout 3s\n }}\n hosts /nonexistent example.net {{\n  ttl 5\n  203.0.113.9 lb.example.net\n }}\n}}"
    );
    let (mut configured, lifecycle) =
        servers(configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap())
            .unwrap();
    lifecycle.run(Phase::Startup).await.unwrap();
    let (_, server) = configured.drain().next().unwrap();
    for case in [
        // RFC 1034 §3.6.2: the Service name is an alias, so it has no SRV records of its own.
        case!(
            "svc-multi-host.testns.example.com.",
            SRV,
            NOERROR,
            ["svc-multi-host.testns.example.com. CNAME lb.example.net."],
            [],
            []
        ),
        case!(
            "_http._tcp.svc-multi-host.testns.example.com.",
            SRV,
            NOERROR,
            ["_http._tcp.svc-multi-host.testns.example.com. SRV 0 100 80 lb.example.net."],
            [],
            ["lb.example.net. A 203.0.113.9"]
        ),
        case!(
            "_https._tcp.svc-multi-host.testns.example.com.",
            SRV,
            NOERROR,
            ["_https._tcp.svc-multi-host.testns.example.com. SRV 0 100 443 lb.example.net."],
            [],
            ["lb.example.net. A 203.0.113.9"]
        ),
    ] {
        check(&server, &case).await;
    }
    lifecycle.run(Phase::Shutdown).await.unwrap();
    task.abort();
}

#[tokio::test]
#[cfg(feature = "plugin-hosts")]
async fn mixed_external_addresses_publish_only_the_addresses() {
    mixed_order_scenario().await;
}

#[cfg(feature = "plugin-hosts")]
async fn mixed_order_scenario() {
    let (endpoint, task) = api(local_ip()).await;
    let text = format!(
        ".:0 {{\n k8s_external example.com\n kubernetes cluster.local {{\n  endpoint {endpoint}\n  startup_timeout 3s\n }}\n hosts /nonexistent target.test {{\n  203.0.113.1 one.target.test\n  203.0.113.2 two.target.test\n  2001:db8::11 one.target.test\n  2001:db8::22 two.target.test\n }}\n}}"
    );
    let (mut configured, lifecycle) =
        servers(configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap())
            .unwrap();
    lifecycle.run(Phase::Startup).await.unwrap();
    let (_, server) = configured.drain().next().unwrap();
    let name: Name = "mixed.testns.example.com.".parse().unwrap();
    // RFC 1034 §3.6.2: a CNAME cannot sit next to addresses, so the hostnames are not published.
    for (kind, expected) in [
        (Type::A, vec!["A 192.0.2.1", "A 192.0.2.2"]),
        (Type::AAAA, vec!["AAAA 2001:db8::1", "AAAA 2001:db8::2"]),
    ] {
        let mut query = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut query, 512, 1, 0x100).unwrap();
        builder
            .question(NameRef::parse(name.as_wire(), 0).unwrap(), kind, Class::IN)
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
            Action::Respond
        );
        let message = Message::parse(&response).unwrap();
        assert_eq!(message.rcode(), Rcode::NOERROR, "{kind:?}: {message:?}");
        let actual: Vec<_> = message
            .answers()
            .map(|rr| match rr.data().unwrap() {
                Rdata::A(ip) => format!("A {ip}"),
                Rdata::Aaaa(ip) => format!("AAAA {ip}"),
                Rdata::Cname(name) => format!("CNAME {name}"),
                other => panic!("unexpected answer: {other:?}"),
            })
            .collect();
        assert_eq!(actual, expected, "{kind:?}");
    }
    lifecycle.run(Phase::Shutdown).await.unwrap();
    task.abort();
}

// RFC 1034 §3.6.2: an alias has one CNAME and no other data at its name.
#[tokio::test]
#[cfg(feature = "plugin-hosts")]
async fn several_hostnames_publish_one_alias() {
    let (endpoint, task) = api(local_ip()).await;
    let text = format!(
        ".:0 {{\n k8s_external example.com\n kubernetes cluster.local {{\n  endpoint {endpoint}\n  startup_timeout 3s\n }}\n hosts /nonexistent target.test {{\n  ttl 5\n  203.0.113.1 a.target.test\n  2001:db8::11 a.target.test\n  203.0.113.2 b.target.test z.target.test\n }}\n}}"
    );
    let (mut configured, lifecycle) =
        servers(configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap())
            .unwrap();
    lifecycle.run(Phase::Startup).await.unwrap();
    let (_, server) = configured.drain().next().unwrap();
    const CNAME: &str = "aliases.testns.example.com. CNAME a.target.test.";
    for case in [
        case!(
            "aliases.testns.example.com.",
            A,
            NOERROR,
            [CNAME, "a.target.test. A 203.0.113.1"],
            [],
            []
        ),
        case!(
            "aliases.testns.example.com.",
            AAAA,
            NOERROR,
            [CNAME, "a.target.test. AAAA 2001:db8::11"],
            [],
            []
        ),
        case!("aliases.testns.example.com.", SRV, NOERROR, [CNAME], [], []),
        case!("aliases.testns.example.com.", TXT, NOERROR, [CNAME], [], []),
        case!("aliases.testns.example.com.", NS, NOERROR, [CNAME], [], []),
        case!("aliases.testns.example.com.", SOA, NOERROR, [CNAME], [], []),
        case!(
            "aliases.testns.example.com.",
            CNAME,
            NOERROR,
            [CNAME],
            [],
            []
        ),
        // RFC 2181 §10.1: the SRV owner has other data, so it is not an alias.
        case!(
            "_http._tcp.aliases.testns.example.com.",
            A,
            NOERROR,
            [],
            [SOA],
            []
        ),
        case!(
            "_http._tcp.aliases.testns.example.com.",
            SRV,
            NOERROR,
            ["_http._tcp.aliases.testns.example.com. SRV 0 100 80 a.target.test."],
            [],
            [
                "a.target.test. A 203.0.113.1",
                "a.target.test. AAAA 2001:db8::11"
            ]
        ),
    ] {
        check(&server, &case).await;
    }
    lifecycle.run(Phase::Shutdown).await.unwrap();
    task.abort();
}

// RFC 1034 §4.3.2: a known owner without the queried type gets NODATA, not NXDOMAIN.
// ADR 0003: with `fallthrough` the next Plugin still serves its records at that name.
#[tokio::test]
async fn known_reverse_owner_is_nodata_or_falls_through() {
    const REVERSE_SOA: &str =
        "in-addr.arpa. SOA ns1.dns.in-addr.arpa. hostmaster.dns.in-addr.arpa. 7200 1800 86400 5";
    const FILE_SOA: &str = "1.in-addr.arpa. SOA ns.example. host.example. 7200 1800 86400 5";
    let zone = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        zone.path(),
        "@ 5 IN SOA ns.example. host.example. 0 7200 1800 86400 5\n@ 5 IN NS ns.example.\n4.3.2 5 IN A 192.0.2.250\n",
    )
    .unwrap();
    for fallthrough in ["", "fallthrough"] {
        let (endpoint, task) = api(local_ip()).await;
        let text = format!(
            ".:0 {{\n k8s_external example.com in-addr.arpa {{\n  {fallthrough}\n }}\n kubernetes cluster.local {{\n  endpoint {endpoint}\n  startup_timeout 3s\n }}\n file {} 1.in-addr.arpa\n}}",
            zone.path().display()
        );
        let (mut configured, lifecycle) =
            servers(configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap())
                .unwrap();
        lifecycle.run(Phase::Startup).await.unwrap();
        let (_, server) = configured.drain().next().unwrap();
        let passed_on = !fallthrough.is_empty();
        for kind in [Type::A, Type::AAAA, Type::TXT, Type::SOA] {
            let mut case = Case {
                name: "4.3.2.1.in-addr.arpa.",
                kind,
                code: Rcode::NOERROR,
                answer: &[],
                authority: &[REVERSE_SOA],
                additional: &[],
            };
            if passed_on && kind == Type::A {
                case.answer = &["4.3.2.1.in-addr.arpa. A 192.0.2.250"];
                case.authority = &["1.in-addr.arpa. NS ns.example."];
            } else if passed_on {
                case.authority = &[FILE_SOA];
            }
            check(&server, &case).await;
        }
        for kind in [Type::PTR, Type::ANY] {
            let case = Case {
                name: "4.3.2.1.in-addr.arpa.",
                kind,
                code: Rcode::NOERROR,
                answer: &["4.3.2.1.in-addr.arpa. PTR svc1.testns.example.com."],
                authority: &[],
                additional: &[],
            };
            check(&server, &case).await;
        }
        if !passed_on {
            check(
                &server,
                &case!("9.9.9.9.in-addr.arpa.", A, NXDOMAIN, [], [REVERSE_SOA], []),
            )
            .await;
        }
        lifecycle.run(Phase::Shutdown).await.unwrap();
        task.abort();
    }
}

// RFC 1035 §3.2.5: QCLASS ANY is a wildcard; this data is IN, so CH and HS do not match it.
#[tokio::test]
#[cfg(feature = "plugin-chaos")]
async fn only_in_and_any_classes_get_external_data() {
    let (endpoint, task) = api(local_ip()).await;
    let text = format!(
        ".:0 {{\n chaos\n k8s_external example.com in-addr.arpa\n kubernetes cluster.local {{\n  endpoint {endpoint}\n  startup_timeout 3s\n }}\n}}"
    );
    let (mut configured, lifecycle) =
        servers(configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap())
            .unwrap();
    lifecycle.run(Phase::Startup).await.unwrap();
    let (_, server) = configured.drain().next().unwrap();
    for (name, kind, code) in [
        ("svc1.testns.example.com.", Type::A, Rcode::NOERROR),
        ("svc0.testns.example.com.", Type::A, Rcode::NXDOMAIN),
        ("4.3.2.1.in-addr.arpa.", Type::PTR, Rcode::NOERROR),
        ("example.com.", Type::SOA, Rcode::NOERROR),
    ] {
        let name: Name = name.parse().unwrap();
        for class in [Class::CH, Class::HS, Class::ANY] {
            let mut request = Vec::with_capacity(512);
            let mut builder = MessageBuilder::new(&mut request, 512, 1, 0).unwrap();
            builder
                .question(NameRef::parse(name.as_wire(), 0).unwrap(), kind, class)
                .unwrap();
            let _ = builder.finish();
            let mut response = Vec::with_capacity(65535);
            assert_eq!(
                server
                    .handle(
                        &request,
                        "127.0.0.1:1234".parse().unwrap(),
                        Protocol::Udp,
                        &mut response
                    )
                    .await,
                Action::Respond
            );
            let message = Message::parse(&response).unwrap();
            // RFC 1035 §6.2: a QCLASS ANY Response is never authoritative.
            assert!(!message.aa(), "{name} {class:?}");
            let records = message.answers().chain(message.authorities());
            if class == Class::ANY {
                assert_eq!(message.rcode(), code, "{name}");
                assert_eq!(records.map(|rr| rr.class).collect::<Vec<_>>(), [Class::IN]);
            } else {
                assert_eq!(records.count(), 0, "{name} {class:?}");
            }
        }
    }
    lifecycle.run(Phase::Shutdown).await.unwrap();
    task.abort();
}

// RFC 5952 §4: one address has many spellings; answers and reverse names use one.
#[tokio::test]
async fn external_addresses_are_found_and_answered_once_however_spelled() {
    let (endpoint, task) = api(local_ip()).await;
    let text = format!(
        ".:0 {{\n k8s_external example.com in-addr.arpa ip6.arpa\n kubernetes cluster.local {{\n  endpoint {endpoint}\n  startup_timeout 3s\n }}\n}}"
    );
    let (mut configured, lifecycle) =
        servers(configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap())
            .unwrap();
    lifecycle.run(Phase::Startup).await.unwrap();
    let (_, server) = configured.drain().next().unwrap();
    for case in [
        case!(
            "spelled.testns.example.com.",
            A,
            NOERROR,
            ["spelled.testns.example.com. A 192.0.2.99"],
            [],
            []
        ),
        case!(
            "spelled.testns.example.com.",
            AAAA,
            NOERROR,
            ["spelled.testns.example.com. AAAA 2001:db8::99"],
            [],
            []
        ),
        case!(
            "99.2.0.192.in-addr.arpa.",
            PTR,
            NOERROR,
            ["99.2.0.192.in-addr.arpa. PTR spelled.testns.example.com."],
            [],
            []
        ),
        case!(
            "9.9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
            PTR,
            NOERROR,
            [
                "9.9.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. PTR spelled.testns.example.com."
            ],
            [],
            []
        ),
    ] {
        check(&server, &case).await;
    }
    lifecycle.run(Phase::Shutdown).await.unwrap();
    task.abort();
}
