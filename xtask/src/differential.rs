use std::{
    collections::hash_map::DefaultHasher,
    env, fs,
    hash::{Hash, Hasher},
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::{Duration, Instant, SystemTime},
};

use pharos_proto::{Message, Rcode, Rdata, Type};

use crate::{
    compare, dnssec, grpc_client,
    proxy_header::Proxy,
    query::{self, Transport},
};

#[derive(Default)]
struct Expect {
    ttl: u32,
    mask_srv_port: bool,
    mask_soa_serial: bool,
    mask_rrsig: compare::RrsigMask,
    dedupe_additional: bool,
    deviations: Vec<(String, u16, u16)>,
    rcodes: Vec<(String, Rcode)>,
    addresses: Vec<(String, std::net::Ipv4Addr)>,
    unanswered: Vec<String>,
}

fn parse_expect(input: &str, docs: &str) -> Result<Expect, String> {
    let mut expect = Expect::default();
    for line in input
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (key, value) = line
            .split_once(' ')
            .ok_or_else(|| format!("invalid expectation: {line}"))?;
        let value = value.trim();
        match key {
            "ttl" => expect.ttl = value.parse().map_err(|_| format!("invalid TTL: {value}"))?,
            "mask" if value == "additional.srv.port" => expect.mask_srv_port = true,
            "mask" if value == "soa.serial" => expect.mask_soa_serial = true,
            "mask" if value == "rrsig" => expect.mask_rrsig = compare::RrsigMask::FixedValidity,
            "mask" if value == "rrsig.random-validity" => {
                expect.mask_rrsig = compare::RrsigMask::RandomValidity;
            }
            "mask" if value == "additional.duplicates" => expect.dedupe_additional = true,
            "rcode" => {
                let (rcode, query) = value
                    .split_once('|')
                    .ok_or_else(|| format!("invalid rcode expectation: {value}"))?;
                let rcode = match rcode.trim() {
                    "NOERROR" => Rcode::NOERROR,
                    "REFUSED" => Rcode::REFUSED,
                    _ => return Err(format!("invalid rcode expectation: {value}")),
                };
                if query.trim().is_empty() {
                    return Err(format!("invalid rcode expectation: {value}"));
                }
                expect.rcodes.push((query.trim().to_owned(), rcode));
            }
            "unanswered" if !value.is_empty() => expect.unanswered.push(value.to_owned()),
            "answer" => {
                let (address, query) = value
                    .split_once('|')
                    .ok_or_else(|| format!("invalid answer expectation: {value}"))?;
                let address = address
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid answer expectation: {value}"))?;
                if query.trim().is_empty() {
                    return Err(format!("invalid answer expectation: {value}"));
                }
                expect.addresses.push((query.trim().to_owned(), address));
            }
            "deviation" => {
                let parts: Vec<_> = value.split('|').map(str::trim).collect();
                let heading = parts[0];
                if !docs.lines().any(|line| {
                    line.strip_prefix("## ")
                        .is_some_and(|text| text.trim() == heading)
                }) {
                    return Err(format!("undocumented deviation heading: {heading}"));
                }
                // shortcut: only header flags can differ, add fields when a documented scenario needs them.
                if parts.len() == 3 {
                    let flags = parts[2]
                        .strip_prefix("flags=")
                        .and_then(|s| s.split_once(':'))
                        .ok_or_else(|| format!("invalid deviation: {value}"))?;
                    let parse = |s: &str| {
                        u16::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16)
                            .map_err(|_| format!("invalid flags: {s}"))
                    };
                    if parts[1].is_empty() {
                        return Err(format!("invalid deviation: {value}"));
                    }
                    expect
                        .deviations
                        .push((parts[1].to_owned(), parse(flags.0)?, parse(flags.1)?));
                } else if parts.len() != 1 {
                    return Err(format!("invalid deviation: {value}"));
                }
            }
            _ => return Err(format!("unknown expectation: {line}")),
        }
    }
    Ok(expect)
}

// RFC 1035 §4.1.1: RCODE encodes the response status.
fn check_rcode(expect: &Expect, query: &str, rcode: Rcode) -> Result<(), String> {
    if expect
        .rcodes
        .iter()
        .any(|(line, expected)| line == query && *expected != rcode)
    {
        return Err(format!("unexpected RCODE {rcode} for {query}"));
    }
    Ok(())
}

// RFC 1035 §3.4.1: An A record carries its IPv4 address in RDATA.
fn check_answer(expect: &Expect, query: &str, message: &Message<'_>) -> Result<(), String> {
    for (_, address) in expect.addresses.iter().filter(|(line, _)| line == query) {
        if !message
            .answers()
            .any(|record| matches!(record.data(), Ok(Rdata::A(value)) if value == *address))
        {
            return Err(format!("missing A {address} in {query}"));
        }
    }
    Ok(())
}

fn apply_deviation(
    expect: &Expect,
    query: &str,
    pharos: &mut [u8],
    coredns: &[u8],
) -> Result<(), String> {
    if pharos.len() < 4 || coredns.len() < 4 {
        return Err("truncated Response header".into());
    }
    let flags = |wire: &[u8]| u16::from_be_bytes([wire[2], wire[3]]);
    if expect.deviations.iter().any(|(name, left, right)| {
        name == query && *left == flags(pharos) && *right == flags(coredns)
    }) {
        pharos[2..4].copy_from_slice(&coredns[2..4]);
    }
    Ok(())
}

static NEXT_TEMP: AtomicUsize = AtomicUsize::new(0);
struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!(
            "pharos-diff-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self(path))
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) struct Server(Child);
impl Server {
    pub(crate) fn id(&self) -> u32 {
        self.0.id()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = Command::new("kill")
                .args(["-TERM", &self.0.id().to_string()])
                .status();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if !matches!(self.0.try_wait(), Ok(None)) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

// shortcut: another process can bind the port before startup; pass bound sockets to servers when supported.
pub(crate) fn free_port() -> Result<u16, String> {
    reserve_port()?.port()
}

struct ReservedPort {
    tcp: TcpListener,
    _udp: UdpSocket,
}

impl ReservedPort {
    fn port(&self) -> Result<u16, String> {
        self.tcp
            .local_addr()
            .map(|addr| addr.port())
            .map_err(|e| e.to_string())
    }
}

fn reserve_port() -> Result<ReservedPort, String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let ipv6_tcp = TcpListener::bind("[::]:0").is_ok();
    let ipv6_udp = UdpSocket::bind("[::]:0").is_ok();
    for _ in 0..1000 {
        let mut hash = DefaultHasher::new();
        std::process::id().hash(&mut hash);
        NEXT.fetch_add(1, Ordering::Relaxed).hash(&mut hash);
        SystemTime::now().hash(&mut hash);
        // Stay below the default ephemeral ranges on macOS and Linux.
        let port = 10_000 + (hash.finish() % 22_768) as u16;
        if (ipv6_tcp && TcpListener::bind(("::", port)).is_err())
            || (ipv6_udp && UdpSocket::bind(("::", port)).is_err())
        {
            continue;
        }
        if let Ok(tcp) = TcpListener::bind(("0.0.0.0", port))
            && let Ok(udp) = UdpSocket::bind(("0.0.0.0", port))
        {
            return Ok(ReservedPort { tcp, _udp: udp });
        }
    }
    Err("could not find a free server port after 1000 attempts".into())
}

fn copy_fixtures(source: &Path, target: &Path) -> Result<(), String> {
    copy_fixture_dir(source, target, true)
}

fn replace_zone(source: &Path, name: &str, pharos: &Path, coredns: &Path) -> Result<(), String> {
    let zone = fs::read(source).map_err(|e| e.to_string())?;
    fs::write(pharos.join(name), &zone).map_err(|e| e.to_string())?;
    fs::write(coredns.join(name), &zone).map_err(|e| e.to_string())
}

fn copy_fixture_dir(source: &Path, target: &Path, scenario_root: bool) -> Result<(), String> {
    fs::create_dir_all(target).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(source).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        if scenario_root && matches!(name.to_str(), Some("Corefile" | "queries" | "expect")) {
            continue;
        }
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        if kind.is_dir() {
            copy_fixture_dir(&entry.path(), &target.join(name), false)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), target.join(name)).map_err(|e| e.to_string())?;
        } else {
            return Err(format!("unsupported fixture: {}", entry.path().display()));
        }
    }
    Ok(())
}

fn start(
    binary: &Path,
    cwd: &Path,
    port: u16,
    port2: u16,
    metrics_port: u16,
    corefile: Option<&str>,
    pharos: bool,
) -> Result<Server, String> {
    let conf = if let Some(corefile) = corefile {
        let conf = cwd.join("Corefile");
        fs::write(
            &conf,
            corefile
                .replace("{port}", &port.to_string())
                .replace("{port2}", &port2.to_string())
                .replace("{metrics_port}", &metrics_port.to_string())
                .replace(
                    "{tls}",
                    concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures/tls"),
                )
                .replace(
                    "{loopback}",
                    if cfg!(target_os = "macos") {
                        "lo0"
                    } else {
                        "lo"
                    },
                ),
        )
        .map_err(|e| e.to_string())?;
        Some(conf)
    } else {
        None
    };
    start_with_config(
        binary,
        cwd,
        port,
        conf.as_deref(),
        &cwd.with_extension("server.log"),
        pharos,
    )
}

pub(crate) fn start_with_config(
    binary: &Path,
    cwd: &Path,
    port: u16,
    conf: Option<&Path>,
    log_path: &Path,
    pharos: bool,
) -> Result<Server, String> {
    let log = fs::File::create(log_path).map_err(|e| e.to_string())?;
    let mut command = Command::new(binary);
    command
        .current_dir(cwd)
        .stdout(Stdio::from(log.try_clone().map_err(|e| e.to_string())?))
        .stderr(Stdio::from(log));
    if let Some(conf) = conf {
        command
            .arg(if pharos { "--conf" } else { "-conf" })
            .arg(conf);
    }
    command
        .arg(if pharos { "-p" } else { "-dns.port" })
        .arg(port.to_string());
    command
        .spawn()
        .map(Server)
        .map_err(|e| format!("starting {}: {e}", binary.display()))
}

// `-q` keeps per-request INFO logging out of benchmark results.
pub(crate) fn start_hickory(
    binary: &Path,
    directory: &Path,
    port: u16,
    log_path: &Path,
) -> Result<Server, String> {
    let log = fs::File::create(log_path).map_err(|e| e.to_string())?;
    Command::new(binary)
        .arg("-q")
        .arg("-c")
        .arg(directory.join("hickory.toml"))
        .arg("-z")
        .arg(directory)
        .args(["-p", &port.to_string()])
        .stdout(Stdio::from(log.try_clone().map_err(|e| e.to_string())?))
        .stderr(Stdio::from(log))
        .spawn()
        .map(Server)
        .map_err(|e| format!("starting {}: {e}", binary.display()))
}

fn exchange(port: u16, transport: Transport, wire: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    exchange_with_key(port, transport, wire, None)
}

fn exchange_with_key(
    port: u16,
    transport: Transport,
    wire: &[u8],
    key: Option<&pharos_proto::TsigKey>,
) -> Result<Vec<Vec<u8>>, String> {
    exchange_proxied(port, transport, wire, key, None)
}

// PROXY protocol §2: a Query line with `+proxy` sends its header first on the stream, or as a datagram prefix.
fn exchange_proxied(
    port: u16,
    transport: Transport,
    wire: &[u8],
    key: Option<&pharos_proto::TsigKey>,
    proxy: Option<&Proxy>,
) -> Result<Vec<Vec<u8>>, String> {
    let timeout = Some(Duration::from_secs(2));
    let destination = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let preface = |datagram| {
        proxy
            .map(|proxy| proxy.header(datagram, destination))
            .transpose()
            .map(Option::unwrap_or_default)
    };
    // RFC 7766 §5: General-purpose DNS implementations support both UDP and TCP.
    match transport {
        Transport::Udp => {
            let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
            socket
                .set_read_timeout(timeout)
                .map_err(|e| e.to_string())?;
            socket
                .connect(("127.0.0.1", port))
                .map_err(|e| e.to_string())?;
            let header = preface(true)?;
            match proxy {
                // A Spectrum style flow sends its header alone, then headerless Queries.
                Some(proxy) if proxy.header_first() => {
                    socket.send(&header).map_err(|e| e.to_string())?;
                    socket.send(wire).map_err(|e| e.to_string())?;
                }
                _ => socket
                    .send(&[header.as_slice(), wire].concat())
                    .map(|_| ())
                    .map_err(|e| e.to_string())?,
            }
            let mut data = vec![0; 65535];
            let n = socket.recv(&mut data).map_err(|e| e.to_string())?;
            data.truncate(n);
            Ok(vec![data])
        }
        Transport::Tls => {
            exchange_tls(port, wire, timeout, &preface(false)?).map(|reply| vec![reply])
        }
        Transport::Https => {
            exchange_https(port, wire, timeout, &preface(false)?).map(|reply| vec![reply])
        }
        Transport::Grpc => grpc_client::exchange(
            port,
            wire,
            &preface(false)?,
            std::sync::Arc::new(tls_client_config(&[b"h2"])?),
            Duration::from_secs(2),
        )
        .map(|reply| vec![reply]),
        Transport::Quic => exchange_quic(port, wire, timeout).map(|reply| vec![reply]),
        Transport::Https3 => exchange_https3(port, wire, timeout).map(|reply| vec![reply]),
        Transport::Tcp => {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(timeout)
                .map_err(|e| e.to_string())?;
            stream
                .set_write_timeout(timeout)
                .map_err(|e| e.to_string())?;
            stream
                .write_all(&preface(false)?)
                .map_err(|e| e.to_string())?;
            // RFC 1035 §4.2.2: TCP DNS messages use a two-byte length excluding the prefix.
            let len = u16::try_from(wire.len()).map_err(|e| e.to_string())?;
            stream
                .write_all(&len.to_be_bytes())
                .and_then(|()| stream.write_all(wire))
                .map_err(|e| e.to_string())?;
            let mut len = [0; 2];
            stream.read_exact(&mut len).map_err(|e| e.to_string())?;
            let mut data = vec![0; u16::from_be_bytes(len) as usize];
            stream.read_exact(&mut data).map_err(|e| e.to_string())?;
            let query = Message::parse(wire).map_err(|e| e.to_string())?;
            if query
                .questions()
                .next()
                .is_some_and(|q| q.qtype == Type::AXFR)
                && (key.is_some() || !query.additionals().any(|rr| rr.rtype == Type::TSIG))
                && Message::parse(&data).map_err(|e| e.to_string())?.rcode() == Rcode::NOERROR
            {
                collect_axfr(&mut stream, data, wire, key)
            } else {
                Ok(vec![data])
            }
        }
    }
}

fn tls_client_config(alpn: &[&[u8]]) -> Result<rustls::ClientConfig, String> {
    use rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, pem::PemObject},
    };

    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures/tls/ca.pem");
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca).map_err(|e| e.to_string())? {
        roots
            .add(cert.map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let mut config =
        ClientConfig::builder_with_provider(std::sync::Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(config)
}

fn tls_stream(
    port: u16,
    timeout: Option<Duration>,
    alpn: &[&[u8]],
    preface: &[u8],
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    use rustls::{ClientConnection, StreamOwned, pki_types::ServerName};

    let connection = ClientConnection::new(
        std::sync::Arc::new(tls_client_config(alpn)?),
        ServerName::try_from("localhost").map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    // PROXY protocol §2: the header precedes the TLS handshake on the same connection.
    tcp.write_all(preface).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(timeout).map_err(|e| e.to_string())?;
    tcp.set_write_timeout(timeout).map_err(|e| e.to_string())?;
    Ok(StreamOwned::new(connection, tcp))
}

// RFC 7858 §3.3: DNS over TLS carries the RFC 1035 §4.2.2 two-octet length framing.
fn exchange_tls(
    port: u16,
    wire: &[u8],
    timeout: Option<Duration>,
    preface: &[u8],
) -> Result<Vec<u8>, String> {
    let mut stream = tls_stream(port, timeout, &[], preface)?;
    let len = u16::try_from(wire.len()).map_err(|e| e.to_string())?;
    stream
        .write_all(&len.to_be_bytes())
        .and_then(|()| stream.write_all(wire))
        .and_then(|()| stream.flush())
        .map_err(|e| e.to_string())?;
    let mut len = [0; 2];
    stream.read_exact(&mut len).map_err(|e| e.to_string())?;
    let mut data = vec![0; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut data).map_err(|e| e.to_string())?;
    Ok(data)
}

// RFC 8484 §4.1: POST the Query to /dns-query; HTTP/1.1 with `Connection: close` keeps the client free of an HTTP library.
fn exchange_https(
    port: u16,
    wire: &[u8],
    timeout: Option<Duration>,
    preface: &[u8],
) -> Result<Vec<u8>, String> {
    let mut stream = tls_stream(port, timeout, &[b"http/1.1"], preface)?;
    let mut request = format!(
        "POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        wire.len()
    )
    .into_bytes();
    request.extend_from_slice(wire);
    stream
        .write_all(&request)
        .and_then(|()| stream.flush())
        .map_err(|e| e.to_string())?;
    let mut reply = Vec::new();
    // A server that closes without close_notify still delivered the whole body, so only the bytes read matter.
    let _ = stream.read_to_end(&mut reply);
    let split = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("no HTTP response")?;
    let head = String::from_utf8_lossy(&reply[..split]).into_owned();
    if !head.starts_with("HTTP/1.1 200") {
        return Err(format!(
            "HTTP status: {}",
            head.lines().next().unwrap_or_default()
        ));
    }
    Ok(reply[split + 4..].to_vec())
}

// RFC 9114 §3.1, RFC 9250 §4.1: Select h3 or doq by ALPN during the QUIC handshake.
fn quic_client(alpn: &[u8]) -> Result<quinn::ClientConfig, String> {
    use quinn::{ClientConfig, crypto::rustls::QuicClientConfig};
    use rustls::{
        ClientConfig as TlsConfig, RootCertStore,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, pem::PemObject},
    };

    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/../tests/fixtures/tls/ca.pem");
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca).map_err(|e| e.to_string())? {
        roots
            .add(cert.map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let mut tls =
        TlsConfig::builder_with_provider(std::sync::Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let client = QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
    Ok(ClientConfig::new(std::sync::Arc::new(client)))
}

// RFC 8484 §4.1: POST the Query to /dns-query over HTTP/3 (RFC 9114) on the same port.
fn exchange_https3(port: u16, wire: &[u8], timeout: Option<Duration>) -> Result<Vec<u8>, String> {
    use bytes::{Buf, Bytes};
    let client = quic_client(b"h3")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let exchange = async {
        let mut endpoint =
            quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).map_err(|e| e.to_string())?;
        endpoint.set_default_client_config(client);
        let connection = endpoint
            .connect(([127, 0, 0, 1], port).into(), "localhost")
            .map_err(|e| e.to_string())?
            .await
            .map_err(|e| e.to_string())?;
        let (mut driver, mut sender) =
            h3::client::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(|e| e.to_string())?;
        let request = http::Request::post("https://localhost/dns-query")
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(())
            .map_err(|e| e.to_string())?;
        let result = async {
            let mut stream = sender
                .send_request(request)
                .await
                .map_err(|e| e.to_string())?;
            stream
                .send_data(Bytes::copy_from_slice(wire))
                .await
                .map_err(|e| e.to_string())?;
            stream.finish().await.map_err(|e| e.to_string())?;
            let response = stream.recv_response().await.map_err(|e| e.to_string())?;
            if response.status() != http::StatusCode::OK {
                return Err(format!("HTTP status: {}", response.status()));
            }
            let mut body = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.map_err(|e| e.to_string())? {
                body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            Ok(body)
        };
        let body = tokio::select! {
            body = result => body,
            _ = driver.wait_idle() => Err("HTTP/3 connection closed".to_owned()),
        };
        // RFC 9114 §5.2: H3_NO_ERROR closes the connection once the client has its Response.
        connection.close(0x100u32.into(), b"");
        body
    };
    runtime
        .block_on(async {
            tokio::time::timeout(timeout.unwrap_or(Duration::from_secs(2)), exchange).await
        })
        .map_err(|e| e.to_string())?
}

// RFC 9250 §4.2: DNS over QUIC sends one length-prefixed Query per stream with Message ID zero.
fn exchange_quic(port: u16, wire: &[u8], timeout: Option<Duration>) -> Result<Vec<u8>, String> {
    let client = quic_client(b"doq")?;
    let mut framed = u16::try_from(wire.len())
        .map_err(|e| e.to_string())?
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(wire);
    // RFC 9250 §4.2.1: the Message ID is zero over DoQ.
    framed[2..4].fill(0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let exchange = async {
        let mut endpoint =
            quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).map_err(|e| e.to_string())?;
        endpoint.set_default_client_config(client);
        let connection = endpoint
            .connect(([127, 0, 0, 1], port).into(), "localhost")
            .map_err(|e| e.to_string())?
            .await
            .map_err(|e| e.to_string())?;
        let (mut send, mut recv) = connection.open_bi().await.map_err(|e| e.to_string())?;
        send.write_all(&framed).await.map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        let reply = recv
            .read_to_end(usize::from(u16::MAX) + 2)
            .await
            .map_err(|e| e.to_string())?;
        connection.close(0u8.into(), b"");
        reply
            .get(2..)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| "short DoQ response".to_owned())
    };
    runtime
        .block_on(async {
            tokio::time::timeout(timeout.unwrap_or(Duration::from_secs(2)), exchange).await
        })
        .map_err(|e| e.to_string())?
}

// RFC 5936 §2.2: AXFR records remain in their individual DNS Messages.
fn collect_axfr(
    stream: &mut TcpStream,
    first: Vec<u8>,
    query: &[u8],
    key: Option<&pharos_proto::TsigKey>,
) -> Result<Vec<Vec<u8>>, String> {
    let transfer = Message::parse(query).map_err(|e| e.to_string())?;
    let zone = transfer
        .questions()
        .next()
        .filter(|question| question.qtype == Type::AXFR)
        .map(|question| question.name)
        .ok_or("AXFR Query has no AXFR question")?;
    let request = key
        .map(|_| pharos_proto::TsigRecord::parse(query))
        .transpose()
        .map_err(|e| e.to_string())?;
    let mut authentication = key
        .zip(request.as_ref())
        .map(|(key, request)| pharos_proto::TsigStream::new(key, request.mac));
    let mut messages = vec![first];
    let mut soa_count = 0;
    let mut opening_soa = None;
    let mut records = 0;
    loop {
        let current = Message::parse(messages.last().ok_or("missing AXFR Message")?)
            .map_err(|e| e.to_string())?;
        if records == 0 && current.answer_count() == 0 {
            return Err("AXFR opening response has no SOA".into());
        }
        if let Some(authentication) = &mut authentication {
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs();
            // RFC 8945 §5.3.1: validate the chained MAC on the complete AXFR stream.
            authentication
                .verify(messages.last().ok_or("missing AXFR Message")?, now, 0)
                .map_err(|e| format!("invalid AXFR TSIG: {e}"))?;
        }
        for record in current.answers() {
            if soa_count >= 2 || (records == 0 && record.rtype != Type::SOA) {
                return Err("invalid AXFR SOA framing".into());
            }
            if record.rtype == Type::SOA {
                // RFC 5936 §2.2: the opening SOA is first and names the requested zone.
                if soa_count == 0 && !compare::name_equal(record.name, zone) {
                    return Err("AXFR opening SOA does not match requested zone".into());
                }
                let soa = (
                    record.name.to_string(),
                    record.class,
                    record.ttl,
                    record.data().map_err(|e| e.to_string())?.to_string(),
                );
                if opening_soa.as_ref().is_some_and(|opening| opening != &soa) {
                    return Err("AXFR closing SOA differs from opening SOA".into());
                }
                opening_soa = Some(soa);
                soa_count += 1;
            }
            records += 1;
        }
        // RFC 5936 §2.2: the second SOA terminates an AXFR stream.
        if soa_count >= 2 {
            break;
        }
        let mut length = [0; 2];
        // RFC 5936 §2.3: A closed TCP connection terminates the AXFR session.
        stream.read_exact(&mut length).map_err(|e| e.to_string())?;
        let mut wire = vec![0; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut wire).map_err(|e| e.to_string())?;
        messages.push(wire);
    }
    if let Some(authentication) = authentication {
        authentication
            .finish()
            .map_err(|e| format!("invalid AXFR TSIG: {e}"))?;
    }
    Ok(messages)
}

pub(crate) fn ready(server: &mut Server, log_path: &Path, port: u16) -> Result<(), String> {
    let wire = query::parse("ready. A IN udp")?.wire()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if exchange(port, Transport::Udp, &wire).is_ok() {
            return Ok(());
        }
        if server.0.try_wait().map_err(|e| e.to_string())?.is_some() || Instant::now() >= deadline {
            return Err(format!(
                "server on {port} did not start:\n{}",
                fs::read_to_string(log_path).unwrap_or_default()
            ));
        }
        // A TLS-only or QUIC-only Corefile has no UDP Listener, so readiness also tries DNS over TLS and QUIC.
        // These probes can stall on a TCP Listener that expects a PROXY header, so UDP is retried before the deadline check.
        if exchange(port, Transport::Tls, &wire).is_ok()
            || exchange(port, Transport::Https, &wire).is_ok()
            || exchange(port, Transport::Grpc, &wire).is_ok()
            || exchange(port, Transport::Quic, &wire).is_ok()
            || exchange(port, Transport::Https3, &wire).is_ok()
            // A Listener requiring a client certificate rejects every probe above but still accepts the connection.
            || TcpStream::connect(("127.0.0.1", port)).is_ok()
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn kubernetes_ready(wire: &[u8]) -> bool {
    Message::parse(wire).is_ok_and(|message| {
        message.answers().any(
            |record| matches!(record.data(), Ok(Rdata::A(ip)) if ip.octets() == [10, 96, 0, 10]),
        )
    })
}

fn transferred_zone_ready(wire: &[u8]) -> bool {
    Message::parse(wire)
        .is_ok_and(|message| message.rcode() == Rcode::NOERROR && message.answer_count() > 0)
}

fn wait_for_secondary(port: u16, line: &str) -> Result<(), String> {
    let query = query::parse(line)?;
    let wire = query.wire()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if exchange(port, query.transport, &wire).is_ok_and(|replies| {
            replies
                .first()
                .is_some_and(|reply| transferred_zone_ready(reply))
        }) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!("secondary Zone not ready on {port}: {line}"))
}

fn kubernetes_http_ready(response: &[u8]) -> bool {
    // RFC 9110 §15.3.1: A 200 status code indicates that the request succeeded.
    response.starts_with(b"HTTP/1.1 200 ")
}

fn readiness_probe(port: u16) -> bool {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_millis(500)) else {
        return false;
    };
    // RFC 9110 §9.3.1: GET requests the target resource's current representation.
    if stream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .is_err()
        || stream
            .write_all(b"GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .is_err()
    {
        return false;
    }
    let mut response = Vec::new();
    stream.read_to_end(&mut response).is_ok() && kubernetes_http_ready(&response)
}

fn wait_for_kubernetes(
    server: &mut Server,
    log_path: &Path,
    port: u16,
    ready_port: u16,
) -> Result<(), String> {
    let wire = query::parse("web.default.svc.cluster.local. A IN udp")?.wire()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if readiness_probe(ready_port)
            && exchange(port, Transport::Udp, &wire)
                .is_ok_and(|replies| replies.first().is_some_and(|reply| kubernetes_ready(reply)))
        {
            return Ok(());
        }
        if server.0.try_wait().map_err(|e| e.to_string())?.is_some() || Instant::now() >= deadline {
            return Err(format!(
                "Kubernetes fixture not ready on {port}:\n{}",
                fs::read_to_string(log_path).unwrap_or_default()
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn start_kubernetes_api(root: &Path, temp: &Path) -> Result<Server, String> {
    let config = temp.join("kubeconfig");
    let log = fs::File::create(temp.join("kubernetes-api.log")).map_err(|e| e.to_string())?;
    let port = reserve_port()?;
    let number = port.port()?;
    drop(port);
    let mut server = Server(
        Command::new(root.join("target/debug/examples/differential"))
            .arg(&config)
            .arg(number.to_string())
            .stdout(Stdio::from(log.try_clone().map_err(|e| e.to_string())?))
            .stderr(Stdio::from(log))
            .spawn()
            .map_err(|e| format!("starting fake Kubernetes API: {e}"))?,
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while !config.is_file() {
        if server.0.try_wait().map_err(|e| e.to_string())?.is_some() || Instant::now() >= deadline {
            return Err(format!(
                "fake Kubernetes API did not start:\n{}",
                fs::read_to_string(temp.join("kubernetes-api.log")).unwrap_or_default()
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(server)
}

fn kubernetes_corefile(corefile: &str, config: &Path) -> String {
    corefile.replace("{kubeconfig}", &config.to_string_lossy())
}

fn verify_self_test(
    baseline: Result<(), String>,
    injected: Result<(), String>,
    expected: &str,
) -> Result<(), String> {
    baseline.map_err(|error| format!("self-test baseline mismatch: {error}"))?;
    match injected {
        Err(error) if error.contains(expected) => Ok(()),
        Err(error) => Err(format!("self-test detected an unrelated failure: {error}")),
        Ok(()) => Err("self-test did not detect the injected header mismatch".into()),
    }
}

fn scenario(
    path: &Path,
    pharos: &Path,
    coredns: &Path,
    docs: &str,
    self_test: bool,
    mixed: bool,
) -> Result<usize, String> {
    let input = fs::read_to_string(path.join("queries")).map_err(|e| e.to_string())?;
    let dnssec_key = match fs::read_to_string(path.join("verify-dnssec")) {
        Ok(name) => {
            let input = fs::read_to_string(path.join(name.trim())).map_err(|e| e.to_string())?;
            Some(pharos_dnssec::keys::parse_dnskey(&input).map_err(|e| e.to_string())?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
    };
    let expect = match fs::read_to_string(path.join("expect")) {
        Ok(input) => parse_expect(&input, docs)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Expect::default(),
        Err(e) => return Err(e.to_string()),
    };
    let mut corefile = match fs::read_to_string(path.join("Corefile")) {
        Ok(input) => Some(input),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
    };
    let temp = TempDir::new()?;
    let uses_kubernetes = corefile
        .as_deref()
        .is_some_and(|s| s.contains("{kubeconfig}"));
    let _api = if uses_kubernetes {
        let server = start_kubernetes_api(crate::root(), &temp.0)?;
        let config = fs::canonicalize(temp.0.join("kubeconfig")).map_err(|e| e.to_string())?;
        corefile = corefile.map(|s| kubernetes_corefile(&s, &config));
        Some(server)
    } else {
        None
    };
    let (pcwd, ccwd) = (temp.0.join("pharos"), temp.0.join("coredns"));
    copy_fixtures(path, &pcwd)?;
    copy_fixtures(path, &ccwd)?;
    let (pp, cp) = (reserve_port()?, reserve_port()?);
    let primary_corefile = match fs::read_to_string(path.join("PrimaryCorefile")) {
        Ok(input) => Some(input),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
    };
    let has_port2 =
        corefile.as_deref().is_some_and(|s| s.contains("{port2}")) || primary_corefile.is_some();
    let has_metrics = corefile
        .as_deref()
        .is_some_and(|s| s.contains("{metrics_port}"));
    if uses_kubernetes && !has_metrics {
        return Err("Kubernetes scenarios require a {metrics_port} readiness listener".into());
    }
    let (pp2, cp2) = (
        has_port2.then(reserve_port).transpose()?,
        has_port2.then(reserve_port).transpose()?,
    );
    let (pm, cm) = (
        has_metrics.then(reserve_port).transpose()?,
        has_metrics.then(reserve_port).transpose()?,
    );
    let (pp_num, cp_num) = (pp.port()?, cp.port()?);
    let optional_port =
        |port: &Option<ReservedPort>| port.as_ref().map_or(Ok(0), ReservedPort::port);
    let (pp2_num, cp2_num) = (optional_port(&pp2)?, optional_port(&cp2)?);
    let (pm_num, cm_num) = (optional_port(&pm)?, optional_port(&cm)?);
    // shortcut: another process can bind the port before startup; pass bound sockets to servers when supported.
    let (pprimary, cprimary) = if primary_corefile.is_some() {
        let (pdir, cdir) = (pcwd.join("primary"), ccwd.join("primary"));
        copy_fixtures(path, &pdir)?;
        copy_fixtures(path, &cdir)?;
        (pdir, cdir)
    } else {
        (pcwd.clone(), ccwd.clone())
    };
    drop((pp, pp2, pm));
    let mut p_primary = if let Some(conf) = primary_corefile.as_deref() {
        let binary = if mixed { coredns } else { pharos };
        let mut server = start(
            binary,
            &pprimary,
            pp_num,
            pp2_num,
            pm_num,
            Some(conf),
            !mixed,
        )?;
        ready(&mut server, &pprimary.with_extension("server.log"), pp2_num)?;
        Some(server)
    } else {
        None
    };
    let mut p = start(
        pharos,
        &pcwd,
        pp_num,
        pp2_num,
        pm_num,
        corefile.as_deref(),
        true,
    )?;
    ready(&mut p, &pcwd.with_extension("server.log"), pp_num)?;
    if uses_kubernetes {
        wait_for_kubernetes(&mut p, &pcwd.with_extension("server.log"), pp_num, pm_num)?;
    }
    if has_port2 && primary_corefile.is_none() {
        ready(&mut p, &pcwd.with_extension("server.log"), pp2_num)?;
    }
    drop((cp, cp2, cm));
    let mut c_primary = if let Some(conf) = primary_corefile.as_deref() {
        let binary = if mixed { pharos } else { coredns };
        let mut server = start(
            binary,
            &cprimary,
            cp_num,
            cp2_num,
            cm_num,
            Some(conf),
            mixed,
        )?;
        ready(&mut server, &cprimary.with_extension("server.log"), cp2_num)?;
        Some(server)
    } else {
        None
    };
    let mut c = start(
        coredns,
        &ccwd,
        cp_num,
        cp2_num,
        cm_num,
        corefile.as_deref(),
        false,
    )?;
    ready(&mut c, &ccwd.with_extension("server.log"), cp_num)?;
    if uses_kubernetes {
        wait_for_kubernetes(&mut c, &ccwd.with_extension("server.log"), cp_num, cm_num)?;
    }
    if has_port2 && primary_corefile.is_none() {
        ready(&mut c, &ccwd.with_extension("server.log"), cp2_num)?;
    }
    if let Ok(line) = fs::read_to_string(path.join("wait-zone")) {
        wait_for_secondary(pp_num, line.trim())?;
        wait_for_secondary(cp_num, line.trim())?;
    }
    let mut count = 0;
    let phases = if path.join("next-zone").is_file() {
        2
    } else {
        1
    };
    for phase in 0..phases {
        if phase == 1 {
            replace_zone(&path.join("next-zone"), "db.zone", &pprimary, &cprimary)?;
            let wait = fs::read_to_string(path.join("next-wait")).map_err(|e| e.to_string())?;
            wait_for_secondary(pp_num, wait.trim())?;
            wait_for_secondary(cp_num, wait.trim())?;
        }
        for line in input
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
        {
            let query = query::parse(line).map_err(|e| format!("{line}: {e}"))?;
            let wire = query.wire()?;
            let key = query.axfr_key();
            let (proxy, key) = (query.proxy.as_ref(), key.as_ref());
            // RFC 2136 §4.1: Send the request to the authoritative test-server endpoint.
            let presult = exchange_proxied(pp_num, query.transport, &wire, key, proxy);
            let cresult = exchange_proxied(cp_num, query.transport, &wire, key, proxy);
            // A Query listed as `unanswered` must be refused or dropped by both servers, as a PROXY `reject` policy does.
            if expect
                .unanswered
                .iter()
                .any(|unanswered| unanswered == line)
            {
                if presult.is_ok() || cresult.is_ok() {
                    return Err(format!(
                        "{line}: expected no answer (Pharos answered: {}, CoreDNS answered: {})",
                        presult.is_ok(),
                        cresult.is_ok()
                    ));
                }
                // A crashed server also refuses, which must not satisfy `unanswered`.
                if p.0.try_wait().map_err(|e| e.to_string())?.is_some()
                    || c.0.try_wait().map_err(|e| e.to_string())?.is_some()
                {
                    return Err(format!("{line}: a server exited instead of refusing"));
                }
                count += 1;
                continue;
            }
            let pwires = presult.map_err(|e| format!("Pharos {line}: {e}"))?;
            let cwires = cresult.map_err(|e| format!("CoreDNS {line}: {e}"))?;
            let is_axfr = Message::parse(&wire)
                .map_err(|e| format!("{line}: {e}"))?
                .questions()
                .next()
                .is_some_and(|question| question.qtype == Type::AXFR);
            if is_axfr && query.transport == Transport::Tcp {
                let pm = Message::parse(pwires.first().ok_or("Pharos AXFR has no response")?)
                    .map_err(|e| format!("Pharos {line}: {e}"))?;
                let cm = Message::parse(cwires.first().ok_or("CoreDNS AXFR has no response")?)
                    .map_err(|e| format!("CoreDNS {line}: {e}"))?;
                check_rcode(&expect, line, pm.rcode()).map_err(|e| format!("Pharos: {e}"))?;
                check_rcode(&expect, line, cm.rcode()).map_err(|e| format!("CoreDNS: {e}"))?;
                compare::compare_axfr(
                    &pwires,
                    &cwires,
                    expect.ttl,
                    expect.mask_soa_serial,
                    expect.mask_rrsig,
                )
                .map_err(|e| format!("{line}:\n{e}"))?;
                count += 1;
                continue;
            }
            let mut pwire = pwires.into_iter().next().ok_or("Pharos has no response")?;
            let cwire = cwires.into_iter().next().ok_or("CoreDNS has no response")?;
            if pwire.len() < 4 || cwire.len() < 4 {
                return Err(format!("{line}: truncated Response header"));
            }
            apply_deviation(&expect, line, &mut pwire, &cwire)?;
            let pm = Message::parse(&pwire).map_err(|e| format!("Pharos {line}: {e}"))?;
            let cm = Message::parse(&cwire).map_err(|e| format!("CoreDNS {line}: {e}"))?;
            check_rcode(&expect, line, pm.rcode()).map_err(|e| format!("Pharos: {e}"))?;
            check_rcode(&expect, line, cm.rcode()).map_err(|e| format!("CoreDNS: {e}"))?;
            check_answer(&expect, line, &pm).map_err(|e| format!("Pharos: {e}"))?;
            check_answer(&expect, line, &cm).map_err(|e| format!("CoreDNS: {e}"))?;
            if let Some(key) = &dnssec_key
                && line.split_whitespace().any(|part| part == "+dnssec")
            {
                let now = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_err(|e| e.to_string())?
                    .as_secs() as u32;
                dnssec::validate_response(&pm, key, now)
                    .map_err(|e| format!("Pharos {line}: {e}"))?;
                dnssec::validate_response(&cm, key, now)
                    .map_err(|e| format!("CoreDNS {line}: {e}"))?;
            }
            let p_signed = if key.is_some() && pm.rcode() == Rcode::NOERROR {
                false
            } else {
                query
                    .check_response_tsig(&wire, &pwire)
                    .map_err(|e| format!("Pharos {line}: {e}"))?
            };
            let c_signed = if key.is_some() && cm.rcode() == Rcode::NOERROR {
                false
            } else {
                query
                    .check_response_tsig(&wire, &cwire)
                    .map_err(|e| format!("CoreDNS {line}: {e}"))?
            };
            let pm = if p_signed {
                pm.without_final_tsig().ok_or("missing Pharos TSIG")?
            } else {
                pm
            };
            let cm = if c_signed {
                cm.without_final_tsig().ok_or("missing CoreDNS TSIG")?
            } else {
                cm
            };
            let result = compare::compare_with_soa_serial(
                &pm,
                &cm,
                expect.ttl,
                expect.mask_srv_port,
                expect.mask_soa_serial,
                expect.dedupe_additional,
                expect.mask_rrsig,
            );
            if self_test {
                let mut corrupted = pwire.clone();
                corrupted[2] ^= 4;
                let bad = Message::parse(&corrupted).map_err(|e| format!("Pharos {line}: {e}"))?;
                let bad = if p_signed {
                    bad.without_final_tsig().ok_or("missing Pharos TSIG")?
                } else {
                    bad
                };
                let expected = format!(
                    ";; HEADER flags:\n- 0x{:04x}\n+ 0x{:04x}",
                    bad.flags(),
                    cm.flags()
                );
                let injected = compare::compare_with_soa_serial(
                    &bad,
                    &cm,
                    expect.ttl,
                    expect.mask_srv_port,
                    expect.mask_soa_serial,
                    expect.dedupe_additional,
                    expect.mask_rrsig,
                );
                verify_self_test(result, injected, &expected)
                    .map_err(|e| format!("{line}: {e}"))?;
                println!("self-test detected injected header mismatch: {line}");
                return Ok(count + 1);
            }
            result.map_err(|e| format!("{line}:\n{e}"))?;
            count += 1;
        }
    }
    if count == 0 {
        return Err("scenario has no Queries".into());
    }
    drop((p_primary.take(), c_primary.take()));
    Ok(count)
}

pub(crate) fn run(root: &Path, coredns: &Path, self_test: bool) -> Result<(), String> {
    let status = Command::new("cargo")
        .args(["build", "-p", "pharos-dns"])
        .current_dir(root)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("building Pharos failed: {status}"));
    }
    let status = Command::new("cargo")
        .args([
            "build",
            "-p",
            "pharos-kubernetes",
            "--example",
            "differential",
        ])
        .current_dir(root)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("building Kubernetes fixture failed: {status}"));
    }
    let pharos = root.join("target/debug/pharos");
    let docs = fs::read_to_string(root.join("docs/compatibility.md")).map_err(|e| e.to_string())?;
    let mut paths = fs::read_dir(root.join("tests/differential"))
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect::<Vec<_>>();
    paths.sort();
    // PHAROS_DIFF_SCENARIOS=name1,name2 runs only those scenarios while iterating.
    if let Ok(only) = env::var("PHAROS_DIFF_SCENARIOS") {
        let only: Vec<_> = only.split(',').collect();
        if let Some(missing) = only.iter().find(|name| {
            !paths
                .iter()
                .any(|path| path.file_name().and_then(|n| n.to_str()) == Some(**name))
        }) {
            return Err(format!(
                "PHAROS_DIFF_SCENARIOS names unknown scenario {missing}"
            ));
        }
        paths.retain(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| only.contains(&name))
        });
    }
    if paths.is_empty() {
        return Err("no differential scenarios".into());
    }
    println!("{:<24} {:>7}  result", "scenario", "queries");
    let mut failures = Vec::new();
    for path in paths {
        let name = path.file_name().unwrap().to_string_lossy();
        // Ports are released before servers start, so another process can take one; retry once with fresh ports.
        let run_scenario = || -> Result<usize, String> {
            let mut count = scenario(&path, &pharos, coredns, &docs, self_test, false)?;
            if !self_test && path.join("PrimaryCorefile").is_file() {
                count += scenario(&path, &pharos, coredns, &docs, false, true)?;
            }
            Ok(count)
        };
        let result = match run_scenario() {
            Err(error)
                if error
                    .to_ascii_lowercase()
                    .contains("address already in use") =>
            {
                run_scenario()
            }
            result => result,
        };
        match result {
            Ok(count) => println!("{name:<24} {count:>7}  PASS"),
            Err(error) => {
                println!("{name:<24} {:>7}  FAIL", "-");
                failures.push(format!("{name}: {error}"));
            }
        }
        if self_test {
            break;
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        TempDir, apply_deviation, compare, copy_fixtures, kubernetes_corefile, kubernetes_ready,
        parse_expect, reserve_port, start,
    };

    #[test]
    fn replacement_zone_is_copied_to_both_primaries() {
        let temp = TempDir::new().unwrap();
        let source = temp.0.join("next-zone");
        let pharos = temp.0.join("pharos");
        let coredns = temp.0.join("coredns");
        std::fs::write(&source, "serial 2").unwrap();
        std::fs::create_dir(&pharos).unwrap();
        std::fs::create_dir(&coredns).unwrap();
        super::replace_zone(&source, "db.zone", &pharos, &coredns).unwrap();
        assert_eq!(
            std::fs::read_to_string(pharos.join("db.zone")).unwrap(),
            "serial 2"
        );
        assert_eq!(
            std::fs::read_to_string(coredns.join("db.zone")).unwrap(),
            "serial 2"
        );
    }

    #[test]
    fn expected_rcode_is_checked_for_exact_query() {
        let expect = parse_expect("rcode REFUSED | example.org. AXFR IN tcp", "").unwrap();
        assert!(
            super::check_rcode(
                &expect,
                "example.org. AXFR IN tcp",
                pharos_proto::Rcode::REFUSED
            )
            .is_ok()
        );
        assert!(
            super::check_rcode(
                &expect,
                "example.org. AXFR IN tcp",
                pharos_proto::Rcode::NOERROR
            )
            .is_err()
        );
        assert!(
            super::check_rcode(&expect, "other. AXFR IN tcp", pharos_proto::Rcode::NOERROR).is_ok()
        );
        assert!(parse_expect("rcode BOGUS | example.org. AXFR IN tcp", "").is_err());
    }

    #[test]
    fn expected_address_requires_a_matching_answer() {
        let expect = parse_expect("answer 192.0.2.1 | example.org. A IN udp", "").unwrap();
        let mut wire = Vec::new();
        let name: pharos_proto::Name = "example.org.".parse().unwrap();
        let name = pharos_proto::NameRef::parse(name.as_wire(), 0).unwrap();
        let mut builder = pharos_proto::MessageBuilder::new(&mut wire, 512, 0, 0x8400).unwrap();
        builder
            .record(
                pharos_proto::Section::Answer,
                name,
                pharos_proto::Type::A,
                pharos_proto::Class::IN,
                60,
                &[192, 0, 2, 1],
            )
            .unwrap();
        let _ = builder.finish();
        let message = pharos_proto::Message::parse(&wire).unwrap();
        assert!(super::check_answer(&expect, "example.org. A IN udp", &message).is_ok());
        let wrong = parse_expect("answer 192.0.2.2 | example.org. A IN udp", "").unwrap();
        assert!(super::check_answer(&wrong, "example.org. A IN udp", &message).is_err());
    }

    #[test]
    fn axfr_comparison_collects_all_messages() {
        use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Section, Type};
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut length = [0; 2];
            socket.read_exact(&mut length).unwrap();
            let mut request = vec![0; usize::from(u16::from_be_bytes(length))];
            socket.read_exact(&mut request).unwrap();
            let name: Name = "example.org.".parse().unwrap();
            let name = NameRef::parse(name.as_wire(), 0).unwrap();
            for last in [false, true] {
                let mut wire = Vec::new();
                let mut builder = MessageBuilder::new(&mut wire, 65535, 1, 0x8400).unwrap();
                builder.question(name, Type::AXFR, Class::IN).unwrap();
                if !last {
                    builder
                        .record_with(Section::Answer, name, Type::SOA, Class::IN, 60, |w| {
                            w.write_name(name)?;
                            w.write_name(name)?;
                            for v in [1_u32, 2, 3, 4, 5] {
                                w.write_bytes(&v.to_be_bytes())?;
                            }
                            Ok(())
                        })
                        .unwrap();
                }
                for _ in 0..2500 {
                    builder
                        .record(
                            Section::Answer,
                            name,
                            Type::A,
                            Class::IN,
                            60,
                            &[192, 0, 2, 1],
                        )
                        .unwrap();
                }
                if last {
                    builder
                        .record_with(Section::Answer, name, Type::SOA, Class::IN, 60, |w| {
                            w.write_name(name)?;
                            w.write_name(name)?;
                            for v in [1_u32, 2, 3, 4, 5] {
                                w.write_bytes(&v.to_be_bytes())?;
                            }
                            Ok(())
                        })
                        .unwrap();
                }
                let _ = builder.finish();
                socket
                    .write_all(&(wire.len() as u16).to_be_bytes())
                    .unwrap();
                socket.write_all(&wire).unwrap();
            }
        });
        let request = crate::query::parse("example.org. AXFR IN tcp +norec")
            .unwrap()
            .wire()
            .unwrap();
        let messages = super::exchange(port, crate::query::Transport::Tcp, &request).unwrap();
        assert_eq!(messages.len(), 2);
        assert!(messages.iter().map(Vec::len).sum::<usize>() > u16::MAX as usize);
        assert_eq!(
            messages
                .iter()
                .map(|wire| usize::from(Message::parse(wire).unwrap().answer_count()))
                .sum::<usize>(),
            5002
        );
        server.join().unwrap();
    }

    #[test]
    fn axfr_requires_nonempty_opening_soa_for_requested_zone() {
        use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Section, Type};
        use std::io::{Read, Write};

        for wrong_zone in [false, true] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut length = [0; 2];
                socket.read_exact(&mut length).unwrap();
                let mut request = vec![0; usize::from(u16::from_be_bytes(length))];
                socket.read_exact(&mut request).unwrap();
                let request_message = Message::parse(&request).unwrap();
                let question = request_message.questions().next().unwrap();
                let mut wire = Vec::new();
                let mut builder = MessageBuilder::new(&mut wire, 65535, 0, 0x8400).unwrap();
                builder
                    .question(question.name, question.qtype, question.qclass)
                    .unwrap();
                if wrong_zone {
                    let owner: Name = "other.org.".parse().unwrap();
                    let owner = NameRef::parse(owner.as_wire(), 0).unwrap();
                    builder
                        .record_with(Section::Answer, owner, Type::SOA, Class::IN, 60, |writer| {
                            writer.write_name(owner)?;
                            writer.write_name(owner)?;
                            for value in [1_u32, 2, 3, 4, 5] {
                                writer.write_bytes(&value.to_be_bytes())?;
                            }
                            Ok(())
                        })
                        .unwrap();
                }
                let _ = builder.finish();
                socket
                    .write_all(&(wire.len() as u16).to_be_bytes())
                    .unwrap();
                socket.write_all(&wire).unwrap();
            });
            let request = crate::query::parse("example.org. AXFR IN tcp +norec")
                .unwrap()
                .wire()
                .unwrap();
            let error = super::exchange(port, crate::query::Transport::Tcp, &request).unwrap_err();
            assert!(
                error.contains(if wrong_zone {
                    "does not match"
                } else {
                    "no SOA"
                }),
                "{error}"
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn signed_axfr_collects_and_authenticates_every_message() {
        use pharos_proto::{
            Class, Message, MessageBuilder, Name, NameRef, Section, TsigAlgorithm, TsigKey,
            TsigRecord, TsigStream, Type,
        };
        use std::io::{Read, Write};
        for corrupt in [None, Some(0), Some(1)] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut length = [0; 2];
                socket.read_exact(&mut length).unwrap();
                let mut request = vec![0; usize::from(u16::from_be_bytes(length))];
                socket.read_exact(&mut request).unwrap();
                let query_mac = TsigRecord::parse(&request).unwrap().mac;
                let key = TsigKey::new("key.".parse().unwrap(), TsigAlgorithm::Sha256, b"secret");
                let mut signer = TsigStream::new(&key, query_mac);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let name: Name = "example.org.".parse().unwrap();
                let name = NameRef::parse(name.as_wire(), 0).unwrap();
                for (index, last) in [false, true].into_iter().enumerate() {
                    let mut wire = Vec::new();
                    let mut builder = MessageBuilder::new(&mut wire, 65535, 0, 0x8400).unwrap();
                    builder.question(name, Type::AXFR, Class::IN).unwrap();
                    if last {
                        builder
                            .record(
                                Section::Answer,
                                name,
                                Type::A,
                                Class::IN,
                                60,
                                &[192, 0, 2, 1],
                            )
                            .unwrap();
                    }
                    builder
                        .record_with(Section::Answer, name, Type::SOA, Class::IN, 60, |w| {
                            w.write_name(name)?;
                            w.write_name(name)?;
                            for value in [1_u32, 2, 3, 4, 5] {
                                w.write_bytes(&value.to_be_bytes())?;
                            }
                            Ok(())
                        })
                        .unwrap();
                    let _ = builder.finish();
                    signer.sign(&mut wire, now, 300).unwrap();
                    if corrupt == Some(index) {
                        let byte = wire.len() - 8;
                        wire[byte] ^= 1;
                    }
                    let _ = socket.write_all(&(wire.len() as u16).to_be_bytes());
                    let _ = socket.write_all(&wire);
                }
            });
            let query =
                crate::query::parse("example.org. AXFR IN tcp +tsig=key.:c2VjcmV0").unwrap();
            let wire = query.wire().unwrap();
            let key = TsigKey::new("key.".parse().unwrap(), TsigAlgorithm::Sha256, b"secret");
            let result =
                super::exchange_with_key(port, crate::query::Transport::Tcp, &wire, Some(&key));
            if corrupt.is_some() {
                assert!(result.is_err(), "{corrupt:?}");
            } else {
                assert_eq!(
                    result
                        .unwrap()
                        .iter()
                        .map(|wire| usize::from(Message::parse(wire).unwrap().answer_count()))
                        .sum::<usize>(),
                    3
                );
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn self_test_accepts_only_the_injected_header_mismatch() {
        let expected = ";; HEADER flags:\n- 0x8500\n+ 0x8100";
        assert!(
            super::verify_self_test(Ok(()), Err(format!("details\n{expected}")), expected).is_ok()
        );
        assert!(super::verify_self_test(Ok(()), Ok(()), expected).is_err());
        assert!(super::verify_self_test(Ok(()), Err("startup failure".into()), expected).is_err());
        assert!(
            super::verify_self_test(
                Err("unrelated mismatch".into()),
                Err(expected.into()),
                expected
            )
            .is_err()
        );
    }

    #[test]
    fn kubernetes_http_readiness_requires_ok() {
        assert!(super::kubernetes_http_ready(b"HTTP/1.1 200 OK\r\n\r\nOK"));
        assert!(!super::kubernetes_http_ready(
            b"HTTP/1.1 503 Service Unavailable\r\n\r\nkubernetes"
        ));
        assert!(!super::kubernetes_http_ready(b"not an HTTP response"));
    }

    #[test]
    fn readiness_probe_queries_the_ready_endpoint() {
        use std::io::{Read, Write};
        let listener = super::reserve_port().unwrap().tcp;
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0; 256];
            let n = socket.read(&mut request).unwrap();
            assert!(request[..n].starts_with(b"GET /ready HTTP/1.1\r\n"));
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .unwrap();
        });
        assert!(super::readiness_probe(port));
        server.join().unwrap();
    }

    #[test]
    fn kubernetes_scenarios_expose_readiness() {
        let root = crate::root().join("tests/differential");
        let scenarios: Vec<_> = std::fs::read_dir(root)
            .unwrap()
            .map(Result::unwrap)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("kubernetes-")
            })
            .collect();
        assert!(!scenarios.is_empty());
        for scenario in scenarios {
            let corefile = std::fs::read_to_string(scenario.path().join("Corefile")).unwrap();
            assert!(
                corefile.contains("ready 127.0.0.1:{metrics_port}"),
                "{}",
                scenario.path().display()
            );
        }
    }

    #[test]
    fn both_processes_receive_the_same_absolute_kubeconfig() {
        let temp = TempDir::new().unwrap();
        let config = std::fs::canonicalize(&temp.0).unwrap().join("kubeconfig");
        assert!(config.is_absolute());
        let corefile = kubernetes_corefile(
            ".:{port} {\n kubernetes cluster.local {\n kubeconfig {kubeconfig}\n }\n}\n",
            &config,
        );
        for (name, pharos) in [("pharos", true), ("coredns", false)] {
            let cwd = temp.0.join(name);
            std::fs::create_dir(&cwd).unwrap();
            let _server = start(
                std::path::Path::new("/usr/bin/true"),
                &cwd,
                1001,
                0,
                0,
                Some(&corefile),
                pharos,
            )
            .unwrap();
            let written = std::fs::read_to_string(cwd.join("Corefile")).unwrap();
            assert!(written.contains(&format!("kubeconfig {}", config.display())));
            assert!(!written.contains("{kubeconfig}"));
        }
    }

    #[test]
    fn soa_serial_mask_must_be_explicit() {
        assert!(!parse_expect("", "").unwrap().mask_soa_serial);
        assert!(parse_expect("mask soa.serial", "").unwrap().mask_soa_serial);
        assert!(parse_expect("mask soa", "").is_err());
    }

    #[test]
    fn rrsig_mask_is_an_explicit_expectation() {
        assert_eq!(
            parse_expect("", "").unwrap().mask_rrsig,
            compare::RrsigMask::None
        );
        assert_eq!(
            parse_expect("mask rrsig", "").unwrap().mask_rrsig,
            compare::RrsigMask::FixedValidity
        );
        assert!(parse_expect("mask rrsig.extra", "").is_err());
    }

    #[test]
    fn kubernetes_readiness_requires_fixture_service_answer() {
        let mut response = [
            0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1,
            0, 0, 0, 5, 0, 4, 10, 96, 0, 10,
        ];
        assert!(kubernetes_ready(&response));
        response[33] = 11;
        assert!(!kubernetes_ready(&response));
        assert!(!kubernetes_ready(&response[..3]));
    }

    #[test]
    fn substitutes_dns_upstream_and_metrics_ports_for_each_server() {
        let temp = TempDir::new().unwrap();
        let config = ".:{port} {\n    forward . 127.0.0.1:{port2}\n    prometheus localhost:{metrics_port}\n}\n# {loopback}\n";
        let loopback = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let pharos = temp.0.join("pharos");
        let coredns = temp.0.join("coredns");
        std::fs::create_dir(&pharos).unwrap();
        std::fs::create_dir(&coredns).unwrap();
        let _p = start(
            std::path::Path::new("/usr/bin/true"),
            &pharos,
            1001,
            1003,
            1002,
            Some(config),
            true,
        )
        .unwrap();
        let _c = start(
            std::path::Path::new("/usr/bin/true"),
            &coredns,
            2001,
            2003,
            2002,
            Some(config),
            false,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(pharos.join("Corefile")).unwrap(),
            format!(
                ".:1001 {{\n    forward . 127.0.0.1:1003\n    prometheus localhost:1002\n}}\n# {loopback}\n"
            )
        );
        assert_eq!(
            std::fs::read_to_string(coredns.join("Corefile")).unwrap(),
            format!(
                ".:2001 {{\n    forward . 127.0.0.1:2003\n    prometheus localhost:2002\n}}\n# {loopback}\n"
            )
        );
    }

    #[test]
    fn reserved_ports_are_distinct_and_block_both_transports() {
        let first = reserve_port().unwrap();
        let second = reserve_port().unwrap();
        let port = first.port().unwrap();
        assert_ne!(port, second.port().unwrap());
        assert!((10_000..=32_767).contains(&port));
        assert!((10_000..=32_767).contains(&second.port().unwrap()));
        assert!(std::net::TcpListener::bind(("0.0.0.0", port)).is_err());
        assert!(std::net::UdpSocket::bind(("0.0.0.0", port)).is_err());
    }

    #[test]
    fn rejects_deviation_without_documented_heading() {
        let docs = "# Compatibility\n\n## EDNS\n";
        assert!(parse_expect("deviation EDNS\n", docs).is_ok());
        assert!(parse_expect("deviation Missing\n", docs).is_err());
    }

    #[test]
    fn unanswered_expectation_names_a_query() {
        let expect = parse_expect("unanswered example. A IN tcp\n", "").unwrap();
        assert_eq!(expect.unanswered, ["example. A IN tcp"]);
        assert!(parse_expect("unanswered \n", "").is_err());
    }

    #[test]
    fn proxy_header_prefixes_the_datagram_or_precedes_it() {
        let request = crate::query::parse("example. A IN udp +proxy=v2,192.0.2.7:4242,first")
            .unwrap()
            .wire()
            .unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let port = socket.local_addr().unwrap().port();
        let proxy = crate::proxy_header::Proxy::parse("v2,192.0.2.7:4242,first").unwrap();
        let server = std::thread::spawn(move || {
            let mut datagram = [0; 512];
            let (len, peer) = socket.recv_from(&mut datagram).unwrap();
            let header = datagram[..len].to_vec();
            let (len, _) = socket.recv_from(&mut datagram).unwrap();
            socket.send_to(&datagram[..len], peer).unwrap();
            header
        });
        let reply = super::exchange_proxied(
            port,
            crate::query::Transport::Udp,
            &request,
            None,
            Some(&proxy),
        )
        .unwrap();
        // The first datagram is the 28-octet header alone; the second is the unmodified Query.
        assert_eq!(server.join().unwrap().len(), 28);
        assert_eq!(reply, [request]);
    }

    #[test]
    fn proxy_header_precedes_the_tcp_stream() {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut head = [0; 64];
            let length = socket.read(&mut head).unwrap();
            head[..length].to_vec()
        });
        let request = crate::query::parse("example. A IN tcp +proxy=v1,255.255.255.255:65535")
            .unwrap()
            .wire()
            .unwrap();
        let proxy = crate::proxy_header::Proxy::parse("v1,255.255.255.255:65535").unwrap();
        // The stub never answers, so only the header the client wrote first is checked.
        let _ = super::exchange_proxied(
            port,
            crate::query::Transport::Tcp,
            &request,
            None,
            Some(&proxy),
        );
        assert!(
            server
                .join()
                .unwrap()
                .starts_with(b"PROXY TCP4 255.255.255.255 127.0.0.1 65535")
        );
    }

    #[test]
    fn rejects_unknown_masks_and_options() {
        assert!(parse_expect("mask everything\n", "").is_err());
        assert!(parse_expect("ttl nope\n", "").is_err());
        assert!(parse_expect("surprise true\n", "").is_err());
    }

    #[test]
    fn deviation_matches_only_the_documented_query_and_exact_flags() {
        let expect = parse_expect(
            "deviation EDNS | example. A IN udp | flags=0x8505:0x8105",
            "## EDNS\n",
        )
        .unwrap();
        let mut pharos = [0, 1, 0x85, 5];
        let coredns = [0, 1, 0x81, 5];
        apply_deviation(&expect, "other. A IN udp", &mut pharos, &coredns).unwrap();
        assert_eq!(pharos[2], 0x85);
        apply_deviation(&expect, "example. A IN udp", &mut pharos, &coredns).unwrap();
        assert_eq!(pharos, coredns);
        assert!(
            parse_expect(
                "deviation Missing | example. A IN udp | flags=0x8505:0x8105",
                "## EDNS\n"
            )
            .is_err()
        );
    }

    #[test]
    fn copies_nested_fixtures_even_when_names_match_scenario_files() {
        let temp = TempDir::new().unwrap();
        let source = temp.0.join("source");
        std::fs::create_dir_all(source.join("fixtures")).unwrap();
        std::fs::write(source.join("queries"), "scenario").unwrap();
        std::fs::write(source.join("fixtures/queries"), "fixture").unwrap();
        let target = temp.0.join("target");
        copy_fixtures(&source, &target).unwrap();
        assert!(!target.join("queries").exists());
        assert_eq!(
            std::fs::read_to_string(target.join("fixtures/queries")).unwrap(),
            "fixture"
        );
    }
}
