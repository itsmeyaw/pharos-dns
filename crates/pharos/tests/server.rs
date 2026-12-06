#![forbid(unsafe_code)]

mod support;

use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn multisocket_serves_udp_and_tcp() {
    let dir = std::env::temp_dir().join(format!("pharos-multisocket-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let port = support::free_port();
    fs::write(
        dir.join("Corefile"),
        format!(".:{port} {{\n multisocket 3\n whoami\n}}\n"),
    )
    .unwrap();
    let pidfile = dir.join("pid");
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_pharos"))
            .current_dir(&dir)
            .arg("--pidfile")
            .arg(&pidfile)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while !pidfile.exists() {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "server exited early"
        );
        assert!(Instant::now() < deadline, "server did not start");
        thread::sleep(Duration::from_millis(20));
    }
    // RFC 1035 §4.1.1: The query sets opcode QUERY and QDCOUNT to one.
    // RFC 9619 §4: This standard Query carries exactly one Question.
    let query = [
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
    ];
    let address = ("127.0.0.1", port);
    // RFC 7766 §5: General-purpose DNS implementations support both UDP and TCP.
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    // RFC 1035 §4.2.1: UDP carries standard DNS queries as datagrams.
    udp.send_to(&query, address).unwrap();
    let mut response = [0; 1024];
    let n = udp.recv(&mut response).unwrap();
    assert!(n > 12 && response[..n].windows(4).any(|w| w == b"_udp"));
    let mut tcp = TcpStream::connect(address).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    // RFC 1035 §4.2.2: TCP DNS messages use a two-octet length excluding the prefix.
    tcp.write_all(&(query.len() as u16).to_be_bytes()).unwrap();
    tcp.write_all(&query).unwrap();
    let mut len = [0; 2];
    tcp.read_exact(&mut len).unwrap();
    let mut response = vec![0; u16::from_be_bytes(len) as usize];
    tcp.read_exact(&mut response).unwrap();
    assert!(response.windows(4).any(|w| w == b"_tcp"));
    drop(tcp);
    assert!(
        Command::new("kill")
            .args(["-TERM", &process.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(process.0.wait().unwrap().code(), Some(0));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sigterm_lameduck_keeps_dns_and_health_while_ready_is_unavailable() {
    fn http(port: u16, path: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        // RFC 9110 §7.2: HTTP/1.1 requests include Host to identify the target authority.
        // RFC 9110 §9.3.1: GET requests the current representation of the target resource.
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }
    let dir = std::env::temp_dir().join(format!("pharos-health-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (dns, ready, health) = (
        support::free_port(),
        support::free_port(),
        support::free_port(),
    );
    assert!(dns != ready && dns != health && ready != health);
    let config = format!(
        ".:{dns} {{\n ready 127.0.0.1:{ready}\n health 127.0.0.1:{health} {{\n lameduck 3s\n }}\n whoami\n}}\n"
    );
    fs::write(dir.join("Corefile"), config).unwrap();
    let pidfile = dir.join("pid");
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_pharos"))
            .current_dir(&dir)
            .arg("--pidfile")
            .arg(&pidfile)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while !pidfile.exists() {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "server exited early"
        );
        assert!(Instant::now() < deadline, "server did not start");
        thread::sleep(Duration::from_millis(20));
    }
    // RFC 9110 §15.3.1: 200 indicates that the request succeeded.
    assert!(http(ready, "/ready").starts_with("HTTP/1.1 200"));
    assert!(
        Command::new("kill")
            .args(["-TERM", &process.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let response = http(ready, "/ready");
        // RFC 9110 §15.6.4: 503 indicates temporary inability to handle a request.
        if response.starts_with("HTTP/1.1 503") {
            assert!(response.ends_with("Service temporarily unavailable: Shutting down"));
            break;
        }
        assert!(Instant::now() < deadline, "readiness did not change");
        thread::sleep(Duration::from_millis(10));
    }
    let response = http(health, "/health");
    assert!(response.starts_with("HTTP/1.1 200") && response.ends_with("\r\n\r\nOK"));
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let query = [
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
    ];
    udp.send_to(&query, ("127.0.0.1", dns)).unwrap();
    let mut response = [0; 1024];
    let len = udp.recv(&mut response).unwrap();
    assert!(len > 12 && response[2] & 0x80 != 0);
    assert!(pidfile.exists());
    thread::sleep(Duration::from_secs(1));
    let response = http(ready, "/ready");
    assert!(
        response.starts_with("HTTP/1.1 503")
            && response.ends_with("Service temporarily unavailable: Shutting down")
    );
    let response = http(health, "/health");
    assert!(response.starts_with("HTTP/1.1 200") && response.ends_with("\r\n\r\nOK"));
    assert_eq!(process.0.wait().unwrap().code(), Some(0));
    assert!(!pidfile.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn default_server_answers_udp_and_tcp_then_removes_pidfile() {
    let dir = std::env::temp_dir().join(format!("pharos-e2e-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let port = support::free_port();
    let pidfile = dir.join("pharos.pid");
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_pharos"))
            .current_dir(&dir)
            .args(["-p", &port.to_string(), "--pidfile"])
            .arg(&pidfile)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while !pidfile.exists() {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "server exited early"
        );
        assert!(Instant::now() < deadline, "server did not start");
        thread::sleep(Duration::from_millis(20));
    }
    // RFC 1035 §3.2.2: TYPE value 1 denotes an A record.
    let query = [
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l',
        b'e', 3, b'o', b'r', b'g', 0, 0, 1, 0, 1,
    ];
    let address = format!("127.0.0.1:{port}");
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    udp.send_to(&query, &address).unwrap();
    let mut response = [0; 1024];
    let n = udp
        .recv(&mut response)
        .unwrap_or_else(|e| panic!("UDP port {port}: {e}"));
    // RFC 1035 §4.1.1: QR marks a response and RCODE 0 means no error condition.
    assert!(n > 12 && response[2] & 0x80 != 0 && response[3] & 0x0f == 0);
    assert!(response[..n].windows(4).any(|w| w == b"_udp"));
    // RFC 1035 §3.4.1: A RDATA is a 32-bit Internet address.
    assert!(response[..n].windows(4).any(|w| w == [127, 0, 0, 1]));
    let mut tcp = TcpStream::connect(&address).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    // RFC 1035 §4.2.2: TCP DNS messages use a two-octet length excluding the prefix.
    tcp.write_all(&(query.len() as u16).to_be_bytes()).unwrap();
    tcp.write_all(&query).unwrap();
    let mut len = [0; 2];
    tcp.read_exact(&mut len)
        .unwrap_or_else(|e| panic!("TCP port {port}: {e}"));
    let mut response = vec![0; u16::from_be_bytes(len) as usize];
    tcp.read_exact(&mut response).unwrap();
    // RFC 1035 §4.1.1: QR marks a response and RCODE 0 means no error condition.
    assert!(response.len() > 12 && response[2] & 0x80 != 0 && response[3] & 0x0f == 0);
    assert!(response.windows(4).any(|w| w == b"_tcp"));
    drop(tcp);
    assert!(
        Command::new("kill")
            .args(["-TERM", &process.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(process.0.wait().unwrap().code(), Some(0));
    let mut stdout = String::new();
    process
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let logs: Vec<_> = stdout
        .lines()
        .filter(|line| line.contains(" INFO log: "))
        .collect();
    assert_eq!(logs.len(), 2, "{stdout}");
    assert!(
        logs.iter()
            .any(|line| line.contains("\"A IN example.org. udp ")),
        "{stdout}"
    );
    assert!(
        logs.iter()
            .any(|line| line.contains("\"A IN example.org. tcp ")),
        "{stdout}"
    );
    assert!(!pidfile.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn explicit_corefile_uses_default_port_quiet_and_signals() {
    let dir = std::env::temp_dir().join(format!("pharos-signals-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("config"), ". {\nwhoami\n}\n").unwrap();
    fs::write(dir.join("Corefile"), ". {\nunknown\n}\n").unwrap();
    let port = support::free_port();
    let pidfile = dir.join("pid");
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_pharos"))
            .current_dir(&dir)
            .args([
                "-c",
                "config",
                "--port",
                &port.to_string(),
                "--pidfile",
                "pid",
                "-q",
                "--log-format",
                "json",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while !pidfile.exists() {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "server exited early"
        );
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    TcpStream::connect(("127.0.0.1", port)).unwrap();
    for signal in ["-HUP", "-USR1"] {
        assert!(
            Command::new("kill")
                .args([signal, &process.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        thread::sleep(Duration::from_millis(100));
        assert!(process.0.try_wait().unwrap().is_none());
    }
    assert!(
        Command::new("kill")
            .args(["-QUIT", &process.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(process.0.wait().unwrap().code(), Some(0));
    let mut stdout = String::new();
    process
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    // --quiet hides the startup banner, not log lines.
    assert!(!stdout.contains("Pharos-"), "{stdout}");
    assert!(
        stdout.contains(r#""message":"SIGUSR1: Reloading""#),
        "{stdout}"
    );
    assert!(!pidfile.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn long_quiet_flag_suppresses_startup() {
    let dir = std::env::temp_dir().join(format!("pharos-quiet-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let port = support::free_port();
    let pid = dir.join("pid");
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_pharos"))
            .current_dir(&dir)
            .args([
                "--conf",
                "stdin",
                "--port",
                &port.to_string(),
                "--pidfile",
                "pid",
                "--quiet",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    process
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(b". {\nwhoami\n}\n")
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !pid.exists() {
        assert!(process.0.try_wait().unwrap().is_none());
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        Command::new("kill")
            .args(["-TERM", &process.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(process.0.wait().unwrap().code(), Some(0));
    let mut stdout = String::new();
    process
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert!(stdout.is_empty());
    assert!(!pid.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn explicit_port_overrides_flag_and_interrupt_exits_cleanly() {
    let dir = std::env::temp_dir().join(format!("pharos-port-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let port = support::free_port();
    let unused = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    assert_ne!(port, unused);
    fs::write(dir.join("config"), format!(".:{port} {{\nwhoami\n}}\n")).unwrap();
    let pid = dir.join("pid");
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_pharos"))
            .current_dir(&dir)
            .args([
                "--conf",
                "config",
                "-p",
                &unused.to_string(),
                "--pidfile",
                "pid",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    while !pid.exists() {
        assert!(process.0.try_wait().unwrap().is_none());
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    TcpStream::connect(("127.0.0.1", port)).unwrap();
    assert!(
        Command::new("kill")
            .args(["-INT", &process.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(process.0.wait().unwrap().code(), Some(0));
    let mut stdout = String::new();
    process
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert!(
        stdout.starts_with(&format!(".:{port}\nPharos-")),
        "{stdout}"
    );
    assert!(!pid.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pidfile_write_failure_is_logged_and_server_keeps_running() {
    let port = support::free_port();
    let mut process = Process(
        Command::new(env!("CARGO_BIN_EXE_pharos"))
            .args([
                "--conf",
                "stdin",
                "-p",
                &port.to_string(),
                "--pidfile",
                "/no-such-pharos-directory/pid",
                "-q",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    process
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(b". {\nwhoami\n}\n")
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "server exited early"
        );
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(100));
    assert!(process.0.try_wait().unwrap().is_none());
    assert!(
        Command::new("kill")
            .args(["-TERM", &process.0.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(process.0.wait().unwrap().code(), Some(0));
    let mut stdout = String::new();
    process
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert!(
        stdout.contains("ERROR Could not write pidfile:"),
        "{stdout}"
    );
}

#[test]
fn empty_corefiles_use_the_default_server() {
    let dir = std::env::temp_dir().join(format!("pharos-empty-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    for (file, content) in [
        ("config", ""),
        ("config", "# comment only\n"),
        ("stdin", ""),
        ("Corefile", "# comment only\n"),
    ] {
        if file == "Corefile" && std::path::Path::new("/etc/pharos/pharos.conf").exists() {
            continue;
        }
        if file != "stdin" {
            fs::write(dir.join(file), content).unwrap();
        }
        let port = support::free_port();
        let mut command = Command::new(env!("CARGO_BIN_EXE_pharos"));
        command
            .current_dir(&dir)
            .args(["-p", &port.to_string(), "--pidfile", "pid", "-q"])
            .stdin(Stdio::piped())
            .stderr(Stdio::inherit());
        if file != "Corefile" {
            command.args(["--conf", file]);
        }
        let mut process = Process(command.spawn().unwrap());
        process
            .0
            .stdin
            .take()
            .unwrap()
            .write_all(content.as_bytes())
            .unwrap();
        let pid = dir.join("pid");
        let deadline = Instant::now() + Duration::from_secs(15);
        while !pid.exists() {
            assert!(
                process.0.try_wait().unwrap().is_none(),
                "server exited for {file}"
            );
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            TcpStream::connect(("127.0.0.1", port)).is_ok(),
            "default not listening for {file}"
        );
        assert!(
            Command::new("kill")
                .args(["-TERM", &process.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(process.0.wait().unwrap().code(), Some(0));
        assert!(!pid.exists());
    }
    fs::remove_dir_all(dir).unwrap();
}
