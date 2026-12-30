use pharos_corefile::{configure, parse};
use pharos_plugins::{Chain, directives};
use pharos_proto::{Class, Message, MessageBuilder, Name, NameRef, Rcode, Section, Type};
use pharos_server::{Context, Metadata, Outcome, Protocol, Transport};

#[tokio::test]
async fn startup_reports_database_open_failure() {
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let database = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("pharos-dynupdate-missing-{}", std::process::id()))
        .join("db");
    let text = format!(
        "example.org:53 {{\n dynupdate {{\n file {seed}\n database {}\n allow key.example.org. * A\n }}\n}}",
        database.display()
    );
    let configured = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    assert!(
        configured[0]
            .config
            .lifecycle
            .run(pharos_server::Phase::Startup)
            .await
            .is_err()
    );
}

#[test]
fn lock_holder_process() {
    use std::io::{Read, Write};
    let Some(path) = std::env::var_os("PHAROS_DYNUPDATE_LOCK_HOLDER") else {
        return;
    };
    let file = std::fs::File::create(path).unwrap();
    // flock(2) §DESCRIPTION: an exclusive lock excludes conflicting locks.
    file.lock().unwrap();
    println!("lock acquired");
    std::io::stdout().flush().unwrap();
    let _ = std::io::stdin().read(&mut [0]);
}

#[test]
fn locked_zone_does_not_block_other_zone_workers() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    async fn query(chain: &Chain, domain: &str, update: bool) -> Rcode {
        let domain: Name = domain.parse().unwrap();
        let key: Name = "key.example.org.".parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder =
            MessageBuilder::new(&mut wire, 512, 1, if update { 0x2800 } else { 0 }).unwrap();
        builder
            .question(
                NameRef::parse(domain.as_wire(), 0).unwrap(),
                if update { Type::SOA } else { Type::A },
                Class::IN,
            )
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        let mut slots = [None; 8];
        let mut metadata = Metadata::new(&mut slots);
        if update {
            metadata.set_validated_tsig(&key);
        }
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:1234".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &domain,
            metadata,
            response: &mut response,
            max_response_size: 512,
        };
        match chain.serve(&mut cx).await {
            Outcome::Response => Message::parse(&response).unwrap().rcode(),
            Outcome::Unanswered(code) => code,
            outcome => panic!("unexpected outcome: {outcome:?}"),
        }
    }

    let root = std::env::temp_dir().join(format!("pharos-dynupdate-lock-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let database = root.join("database");
    let text = format!(
        "example.org:53 {{\n dynupdate {{\n file {seed}\n database {}\n allow key.example.org. * A\n }}\n}}",
        database.display()
    );
    let configured = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let chain = Arc::new(configured.into_iter().next().unwrap().config);
    let other_seed = root.join("other.zone");
    std::fs::write(&other_seed, "@ 60 IN SOA ns.other.example. hostmaster.other.example. 1 60 60 60 60\n@ 60 IN NS ns.other.example.\n@ 60 IN A 192.0.2.1\n").unwrap();
    let text = format!(
        "other.example:53 {{\n dynupdate {{\n file {}\n allow key.other.example. * A\n }}\n}}",
        other_seed.display()
    );
    let other = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives())
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .config;

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "dynupdate::lock_holder_process", "--nocapture"])
        .env("PHAROS_DYNUPDATE_LOCK_HOLDER", &database)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    loop {
        let mut line = String::new();
        assert_ne!(
            output.read_line(&mut line).unwrap(),
            0,
            "lock holder exited"
        );
        if line.contains("lock acquired") {
            break;
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let startup = runtime.spawn({
        let chain = Arc::clone(&chain);
        async move { chain.lifecycle.run(pharos_server::Phase::Startup).await }
    });
    let (started, running) = mpsc::channel();
    let mut blocked_queries = Vec::new();
    for update in [false, true] {
        let chain = Arc::clone(&chain);
        let started = started.clone();
        blocked_queries.push(runtime.spawn(async move {
            started.send(()).unwrap();
            query(&chain, "example.org.", update).await
        }));
    }
    for _ in 0..2 {
        running.recv_timeout(Duration::from_secs(3)).unwrap();
    }
    let (done, result) = mpsc::channel();
    runtime.spawn(async move {
        done.send(query(&other, "other.example.", false).await)
            .unwrap();
    });
    // Tokio spawn_blocking docs: a blocked operation must not prevent unrelated futures from running.
    let answer = result.recv_timeout(Duration::from_millis(500));
    let startup_result = runtime.block_on(startup).unwrap();
    let codes = runtime.block_on(async {
        let mut codes = Vec::new();
        for task in blocked_queries {
            codes.push(task.await.unwrap());
        }
        codes
    });
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
    drop(chain);
    std::fs::remove_dir_all(root).unwrap();
    assert_eq!(answer.unwrap(), Rcode::NOERROR);
    assert_eq!(codes, [Rcode::SERVFAIL, Rcode::SERVFAIL]);
    assert!(startup_result.is_err());
}

#[tokio::test]
async fn serves_seed_zone() {
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let text = format!(
        "example.org:53 {{\n dynupdate {{\n  file {seed}\n  allow key.example.org. * A\n }}\n}}"
    );
    let blocks = parse("Corefile", &text).unwrap();
    let configured = configure::<Chain>(&blocks, directives()).unwrap();
    let domain: Name = "example.org.".parse().unwrap();
    let owner: Name = "www.example.org.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0).unwrap();
    builder
        .question(
            NameRef::parse(owner.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(512);
    let mut slots = [None; 8];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
    let response = Message::parse(&response).unwrap();
    assert_eq!(response.rcode(), Rcode::NOERROR);
    assert_eq!(response.answer_count(), 1);
}

#[tokio::test]
async fn empty_a_update_is_formerr() {
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let text = format!(
        "example.org:53 {{\n dynupdate {{\n file {seed}\n allow key.example.org. * A\n }}\n}}"
    );
    let configured = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "example.org.".parse().unwrap();
    let owner: Name = "new.example.org.".parse().unwrap();
    let key: Name = "key.example.org.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x2800).unwrap();
    builder
        .question(
            NameRef::parse(domain.as_wire(), 0).unwrap(),
            Type::SOA,
            Class::IN,
        )
        .unwrap();
    builder
        .record(
            Section::Authority,
            NameRef::parse(owner.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
            60,
            &[],
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(512);
    let mut slots = [None; 8];
    let mut metadata = Metadata::new(&mut slots);
    metadata.set_validated_tsig(&key);
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata,
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
    // RFC 1035 §3.4.1: A RDATA is a 32-bit address, so none is malformed.
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::FORMERR);
}

#[tokio::test]
async fn coredns_update_authentication_and_other_zone_cases() {
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let text = format!(
        ".:53 {{\n dynupdate example.org. {{\n file {seed}\n allow key.example.org. allowed.example.org. A\n }}\n}}"
    );
    let configured = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = ".".parse().unwrap();
    for (zone, key, owner, expected) in [
        ("other.test.", None, "allowed.example.org.", Rcode::NOTAUTH),
        ("example.org.", None, "allowed.example.org.", Rcode::REFUSED),
        (
            "example.org.",
            Some("other.example.org."),
            "allowed.example.org.",
            Rcode::REFUSED,
        ),
        (
            "example.org.",
            Some("key.example.org."),
            "blocked.example.org.",
            Rcode::REFUSED,
        ),
        (
            "example.org.",
            Some("key.example.org."),
            "allowed.example.org.",
            Rcode::NOERROR,
        ),
    ] {
        let zone: Name = zone.parse().unwrap();
        let owner: Name = owner.parse().unwrap();
        let key: Option<Name> = key.map(|key| key.parse().unwrap());
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x2800).unwrap();
        builder
            .question(
                NameRef::parse(zone.as_wire(), 0).unwrap(),
                Type::SOA,
                Class::IN,
            )
            .unwrap();
        builder
            .record(
                Section::Authority,
                NameRef::parse(owner.as_wire(), 0).unwrap(),
                Type::A,
                Class::IN,
                60,
                &[192, 0, 2, 10],
            )
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        let mut slots = [None; 8];
        let mut metadata = Metadata::new(&mut slots);
        if let Some(key) = &key {
            metadata.set_validated_tsig(key);
        }
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:1234".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &domain,
            metadata,
            response: &mut response,
            max_response_size: 512,
        };
        assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
        assert_eq!(Message::parse(&response).unwrap().rcode(), expected);
    }
}

#[test]
fn coredns_rejects_invalid_seed_zones() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!(
            "pharos-dynupdate-invalid-seed-{}",
            std::process::id()
        ));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("seed");
    for zone in [
        "@ 60 IN NS ns.example.org.\n",
        "@ 60 IN SOA ns.example.org. hostmaster.example.org. 10 60 60 60 60\n@ 60 IN SOA ns.example.org. hostmaster.example.org. 11 60 60 60 60\n",
        "@ 60 IN SOA ns.example.org. hostmaster.example.org. 0 60 60 60 60\n",
        "@ 60 IN SOA ns.example.org. hostmaster.example.org. 10 60 60 60 60\nalias 60 IN CNAME target.example.org.\nalias 60 IN A 192.0.2.20\n",
    ] {
        std::fs::write(&path, zone).unwrap();
        let text = format!(
            "example.org:53 {{\n dynupdate {{\n file {}\n allow key.example.org. * A\n }}\n}}",
            path.display()
        );
        assert!(
            configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).is_err(),
            "{zone}"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn duplicate_directive_does_not_create_database() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("pharos-dynupdate-duplicate-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let database = dir.join("db");
    let text = format!(
        "example.org:53 {{\n dynupdate {{\n file {seed}\n database {}\n allow key.example.org. * A\n }}\n dynupdate {{\n file {seed}\n allow key.example.org. * A\n }}\n}}",
        database.display()
    );
    assert!(configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).is_err());
    assert!(!database.exists());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn authenticated_update_is_visible_to_subsequent_query() {
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let text = format!(
        "example.org:53 {{\n dynupdate {{\n  file {seed}\n  allow key.example.org. * A\n }}\n}}"
    );
    let configured = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let domain: Name = "example.org.".parse().unwrap();
    let key: Name = "key.example.org.".parse().unwrap();
    let host: Name = "new.example.org.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x2910).unwrap();
    builder
        .question(
            NameRef::parse(domain.as_wire(), 0).unwrap(),
            Type::SOA,
            Class::IN,
        )
        .unwrap();
    builder
        .record(
            Section::Authority,
            NameRef::parse(host.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
            60,
            &[192, 0, 2, 99],
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(512);
    let mut slots = [None; 8];
    let mut metadata = Metadata::new(&mut slots);
    metadata.set_validated_tsig(&key);
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata,
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
    let update_response = Message::parse(&response).unwrap();
    assert_eq!(update_response.rcode(), Rcode::NOERROR);
    assert_eq!(update_response.flags() & 0x0110, 0);
    wire.clear();
    let mut builder = MessageBuilder::new(&mut wire, 512, 2, 0).unwrap();
    builder
        .question(
            NameRef::parse(host.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut slots = [None; 8];
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata: Metadata::new(&mut slots),
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(configured[0].config.serve(&mut cx).await, Outcome::Response);
    let answer = Message::parse(&response).unwrap();
    assert_eq!(answer.rcode(), Rcode::NOERROR);
    assert_eq!(answer.answers().next().unwrap().rdata, &[192, 0, 2, 99]);
    #[cfg(feature = "plugin-transfer")]
    {
        use pharos_plugins::transfer::{TransferRequest, Transferer};
        let plugin = configured[0].config.dynupdate.as_ref().unwrap();
        let mut stream = plugin
            .transfer(TransferRequest {
                zone: NameRef::parse(domain.as_wire(), 0).unwrap(),
                serial: 0,
                id: 3,
                flags: 0,
                protocol: Protocol::Tcp,
                qtype: Type::AXFR,
                qclass: Class::IN,
            })
            .unwrap()
            .unwrap();
        let mut wire = Vec::with_capacity(65535);
        let mut found = false;
        while stream.next(&mut wire).unwrap() {
            let message = Message::parse(&wire).unwrap();
            found |= message
                .answers()
                .any(|rr| rr.name == host && rr.rdata == [192, 0, 2, 99]);
        }
        assert!(found);
    }
}

#[cfg(all(feature = "plugin-tsig", feature = "plugin-cache"))]
#[tokio::test]
async fn signed_update_bypasses_negative_cache_through_listener() {
    use pharos_proto::{TsigAlgorithm, TsigKey};
    use pharos_server::{Action, Handler};
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let text = format!(
        "example.org:53 {{\n cache\n tsig {{\n  secret key.example.org. c2VjcmV0\n  require_opcode UPDATE\n }}\n dynupdate {{\n  file {seed}\n  allow key.example.org. * A\n }}\n}}"
    );
    let configured = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let (servers, _) = pharos_plugins::servers(configured).unwrap();
    let server = servers.values().next().unwrap();
    let zone: Name = "example.org.".parse().unwrap();
    let host: Name = "new.example.org.".parse().unwrap();
    let key = TsigKey::new(
        "key.example.org.".parse().unwrap(),
        TsigAlgorithm::Sha256,
        b"secret",
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut query = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut query, 512, 1, 0).unwrap();
    builder
        .question(
            NameRef::parse(host.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(512);
    let peer = "127.0.0.1:1234".parse().unwrap();
    assert_eq!(
        Box::pin(server.handle(&query, peer, Protocol::Udp, &mut response)).await,
        Action::Respond
    );
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::NXDOMAIN);
    let mut update = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut update, 512, 2, 0x2800).unwrap();
    builder
        .question(
            NameRef::parse(zone.as_wire(), 0).unwrap(),
            Type::SOA,
            Class::IN,
        )
        .unwrap();
    builder
        .record(
            Section::Authority,
            NameRef::parse(host.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
            60,
            &[192, 0, 2, 99],
        )
        .unwrap();
    let _ = builder.finish();
    key.sign(&mut update, now, 300, None).unwrap();
    let mac = key.verify(&update, now, None, 0).unwrap().mac;
    assert_eq!(
        Box::pin(server.handle(&update, peer, Protocol::Udp, &mut response)).await,
        Action::Respond
    );
    assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::NOERROR);
    key.verify(&response, now, Some(mac), 0).unwrap();
    assert_eq!(
        Box::pin(server.handle(&query, peer, Protocol::Udp, &mut response)).await,
        Action::Respond
    );
    let result = Message::parse(&response).unwrap();
    assert_eq!(result.rcode(), Rcode::NOERROR);
    assert_eq!(result.answers().next().unwrap().rdata, &[192, 0, 2, 99]);
}

#[cfg(feature = "plugin-transfer")]
#[tokio::test]
async fn changed_zone_sends_notify() {
    use pharos_plugins::transfer::Transferer;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = socket.local_addr().unwrap();
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let text = format!(
        "example.org:53 {{\n transfer {{\n  to {destination}\n }}\n dynupdate {{\n  file {seed}\n  allow key.example.org. * A\n }}\n}}"
    );
    let configured = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let chain = &configured[0].config;
    chain
        .dynupdate
        .as_ref()
        .unwrap()
        .bind_transfer(chain.transfer.as_ref());
    let domain: Name = "example.org.".parse().unwrap();
    let key: Name = "key.example.org.".parse().unwrap();
    let host: Name = "new.example.org.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0x2800).unwrap();
    builder
        .question(
            NameRef::parse(domain.as_wire(), 0).unwrap(),
            Type::SOA,
            Class::IN,
        )
        .unwrap();
    builder
        .record(
            Section::Authority,
            NameRef::parse(host.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
            60,
            &[192, 0, 2, 99],
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(512);
    let mut slots = [None; 8];
    let mut metadata = Metadata::new(&mut slots);
    metadata.set_validated_tsig(&key);
    let mut cx = Context {
        query: Message::parse(&wire).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Udp,
        domain: &domain,
        metadata,
        response: &mut response,
        max_response_size: 512,
    };
    assert_eq!(chain.serve(&mut cx).await, Outcome::Response);
    let mut packet = [0; 512];
    let (len, peer) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut packet),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        Message::parse(&packet[..len]).unwrap().opcode(),
        pharos_proto::Opcode::NOTIFY
    );
    packet[2] |= 0x80;
    socket.send_to(&packet[..len], peer).await.unwrap();
}

#[cfg(feature = "plugin-transfer")]
#[tokio::test]
async fn notify_coalesces_changes_while_one_is_in_flight() {
    use pharos_plugins::transfer::Transferer;
    async fn update(chain: &Chain, index: u8) {
        let domain: Name = "example.org.".parse().unwrap();
        let key: Name = "key.example.org.".parse().unwrap();
        let owner: Name = format!("host-{index}.example.org.").parse().unwrap();
        let mut wire = Vec::with_capacity(512);
        let mut builder = MessageBuilder::new(&mut wire, 512, u16::from(index), 0x2800).unwrap();
        builder
            .question(
                NameRef::parse(domain.as_wire(), 0).unwrap(),
                Type::SOA,
                Class::IN,
            )
            .unwrap();
        builder
            .record(
                Section::Authority,
                NameRef::parse(owner.as_wire(), 0).unwrap(),
                Type::A,
                Class::IN,
                60,
                &[192, 0, 2, index],
            )
            .unwrap();
        let _ = builder.finish();
        let mut response = Vec::with_capacity(512);
        let mut slots = [None; 8];
        let mut metadata = Metadata::new(&mut slots);
        metadata.set_validated_tsig(&key);
        let mut cx = Context {
            query: Message::parse(&wire).unwrap(),
            client: "127.0.0.1:1234".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &domain,
            metadata,
            response: &mut response,
            max_response_size: 512,
        };
        assert_eq!(Box::pin(chain.serve(&mut cx)).await, Outcome::Response);
        assert_eq!(Message::parse(&response).unwrap().rcode(), Rcode::NOERROR);
    }
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = socket.local_addr().unwrap();
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let text = format!(
        "example.org:53 {{\n transfer {{\n to {destination}\n }}\n dynupdate {{\n file {seed}\n allow key.example.org. * A\n }}\n}}"
    );
    let configured = configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
    let chain = &configured[0].config;
    chain
        .dynupdate
        .as_ref()
        .unwrap()
        .bind_transfer(chain.transfer.as_ref());
    update(chain, 1).await;
    let mut first = [0; 512];
    let (len, peer) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut first),
    )
    .await
    .unwrap()
    .unwrap();
    update(chain, 2).await;
    update(chain, 3).await;
    let mut next = [0; 512];
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            socket.recv_from(&mut next)
        )
        .await
        .is_err()
    );
    first[2] |= 0x80;
    socket.send_to(&first[..len], peer).await.unwrap();
    let (len, peer) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut next),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        Message::parse(&next[..len]).unwrap().opcode(),
        pharos_proto::Opcode::NOTIFY
    );
    next[2] |= 0x80;
    socket.send_to(&next[..len], peer).await.unwrap();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            socket.recv_from(&mut next)
        )
        .await
        .is_err()
    );
}

#[cfg(feature = "plugin-file")]
#[tokio::test]
async fn coredns_external_cname_uses_self_lookup() {
    use pharos_server::{Action, Handler};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("pharos-dynamic-cname-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let seed = dir.join("seed");
    std::fs::write(&seed, "@ 60 IN SOA ns.example.org. hostmaster.example.org. 1 60 60 60 60\n@ 60 IN NS ns.example.org.\nalias 60 IN CNAME leaf.external.test.\n").unwrap();
    let external = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/external.zone"
    );
    let text = format!(
        ".:0 {{\n dynupdate example.org. {{\n file {}\n allow key.example.org. * A\n }}\n file {external} external.test {{\n reload 0\n }}\n}}",
        seed.display()
    );
    let (mut servers, _) = pharos_plugins::servers(
        configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap(),
    )
    .unwrap();
    let (_, server) = servers.drain().next().unwrap();
    let owner: Name = "alias.example.org.".parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 1, 0).unwrap();
    builder
        .question(
            NameRef::parse(owner.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    let mut response = Vec::with_capacity(65535);
    assert_eq!(
        Box::pin(server.handle(
            &wire,
            "127.0.0.1:1234".parse().unwrap(),
            Protocol::Udp,
            &mut response
        ))
        .await,
        Action::Respond
    );
    let message = Message::parse(&response).unwrap();
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert_eq!(
        message.answers().map(|rr| rr.rtype).collect::<Vec<_>>(),
        [Type::CNAME, Type::A]
    );
    assert_eq!(message.answers().last().unwrap().rdata, [192, 0, 2, 88]);
    let outside: Name = "leaf.external.test.".parse().unwrap();
    wire.clear();
    let mut builder = MessageBuilder::new(&mut wire, 512, 2, 0).unwrap();
    builder
        .question(
            NameRef::parse(outside.as_wire(), 0).unwrap(),
            Type::A,
            Class::IN,
        )
        .unwrap();
    let _ = builder.finish();
    assert_eq!(
        Box::pin(server.handle(
            &wire,
            "127.0.0.1:1234".parse().unwrap(),
            Protocol::Udp,
            &mut response
        ))
        .await,
        Action::Respond
    );
    assert_eq!(
        Message::parse(&response)
            .unwrap()
            .answers()
            .next()
            .unwrap()
            .rdata,
        [192, 0, 2, 88]
    );
    drop(server);
    std::fs::remove_dir_all(dir).unwrap();
}

async fn exchange(chain: &Chain, wire: &[u8], signed: bool) -> (Rcode, Vec<Vec<u8>>) {
    let domain: Name = "example.org.".parse().unwrap();
    let key: Name = "key.example.org.".parse().unwrap();
    let mut response = Vec::with_capacity(4096);
    let mut slots = [None; 8];
    let mut metadata = Metadata::new(&mut slots);
    if signed {
        metadata.set_validated_tsig(&key);
    }
    let mut cx = Context {
        query: Message::parse(wire).unwrap(),
        client: "127.0.0.1:1234".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        transport: Transport::Dns,
        protocol: Protocol::Tcp,
        domain: &domain,
        metadata,
        response: &mut response,
        max_response_size: 4096,
    };
    match chain.serve(&mut cx).await {
        Outcome::Response => {
            let response = Message::parse(&response).unwrap();
            let answers = response.answers().map(|rr| rr.rdata.to_vec()).collect();
            (response.rcode(), answers)
        }
        Outcome::Unanswered(code) => (code, Vec::new()),
        outcome => panic!("unexpected outcome: {outcome:?}"),
    }
}

async fn add(chain: &Chain, records: &[(&str, Type, &[u8])]) -> Rcode {
    let records: Vec<_> = records
        .iter()
        .map(|&(owner, kind, rdata)| (owner, kind, Class::IN, rdata))
        .collect();
    update(chain, &records).await
}

async fn update(chain: &Chain, records: &[(&str, Type, Class, &[u8])]) -> Rcode {
    let zone: Name = "example.org.".parse().unwrap();
    let mut wire = Vec::with_capacity(4096);
    let mut builder = MessageBuilder::new(&mut wire, 4096, 1, 0x2800).unwrap();
    builder
        .question(
            NameRef::parse(zone.as_wire(), 0).unwrap(),
            Type::SOA,
            Class::IN,
        )
        .unwrap();
    for &(owner, kind, class, rdata) in records {
        let owner: Name = owner.parse().unwrap();
        let owner = NameRef::parse(owner.as_wire(), 0).unwrap();
        // RFC 2136 §2.5: only an added RR has a TTL.
        let ttl = if class == Class::IN { 60 } else { 0 };
        builder
            .record(Section::Authority, owner, kind, class, ttl, rdata)
            .unwrap();
    }
    let _ = builder.finish();
    exchange(chain, &wire, true).await.0
}

async fn lookup(chain: &Chain, owner: &str, kind: Type) -> (Rcode, Vec<Vec<u8>>) {
    let owner: Name = owner.parse().unwrap();
    let mut wire = Vec::with_capacity(512);
    let mut builder = MessageBuilder::new(&mut wire, 512, 2, 0).unwrap();
    builder
        .question(NameRef::parse(owner.as_wire(), 0).unwrap(), kind, Class::IN)
        .unwrap();
    let _ = builder.finish();
    exchange(chain, &wire, false).await
}

fn dynamic_chain(body: &str) -> Chain {
    let text =
        format!("example.org:53 {{\n dynupdate {{\n {body}\n allow key.example.org. * *\n }}\n}}");
    configure::<Chain>(&parse("Corefile", &text).unwrap(), directives())
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .config
}

#[tokio::test]
async fn malformed_rdata_update_is_formerr_and_changes_nothing() {
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let chain = dynamic_chain(&format!(
        "file {seed}\n allow key.example.org. * CDS\n allow key.example.org. * CDNSKEY"
    ));
    let cases: &[(Type, &[u8])] = &[
        (Type::A, &[]),
        (Type::AAAA, &[]),
        (Type::NS, &[]),
        (Type::CNAME, &[]),
        (Type::PTR, &[]),
        (Type::MX, &[]),
        (Type::TXT, &[]),
        // RFC 4025 §2.3: gateway types 1 and 2 need 4 and 16 gateway octets.
        (Type::IPSECKEY, &[]),
        (Type::IPSECKEY, &[1, 1, 2, 192, 0, 2]),
        (Type::IPSECKEY, &[1, 2, 2, 0x20, 1, 0x0d, 0xb8]),
        // RFC 8777 §4.2.4: relay types 0, 1 and 2 have 0, 4 and 16 relay octets.
        (Type::AMTRELAY, &[]),
        (Type::AMTRELAY, &[10, 0, 1]),
        (Type::AMTRELAY, &[10, 1, 192, 0, 2]),
        (Type::AMTRELAY, &[10, 2, 192, 0, 2, 1]),
        // Types the typed decoder leaves opaque.
        (Type::L32, &[]),
        (Type::LOC, &[0, 1, 2]),
        (Type::CERT, &[0, 1]),
        (Type::CDS, &[0, 0, 0]),
        (Type::CDNSKEY, &[0, 0, 3]),
    ];
    for &(kind, rdata) in cases {
        // RFC 2136 §3.4.1: the whole Update section is prescanned before any change.
        let code = add(
            &chain,
            &[
                ("first.example.org.", Type::A, &[192, 0, 2, 1]),
                ("bad.example.org.", kind, rdata),
                ("last.example.org.", Type::A, &[192, 0, 2, 2]),
            ],
        )
        .await;
        assert_eq!(code, Rcode::FORMERR, "{kind} {rdata:?}");
        for owner in [
            "first.example.org.",
            "bad.example.org.",
            "last.example.org.",
        ] {
            let (code, _) = lookup(&chain, owner, Type::A).await;
            assert_eq!(code, Rcode::NXDOMAIN, "{kind} {rdata:?} {owner}");
        }
    }
}

#[tokio::test]
async fn unusual_but_valid_rdata_is_still_accepted() {
    let seed = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/file/example.zone"
    );
    let chain = dynamic_chain(&format!("file {seed}"));
    let cases: &[(Type, &[u8])] = &[
        // RFC 3597 §3: an unknown type and NULL may be empty; RFC 3123 §4: so may APL.
        (Type(65280), &[]),
        (Type::NULL, &[]),
        (Type::APL, &[]),
        // RFC 1183 §3.2: the ISDN subaddress is optional.
        (Type::ISDN, &[1, b'1']),
        // RFC 8777 §4.2.2: the high bit of the relay type octet is the D flag.
        (Type::AMTRELAY, &[10, 0x81, 192, 0, 2, 1]),
        (Type::IPSECKEY, &[1, 1, 2, 192, 0, 2, 1]),
    ];
    for (index, &(kind, rdata)) in cases.iter().enumerate() {
        let owner = format!("valid{index}.example.org.");
        let code = add(&chain, &[(&owner, kind, rdata)]).await;
        assert_eq!(code, Rcode::NOERROR, "{kind} {rdata:?}");
        let (_, answers) = lookup(&chain, &owner, kind).await;
        assert_eq!(answers, [rdata.to_vec()], "{kind}");
    }
}

#[tokio::test]
async fn cds_and_cdnskey_are_ordinary_data() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("pharos-dynupdate-cds-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("seed"),
        "@ 60 IN SOA ns.example.org. hostmaster.example.org. 1 60 60 60 60\n@ 60 IN NS ns.example.org.\n@ 60 IN CDS 1 13 2 ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB\n@ 60 IN CDNSKEY 257 3 13 AABB\n",
    )
    .unwrap();
    let body = format!(
        "file {}\n database {}",
        dir.join("seed").display(),
        dir.join("db").display()
    );
    // RFC 8078 §4: the delete forms are CDS `0 0 0 00` and CDNSKEY `0 3 0 AA==`.
    let cds = [0, 0, 0, 0, 0];
    let cdnskey = [0, 0, 3, 0, 0];
    for restarted in [false, true] {
        let text = format!(
            "example.org:53 {{\n dynupdate {{\n {body}\n allow key.example.org. * CDS\n allow key.example.org. * CDNSKEY\n }}\n}}"
        );
        let mut configured =
            configure::<Chain>(&parse("Corefile", &text).unwrap(), directives()).unwrap();
        let config = configured.remove(0).config;
        config
            .lifecycle
            .run(pharos_server::Phase::Startup)
            .await
            .unwrap();
        let apex = "example.org.";
        // RFC 9615 §§2, 4.1: bootstrapping publishes these records below the apex too.
        let signal = "_dsboot.child.example._signal.ns.example.org.";
        if !restarted {
            for kind in [Type::CDS, Type::CDNSKEY] {
                let (code, answers) = lookup(&config, apex, kind).await;
                assert_eq!((code, answers.len()), (Rcode::NOERROR, 1), "{kind}");
            }
            let records: &[(&str, Type, &[u8])] =
                &[(apex, Type::CDS, &cds), (apex, Type::CDNSKEY, &cdnskey)];
            assert_eq!(add(&config, records).await, Rcode::NOERROR);
            let records: &[(&str, Type, &[u8])] =
                &[(signal, Type::CDS, &cds), (signal, Type::CDNSKEY, &cdnskey)];
            assert_eq!(add(&config, records).await, Rcode::NOERROR);
        }
        for (kind, rdata) in [(Type::CDS, &cds), (Type::CDNSKEY, &cdnskey)] {
            let (_, answers) = lookup(&config, signal, kind).await;
            assert_eq!(answers, [rdata.to_vec()], "{kind} restarted={restarted}");
        }
        for (kind, delete) in [(Type::CDS, &cds), (Type::CDNSKEY, &cdnskey)] {
            let (code, answers) = lookup(&config, apex, kind).await;
            assert_eq!(code, Rcode::NOERROR, "{kind}");
            assert_eq!(answers.len(), 2, "{kind} restarted={restarted}");
            assert!(answers.iter().any(|rdata| rdata == delete), "{kind}");
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn cds_and_cdnskey_need_a_rule_naming_them() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("pharos-dynupdate-cds-rule-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("seed"),
        "@ 60 IN SOA ns.example.org. hostmaster.example.org. 1 60 60 60 60\n@ 60 IN NS ns.example.org.\nchild 60 IN A 192.0.2.1\nchild 60 IN CDS 1 13 2 ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB\nchild 60 IN CDNSKEY 257 3 13 AABB\n",
    )
    .unwrap();
    let seed = format!("file {}", dir.join("seed").display());
    let child = "child.example.org.";
    // Each type with the RR the seed publishes and its RFC 8078 §4 delete form.
    let sha256_cds = [&[0, 1, 13, 2][..], &[0xab; 32]].concat();
    let published: [(Type, &[u8], &[u8]); 2] = [
        (Type::CDS, &sha256_cds, &[0, 0, 0, 0, 0]),
        (Type::CDNSKEY, &[1, 1, 3, 13, 0, 0, 0x41], &[0, 0, 3, 0, 0]),
    ];

    let chain = dynamic_chain(&seed);
    for (kind, present, delete_form) in published {
        // An add, an RRset deletion and a single-RR deletion all name the type.
        for (class, rdata) in [
            (Class::IN, delete_form),
            (Class::ANY, &[][..]),
            (Class::NONE, present),
        ] {
            // RFC 2136 §3.3: one refused RR refuses the whole UPDATE.
            let records: &[(&str, Type, Class, &[u8])] = &[
                ("other.example.org.", Type::A, Class::IN, &[192, 0, 2, 2]),
                (child, kind, class, rdata),
            ];
            let code = update(&chain, records).await;
            assert_eq!(code, Rcode::REFUSED, "{kind} {class:?}");
            let (code, _) = lookup(&chain, "other.example.org.", Type::A).await;
            assert_eq!(code, Rcode::NXDOMAIN, "{kind} {class:?}");
            let (_, answers) = lookup(&chain, child, kind).await;
            assert_eq!(answers.len(), 1, "{kind} {class:?}");
        }
    }
    // Deleting every RRset at a name is authorised for type ANY alone, as for any other type.
    let records: &[(&str, Type, Class, &[u8])] = &[(child, Type::ANY, Class::ANY, &[])];
    assert_eq!(update(&chain, records).await, Rcode::NOERROR);
    for kind in [Type::A, Type::CDS, Type::CDNSKEY] {
        let (code, _) = lookup(&chain, child, kind).await;
        assert_eq!(code, Rcode::NXDOMAIN, "{kind}");
    }

    let chain = dynamic_chain(&format!(
        "{seed}\n allow key.example.org. * CDS\n allow key.example.org. * CDNSKEY"
    ));
    for (kind, present, _) in published {
        for (class, rdata, remaining) in [
            (Class::NONE, present, 0),
            (Class::IN, present, 1),
            (Class::ANY, &[][..], 0),
        ] {
            let records: &[(&str, Type, Class, &[u8])] = &[(child, kind, class, rdata)];
            let code = update(&chain, records).await;
            assert_eq!(code, Rcode::NOERROR, "{kind} {class:?}");
            let (_, answers) = lookup(&chain, child, kind).await;
            assert_eq!(answers.len(), remaining, "{kind} {class:?}");
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}
