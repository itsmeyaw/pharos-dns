//! Prefetch and stale refresh. A test waits for a refresh to end, or for the Upstream's Query count,
//! and ages entries instead of sleeping, so load can delay a test but not change its result.

use super::super::*;
use pharos_server::{Metadata, Protocol, Transport};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const QUERY: &[u8] = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x01x\0\0\x01\0\x01";
const POSITIVE: Option<u16> = Some(0x8080);
const SERVFAIL: Option<u16> = Some(0x8082);
const REFUSED: Option<u16> = Some(0x8085);

/// The Plugins after `cache`.
struct Rest<'a>(&'a crate::Chain);
impl Next for Rest<'_> {
    async fn run(self, cx: &mut Context<'_, '_>) -> Outcome {
        self.0.cache_refresh_next(cx).await
    }
}

/// A prefetching cache that forwards to a counting Upstream.
struct Resolver {
    chain: Arc<crate::Chain>,
    sent: Arc<AtomicUsize>,
}

impl Resolver {
    /// The Upstream answers each Query with the next flags of `replies`, repeating the last ones.
    /// `None` never answers.
    async fn start(options: &str, replies: &[Option<u16>]) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let sent = Arc::new(AtomicUsize::new(0));
        let count = sent.clone();
        let replies: Arc<[Option<u16>]> = replies.into();
        tokio::spawn(async move {
            loop {
                let (connection, _) = listener.accept().await.unwrap();
                tokio::spawn(upstream(connection, count.clone(), replies.clone()));
            }
        });
        // A 90% window over a 2 s lifetime makes every unexpired hit due for prefetch.
        let text = format!(
            ".:0 {{\n cache {{\n success 1024 2 0\n prefetch 1 1m 90%\n {options}\n }}\n forward . {address} {{\n force_tcp\n max_fails 0\n max_connect_attempts 1\n }}\n}}"
        );
        let blocks = pharos_corefile::parse("Corefile", &text).unwrap();
        let chain = pharos_corefile::configure::<crate::Chain>(&blocks, crate::directives())
            .unwrap()
            .remove(0)
            .config;
        let chain = Arc::new(chain);
        chain.cache.as_ref().unwrap().bind(&chain);
        Self { chain, sent }
    }

    fn cache(&self) -> &Cache {
        self.chain.cache.as_ref().unwrap()
    }

    /// The RCODE and answer count of one Response. A refresh it starts has not run yet: the test
    /// runtime has one thread.
    async fn ask(&self) -> (Rcode, u16) {
        let domain: Name = ".".parse().unwrap();
        let mut response = Vec::with_capacity(65535);
        let mut slots = [None; 16];
        let mut context = Context {
            query: Message::parse(QUERY).unwrap(),
            client: ([127, 0, 0, 1], 1001).into(),
            local: ([127, 0, 0, 1], 53).into(),
            transport: Transport::Dns,
            protocol: Protocol::Udp,
            domain: &domain,
            metadata: Metadata::new(&mut slots),
            response: &mut response,
            max_response_size: 512,
        };
        let outcome = Box::pin(self.cache().serve(&mut context, Rest(&self.chain))).await;
        assert_eq!(outcome, Outcome::Response);
        let message = Message::parse(&response).unwrap();
        (message.rcode(), message.answer_count())
    }

    /// Moves every entry `by` into the past.
    fn age(&self, by: Duration) {
        assert!(!self.refreshing());
        self.cache().success.age(by);
        self.cache().denial.age(by);
    }

    fn refreshing(&self) -> bool {
        self.cache().success.refreshing() || self.cache().denial.refreshing()
    }

    /// Waits until every refresh has ended and the Upstream has read `sent` Queries.
    async fn settle(&self, sent: usize) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while self.refreshing() || self.sent.load(Ordering::Relaxed) < sent {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("refresh ended");
        assert_eq!(self.sent.load(Ordering::Relaxed), sent);
    }

    /// Asks, expecting an answer from the cache that starts no refresh.
    async fn ask_cached(&self, sent: usize) -> (Rcode, u16) {
        let answer = self.ask().await;
        assert!(!self.refreshing(), "a refresh started");
        assert_eq!(self.sent.load(Ordering::Relaxed), sent);
        answer
    }
}

async fn upstream(
    mut connection: tokio::net::TcpStream,
    count: Arc<AtomicUsize>,
    replies: Arc<[Option<u16>]>,
) {
    while let Ok(len) = connection.read_u16().await {
        let mut wire = vec![0; usize::from(len)];
        if connection.read_exact(&mut wire).await.is_err() {
            break;
        }
        let index = count.fetch_add(1, Ordering::Relaxed);
        let Some(flags) = replies[index.min(replies.len() - 1)] else {
            continue;
        };
        let query = Message::parse(&wire).unwrap();
        let q = query.questions().next().unwrap();
        let mut response = Vec::new();
        let mut builder = MessageBuilder::new(&mut response, 512, query.id(), flags).unwrap();
        builder.question(q.name, q.qtype, q.qclass).unwrap();
        if flags & 0x000f == 0 {
            builder
                .record(
                    pharos_proto::Section::Answer,
                    q.name,
                    Type::A,
                    Class::IN,
                    30,
                    &[192, 0, 2, 1],
                )
                .unwrap();
        } else if flags & 0x000f == 3 {
            builder
                .record(
                    pharos_proto::Section::Authority,
                    q.name,
                    Type::SOA,
                    Class::IN,
                    30,
                    b"\0\0\0\0\0\x01\0\0\0\x02\0\0\0\x03\0\0\0\x04\0\0\0\x1e",
                )
                .unwrap();
        }
        let _ = builder.finish();
        if connection.write_u16(response.len() as u16).await.is_err()
            || connection.write_all(&response).await.is_err()
        {
            break;
        }
    }
}

// RFC 9520 §3.2: a cached resolution failure stops matching outgoing queries until it expires.
#[tokio::test]
async fn cached_failure_is_not_prefetched() {
    let resolver = Resolver::start("servfail 2s", &[SERVFAIL]).await;
    assert_eq!(resolver.ask().await, (Rcode::SERVFAIL, 0));
    for _ in 0..3 {
        assert_eq!(resolver.ask_cached(1).await, (Rcode::SERVFAIL, 0));
    }
}

// RFC 9520 §3.2 and RFC 8767 §4: a failed prefetch keeps the positive answer and is not retried.
#[tokio::test]
async fn failed_prefetch_keeps_the_positive_and_is_not_retried() {
    for (options, failure) in [
        ("", SERVFAIL),
        ("", REFUSED),
        (
            "serve_stale 10s\n serve_stale_policy prefer_positive",
            SERVFAIL,
        ),
    ] {
        let resolver = Resolver::start(options, &[POSITIVE, failure]).await;
        resolver.ask().await;
        resolver.ask().await;
        resolver.settle(2).await;
        assert_eq!(
            resolver.ask_cached(2).await,
            (Rcode::NOERROR, 1),
            "{options}"
        );
    }
}

// RFC 8767 §4: an authoritative NXDOMAIN refreshes stale data, unless the operator opted into
// `prefer_positive`, which exists to keep the positive answer (ADR 0002).
#[tokio::test]
async fn authoritative_nxdomain_replaces_stale_data_unless_positive_is_preferred() {
    for (policy, expected) in [
        ("", (Rcode::NXDOMAIN, 0)),
        ("\n serve_stale_policy prefer_positive", (Rcode::NOERROR, 1)),
    ] {
        let options = format!("serve_stale 10s verify{policy}");
        let resolver = Resolver::start(&options, &[POSITIVE, Some(0x8483)]).await;
        resolver.ask().await;
        resolver.age(Duration::from_secs(2));
        // `verify` waits for the refresh before it answers.
        resolver.ask().await;
        resolver.settle(2).await;
        assert_eq!(resolver.ask().await, expected, "{options}");
    }
}

// RFC 9520 §§2.3 and 3.2: a refresh that times out is a resolution failure, so it is not retried
// while cached. The answer being refreshed stays.
#[tokio::test]
async fn refresh_without_a_response_is_not_retried() {
    for (options, first, due, answer) in [
        // Prefetch of a positive answer, then of an NXDOMAIN, which must not turn into SERVFAIL.
        ("success 1024 10 0", POSITIVE, 1, (Rcode::NOERROR, 1)),
        (
            "success 1024 10 0\n denial 1024 10",
            Some(0x8483),
            1,
            (Rcode::NXDOMAIN, 0),
        ),
        // A stale refresh.
        (
            "success 1024 1 0\n prefetch 0\n serve_stale 30s",
            POSITIVE,
            2,
            (Rcode::NOERROR, 1),
        ),
    ] {
        let resolver = Resolver::start(options, &[first, None]).await;
        resolver.ask().await;
        resolver.age(Duration::from_secs(due));
        resolver.ask().await;
        // `forward` gives up on a silent Upstream after 2 s.
        resolver.settle(2).await;
        assert_eq!(resolver.ask_cached(2).await, answer, "{options}");
    }
}

// RFC 9520 §3.2: a failed refresh is cached no longer than the answer it was refreshing is usable.
#[tokio::test]
async fn failed_prefetch_does_not_outlive_the_positive_answer() {
    let resolver = Resolver::start("", &[POSITIVE, SERVFAIL, POSITIVE]).await;
    resolver.ask().await;
    resolver.ask().await;
    resolver.settle(2).await;
    resolver.age(Duration::from_secs(2));
    assert_eq!(resolver.ask().await, (Rcode::NOERROR, 1));
    resolver.settle(3).await;
}

// RFC 9520 §3.2: a stale refresh answered with SERVFAIL or REFUSED is not repeated while cached,
// and the stale answer stays.
#[tokio::test]
async fn stale_refresh_answered_with_servfail_is_not_retried() {
    assert_failed_stale_refresh_is_not_retried(SERVFAIL).await;
}

#[tokio::test]
async fn stale_refresh_answered_with_refused_is_not_retried() {
    assert_failed_stale_refresh_is_not_retried(REFUSED).await;
}

async fn assert_failed_stale_refresh_is_not_retried(failure: Option<u16>) {
    for (options, first, answer) in [
        ("success 1024 1 0", POSITIVE, (Rcode::NOERROR, 1)),
        ("denial 1024 1", Some(0x8483), (Rcode::NXDOMAIN, 0)),
    ] {
        for mode in ["immediate", "verify"] {
            let options = format!("{options}\n prefetch 0\n serve_stale 30s {mode}");
            let resolver = Resolver::start(&options, &[first, failure]).await;
            resolver.ask().await;
            resolver.age(Duration::from_secs(2));
            assert_eq!(resolver.ask().await, answer, "{options}");
            resolver.settle(2).await;
            assert_eq!(resolver.ask_cached(2).await, answer, "{options}");
        }
    }
}
