# dns64

[CoreDNS v1.15.0 README](https://github.com/coredns/coredns/blob/v1.15.0/plugin/dns64/README.md)

## dns64

- Rejects non-/96 use of the RFC 6052 Well-Known Prefix and nonzero /96 reserved octets (RFC 6052 §2.1–2.2).
- Synthesizes with the Well-Known Prefix only for globally reachable IPv4 addresses (RFC 6052 §3.1).
- Synthesized responses use AA/RA from the initial AAAA response (from the A lookup when there is none) and TC/RCODE from the A lookup (RFC 6147 §5.4). A records in a failed A lookup are not synthesized (RFC 6147 §5.1.6).
- A server failure from the AAAA lookup, including a `forward` timeout with no
  wire Response, is answered like an empty AAAA answer, and the A result is
  then the basis of the Response even when it is empty or an error (RFC 6147
  §§5.1.2, 5.1.3, 5.1.6). CoreDNS does not synthesize when `forward` fails.
  This Plugin does not time the AAAA lookup: the Plugin that answers it sets
  that limit (`forward` stops after five seconds). After a failed one, the A
  lookups end five seconds after the AAAA lookup started, and none starts later,
  so the client waits for the longer of the AAAA lookup and five seconds at
  most, and then gets the failure. After a NOERROR AAAA answer this Plugin sets
  no limit. A refusal (such as `max_concurrent`) or a rejected Query starts no
  A lookup.
- CoreDNS has no PTR support. For an IN PTR Query under the configured prefix
  or the Well-Known Prefix, the rest of the chain answers first, so names from
  `file`, `hosts` or an Upstream are kept, as is an authoritative (AA) empty
  answer. Otherwise, also for a recursive NODATA, when the `IN-ADDR.ARPA` name
  of the embedded IPv4 address has PTR data, the Response is a CNAME to it followed by that data (RFC 6147 §5.3.1);
  when it has none, the first Response stands. This costs a second lookup, which
  after a failed `IP6.ARPA` lookup has the same time limit as above. A
  CNAME already at that name (RFC 2317) stays in the chain, although §5.3.1
  says such a name SHOULD NOT be targeted, so classless delegations resolve.
  These Responses are not counted as translated.
- A Query with both DO and CD set gets no AAAA and no PTR synthesis: the Response
  passes unchanged, IPv4-mapped AAAA included, because the client validates it
  itself (RFC 6147 §3 case 4, §5.5 item 3). CoreDNS synthesizes here.
- After a NOERROR AAAA answer, a successful empty A lookup leaves the original AAAA response unchanged unless it contains excluded IPv4-mapped AAAA (RFC 6147 §§5.1.4, 5.4).
- Filtering IPv4-mapped AAAA rebuilds from a wire snapshot so compression pointers remain valid; only this exclusion path allocates.
- An A lookup that ends in a CNAME is followed from the last link of its chain, at most eight times, using sequential Self Lookups; this adds tail latency. Exceeding the bound returns SERVFAIL, as does a loop or a badly shuffled chain that one Response does not resolve in 16 passes. A DNAME is followed through its synthesized CNAME; a DNAME without one is not chased (RFC 6147 §5.1.5).
- AAAA synthesis through a direct A answer does not allocate once the Listener's
  Self Lookup pools are warm (#86); following a CNAME target allocates the chain
  Vec. Queries that do not require synthesis do not allocate.
- The A Self Lookup passes through the Listener's normal size and EDNS
  handling, unlike CoreDNS's in-process capture, so its result may be truncated
  before synthesis.
- A record that cannot be decoded is copied unchanged when its type carries no
  domain name. Otherwise it is left out of Authority and Additional, because a
  compression pointer in it cannot be relocated (RFC 3597 §4); in Answer it
  still produces SERVFAIL (RFC 6147 §§5.3.2–5.3.3).

## Differential scenarios

The dns64 README scenarios use an inline hosts Backend. The harness sends from
IPv4 loopback, so synthesis without `allow_ipv4` is covered by Rust tests.

## Sources

- Derived from CoreDNS v1.15.0 plugin/dns64/dns64_test.go, TestTo6.
- Derived from CoreDNS v1.15.0 plugin/dns64/setup_test.go.

- [CoreDNS v1.15.0 `plugin/dns64`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/dns64)
