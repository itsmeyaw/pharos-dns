# dnssec

[CoreDNS v1.15.0 README](https://github.com/coredns/coredns/blob/v1.15.0/plugin/dnssec/README.md)

## dnssec

- RRSIG Original TTL and RRSIG TTL use the covered RRset's TTL (RFC 4034 §3, §3.1.4). If its records have different TTLs, Pharos uses the lowest for every record (RFC 2181 §5.2). This also applies to apex DNSKEY answers without DO. CoreDNS hardcodes Original TTL to 3600 and uses a 3600-second RRSIG TTL for intercepted DNSKEY answers.
- If a Response already contains RRSIGs covering RRsets Pharos signs, their TTLs and the covered RRset are limited to the lowest received TTL without extending any record's lifetime. Existing signatures retain their Original TTL fields.
- In a signed Response, TTL normalization applies only to signed RRsets and their covering RRSIGs. Records outside configured Zones and unsigned RRsets retain their TTLs.
- Like CoreDNS, Pharos signs RRsets separately in each section. If an upstream Response splits one RRset across sections, its signatures do not cover the union; TTL normalization still considers all sections.
- The signature cache key includes the Response's TTLs. RRsets whose TTL counts down behind `cache` or `forward` can miss more often than in CoreDNS.
- On a cache miss, TTL normalization rescans the Response for each record; its cost grows quadratically with the record count.
- Keys with RSASHA1 or RSASHA1-NSEC3-SHA1 (algorithms 5 and 7) are refused at startup: RFC 9905 §2 says they MUST NOT be used for signing, and validating resolvers treat such Zones as insecure. CoreDNS signs with them. Roll over to algorithm 8, 13 or 15 before migrating (RFC 6781 §4.1.4).
- RSASHA512 (algorithm 10) is refused for signing under RFC 9904 §3. RSA modulus and exponent values above 4096 bits are rejected (RFC 3110 §2; RFC 5702 §§2.1–2.2).
- P-256/P-384/Ed25519 sign with aws-lc-rs (RustCrypto was tried and reverted, see [#106](https://github.com/itsmeyaw/pharos-dns/issues/106)). A signature costs one Rust-heap allocation (ECDSA also allocates inside aws-lc-rs); RSA allocates an intermediate signature buffer. C-heap use is not measured.
- Each loaded DNSKEY is bound to its owner zone and cannot sign another configured zone (RFC 4035 §2.1).
- Apex DNSKEY interception and DO signing apply only to QCLASS IN or ANY; other classes pass to Next unsigned. CoreDNS intercepts DNSKEY without the class gate (RFC 1035 §3.2.5).
- In split-key mode, Pharos signs only the apex DNSKEY RRset with the KSK and signs non-apex DNSKEY RRsets with the ZSK. CoreDNS uses the KSK for all DNSKEY RRsets (RFC 6781 §3.1).
- Calendar RRSIG dates at least 2^31 seconds from now are rejected; miekg/dns wraps them into 32-bit timestamps (RFC 4034 §3.1.5; RFC 1982 §3.2).
- RSA DNSKEY parsing rejects leading zero octets and the extended exponent-length form for exponents shorter than 256 octets; miekg/dns accepts them (RFC 3110 §2).
- A configured zone without a matching key passes DNSKEY and DO queries through unchanged.
- NXDOMAIN and NODATA without an exact-owner NSEC get NOERROR with a synthetic NSEC in Authority (with NXNAME for NXDOMAIN). Existing-name NODATA keeps and signs its exact-owner NSEC (RFC 4035 §3.1.3.1). CoreDNS also black-lies SOA-only denials but passes through NSEC-bearing NODATA (v1.15.0 `plugin/dnssec/dnssec.go`).
- The NSEC owned by the denied name is the whole denial. Other NSEC and NSEC3 records of its Zone, such as the stored wildcard proofs `file` adds, and their RRSIGs are removed, as are wildcard signatures on the CNAMEs before it, which Pharos signs under the expanded name. Those records can say the name is absent while the compact NSEC says it exists (RFC 9824 §3.1; RFC 4035 §§3.1.3, 5.3.4).
- A DS RRset in any section, and the NSEC of a DS NODATA, are signed by the parent Zone, also when this server signs the child Zone too. With no signed parent Zone, a DS RRset is not signed (RFC 4035 §2.4).
- When a CNAME chain ends in NXDOMAIN, the CNAME RRsets are signed and the NSEC is owned by the last target (RFC 4035 §3.1.1; RFC 6604 §3). CoreDNS leaves the Answer unsigned and owns the NSEC by the QNAME. If the last target is in no signed Zone, the Response keeps RCODE NXDOMAIN and has no NSEC, because this server cannot prove that name.
- The signer and the Self Lookup follow a chain in Answer order to any length, and a reordered one for at most eight passes over Answer. When they cannot find its end (a loop, or more reordered links), no name is denied: the Response keeps its RCODE and records and gets no NSEC, so a validator rejects the denial as unproven.
- A NOERROR CNAME chain with an SOA and no data of the QTYPE at its end is NODATA for the last target and gets its NSEC (RFC 2308 §2.2; RFC 4035 §3.1.3). CoreDNS adds no NSEC. `template` does not copy the Authority of its lookup, so its chain to a name without the type has an NSEC only when the template writes an SOA.
- A Self Lookup of another name by a Backend reads a compact denial as NXDOMAIN when its NXNAME NSEC is owned by the last name of that lookup's chain (RFC 9824 §5), so a CNAME to a missing name ends the same way with and without DO, also from `cache`. CoreDNS sees NOERROR under DO. `rewrite` and `dns64` run before `dnssec` and answer the client with their lookup, so their DO clients get NOERROR with the target's proof (RFC 9824 §5.1).
- A Referral after a CNAME has signed CNAME RRsets. The delegation NS and glue are not signed, and the DS or NSEC is added and signed only when this server signs the parent Zone (RFC 4035 §§2.2, 2.4, 3.1.4). NS at or above the QNAME is the apex RRset that `file` adds after an in-Zone CNAME; it is signed as data.
- The NSEC of an unsigned Referral is owned by the delegation, asserts only NS, RRSIG and NSEC, and follows the NS RRset (RFC 9824 §3.4; RFC 4035 §§2.3, 3.1.4). CoreDNS owns it by the QNAME and also asserts A, TXT and other types. An NSEC already at the delegation is signed instead of adding a second one.
- A Referral has no SOA, nor does a CNAME chain to a missing name from `template`. Such an uncached signed Response does one Self Lookup for the Zone's SOA to set the NSEC TTL (RFC 9077 §3.2). If that gives no SOA, the NSEC TTL is 0 and the Response is not cached. CoreDNS uses the NS TTL for a Referral.
- A QNAME of 254 or 255 octets has no room for a `\000` label; Next Domain Name is then the next name of at most 255 octets (RFC 9824 §3.1; RFC 4034 §6.1).
- A DO negative response without SOA for a QNAME in a signed Zone fails with SERVFAIL; Pharos does not return an unsigned denial. CoreDNS returns the upstream negative response.
- Any explicit QTYPE 128 query receives FORMERR when the dnssec plugin is in the chain, regardless of QNAME, as RFC 9824 §3.5 requires of implementing servers.
- Only a DNAME-synthesized CNAME is unsigned; real CNAME RRsets in the same response remain signed (RFC 6672 §5.3.1).
- A sole apex CDS/CDNSKEY delete signal is retained and signed; CoreDNS drops it while replacing publication records (RFC 8078 §4).
- RSA private keys below 2048 bits are rejected by aws-lc-rs; CoreDNS accepts them.
- Key files currently require a standalone DNSKEY record with an absolute owner, IN class if specified, and a numeric TTL; the complete zone-file grammar is not supported.
- The A6 Prefix Name is lowercased for signing (RFC 4034 §6.2); CoreDNS keeps its case. Malformed A6 RDATA cannot be signed.
- NXT next names are lowercased for signing (RFC 4034 §6.2); CoreDNS keeps their case.
- Constructing a black-lie NSEC allocates. Direct `black_lie` library callers must ensure its span does not cover existing names and convert NXDOMAIN to NODATA. The plugin matches CoreDNS's synthetic spans and converts NXDOMAIN, but has no authoritative zone inventory to validate spans; in particular, a referral span can include descendant names.
- The signature cache stores complete signed Responses rather than independent RRsets. Changed Responses miss even when an RRset is unchanged; `cache_capacity` limits Responses rather than RRsets and the cache metrics count signed RRsets within those Responses. The global limit is `max(capacity / 256, 4) * 256` with integer division, matching CoreDNS's effective capacity but not its per-shard eviction. The default 10,000 therefore permits 9,984 Responses. At the 65,535-byte TCP message limit, each entry can retain up to 65,533 key bytes plus 65,535 signed bytes: about 1.22 GiB total before map, allocation and other overhead. Signing a cache miss allocates; Queries without DO and cache hits do not. Concurrent misses may sign the same data more than once instead of sharing CoreDNS's single-flight operation.
- Cache-miss/RSA allocation removal is tracked in [#106](https://github.com/itsmeyaw/pharos-dns/issues/106).
- Cache byte budget, mutex gauge scan, RRset TTL rescans, and Additional grouping scans are tracked in [#107](https://github.com/itsmeyaw/pharos-dns/issues/107).
- Unlike CoreDNS's periodic cleanup, expired cache entries remain until the same Response is re-signed or arbitrary eviction removes them.
- A DO Query whose Response holds RDATA that does not decode gets SERVFAIL; other RRsets and Queries without DO are still answered. `sign` differs: see its README.
- Signing errors return a plugin error, which the Listener turns into SERVFAIL. CoreDNS ignores `d.sign` errors and can return unsigned or partially signed Responses instead.
- RRsets are grouped by case-insensitive owner, class and type (RFC 2181 §5; RFC 4343 §3). CoreDNS groups by case-sensitive owner and type, so mixed-class or mixed-case Responses can differ.
- With all Plugin features enabled, the debug `cache::cache_stale::prefer_positive_retains_last_good_answer_after_nonanswer_prefetch` test overflows the default macOS test-thread stack. It passes with `RUST_MIN_STACK=4194304`, and in the release profile without that setting; production impact has not been established.
- `key aws_secretsmanager` requires the optional `dnssec-aws` Cargo feature, which is off by default. Without it, Plugin setup fails with a feature diagnostic. The official AWS SDK uses its default credential chain. TLS uses rustls with aws-lc-rs and no ring; the SDK's aws-sigv4 uses RustCrypto hmac/sha2, and aws-config SSO uses RustCrypto sha1 internally.
- Binary-only AWS secrets cause a setup error instead of CoreDNS's nil `SecretString` panic.
- AWS secret JSON rejects lone surrogate escapes in `key` or `private`; Go replaces these with U+FFFD, including in otherwise ignored key-file comments. Unknown fields are skipped.

## Sources

- [CoreDNS v1.15.0 `plugin/dnssec/black_lies.go`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/dnssec/black_lies.go)
- [CoreDNS v1.15.0 `plugin/dnssec`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/dnssec)
- [CoreDNS v1.15.0 `plugin/sign/testdata`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/sign/testdata)
