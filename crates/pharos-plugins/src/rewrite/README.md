# rewrite

[CoreDNS v1.15.0 README](https://github.com/coredns/coredns/blob/v1.15.0/plugin/rewrite/README.md)

## rewrite

- CNAME Self Lookup uses pooled buffers and futures (#86) but still copies the target Name and Query per Query; it is not allocation-free.
- The CNAME rewrite depth limit counts all Self Lookups, including those from other Plugins; CoreDNS counts only CNAME rewrites.
- A rewritten CNAME Response takes the final lookup's 12-bit RCODE (RFC 6604 §3; RFC 6891 §6.1.3); CoreDNS v1.15.0 keeps the first Response's RCODE.
- Reaching that depth limit now returns SERVFAIL instead of a partial NOERROR chain (RFC 1034 §3.6.2).
- After a `cname` rewrite in Answer, RCODE, TC, Authority and Additional (except OPT) come from the lookup of the new target. CoreDNS takes only Answer and TC from it, and keeps the rest of the old target's Response (RFC 1034 §4.3.2; RFC 6604 §3). With `dnssec`, a DO client gets NOERROR with the target's compact denial for a missing target, and a client without DO gets NXDOMAIN (RFC 9824 §§5, 5.1). The CNAME records that `rewrite` writes have no RRSIG.
- EDNS rewrites use preallocated scratch storage and serialize Queries at the same Self Lookup depth; independent depths use separate buffers.
- If the original Query had no OPT record, Pharos omits OPT from the Response as required by RFC 6891 §7. CoreDNS can return an OPT created by `rewrite edns0` to that client.
- Regex rules use Rust regex syntax rather than Go RE2; character classes such as `\d` and `\w` are Unicode-aware by default, unlike Go. Regex captures allocate per Query.
- Regex matchers share a preallocated, synchronized cache per pattern, so concurrent matches of the same pattern briefly serialize.
- TTL rewrites leave OPT's extended RCODE, version and flags untouched as required by RFC 6891 §6.1.3; CoreDNS applies its TTL rule to OPT records as well.
- When no rule rewrote the Query or the RCODE, a Response carrying a TSIG or SIG(0) is left unchanged despite TTL rules (RFC 8945 §5.5, RFC 2931 §3.1), and a TTL rule never changes the TSIG TTL (RFC 8945 §4.2); CoreDNS applies its TTL rules to both.
- Non-TTL rewrites preserve each Response record's received TTL; active TTL rules apply RRset-minimum semantics (RFC 2181 §5.2), with each RRSIG grouped with the type it covers (RFC 4035 §2.2).
- `edns0 subnet` rewrites only IN Queries. Prefixes are capped at /24 IPv4 and /56 IPv6, and never exceed an incoming ECS SOURCE; `/0` stays `/0`. There is no cap opt-out (RFC 7871 §§5, 7.1.1, 11.1).
- Rebuilding a rewritten Query or Response rejects malformed name-bearing RDATA with SERVFAIL instead of copying it as CoreDNS does.

## Differential scenarios

The `rewrite` name, PTR and TTL scenarios use inline hosts records. The CNAME
scenarios include the README's `my-app.com` chain in a local file Zone.
The README's textual and numeric SERVFAIL-to-NOERROR RCODE examples use a local
template backend. `rewrite-rcode` compares a nonmatching NXDOMAIN, and
`rewrite-rcode-refused` compares a matching REFUSED-to-NOERROR rewrite using ACL.
The type and EDNS scenarios use whoami and mask its client
port. The EDNS variable scenario covers QNAME, QTYPE, client IP and protocol.
The NSID and subnet scenarios compare client Responses; Rust tests also inspect
the rewritten Query because whoami does not echo those options.
`rewrite-edns-global` verifies option registration across Server Blocks.
The `{server_port}` and `{client_port}` examples are covered by Rust tests: the
processes use different ports. The metadata name example uses the Kubernetes
fixture's loopback Pod to exercise client namespace substitution.
The documented imaginary `some-plugin` metadata example cannot run because that
Plugin does not exist.
The `rewrite edns0` example without an EDNS Query is not compared: CoreDNS
returns OPT while Pharos omits it under RFC 6891 §7, and the harness cannot mask
additional records. A Rust integration test covers this deviation.

## Sources

- Derived from CoreDNS v1.15.0 plugin/rewrite/cname_target_test.go TestCNAMETargetRewrite_upstreamFailurePaths.
- Derived from CoreDNS v1.15.0 plugin/rewrite/cname_target_test.go TestCNameTargetRewrite.
- Derived from CoreDNS v1.15.0 plugin/rewrite/cname_target_test.go.
- Derived from CoreDNS v1.15.0 plugin/rewrite/edns0_test.go TestEdns0LocalSetRevertNoLeak and TestEdns0LocalSetRevertRestoresPreexisting.
- Derived from CoreDNS v1.15.0 plugin/rewrite/edns0_test.go.
- Derived from CoreDNS v1.15.0 plugin/rewrite/name_metadata_test.go TestRegexNameMetadataConcurrentResponses.
- Derived from CoreDNS v1.15.0 plugin/rewrite/name_metadata_test.go TestRegexNameMetadataLegacyLiteral.
- Derived from CoreDNS v1.15.0 plugin/rewrite/name_metadata_test.go TestRegexNameMetadataSkippedAndInvalid.
- Derived from CoreDNS v1.15.0 plugin/rewrite/name_metadata_test.go TestRegexNameMetadataValues.
- Derived from CoreDNS v1.15.0 plugin/rewrite/name_metadata_test.go.
- Derived from CoreDNS v1.15.0 plugin/rewrite/name_test.go TestNewNameRule.
- Derived from CoreDNS v1.15.0 plugin/rewrite/name_test.go TestRemapStringRewriter.
- Derived from CoreDNS v1.15.0 plugin/rewrite/name_test.go TestRewriteIllegalName.
- Derived from CoreDNS v1.15.0 plugin/rewrite/name_test.go answer tables.
- Derived from CoreDNS v1.15.0 plugin/rewrite/name_test.go.
- Derived from CoreDNS v1.15.0 plugin/rewrite/rcode_test.go TestRCodeRewriteEmptyResponse.
- Derived from CoreDNS v1.15.0 plugin/rewrite/rcode_test.go.
- Derived from CoreDNS v1.15.0 plugin/rewrite/reverter_test.go TestEDNS0ResponseReverterNoOPT.
- Derived from CoreDNS v1.15.0 plugin/rewrite/reverter_test.go TestResponseReverter.
- Derived from CoreDNS v1.15.0 plugin/rewrite/reverter_test.go TestResponseReverterRestoresMissingQuestion.
- Derived from CoreDNS v1.15.0 plugin/rewrite/reverter_test.go TestResponseReverterWriteMsgNilResponse.
- Derived from CoreDNS v1.15.0 plugin/rewrite/reverter_test.go valueTests.
- Derived from CoreDNS v1.15.0 plugin/rewrite/reverter_test.go.
- Derived from CoreDNS v1.15.0 plugin/rewrite/rewrite_test.go TestEdns0MultiRule.
- Derived from CoreDNS v1.15.0 plugin/rewrite/rewrite_test.go TestNewRule.
- Derived from CoreDNS v1.15.0 plugin/rewrite/rewrite_test.go TestRewrite.
- Derived from CoreDNS v1.15.0 plugin/rewrite/rewrite_test.go TestRewriteEDNS0LocalVariable.
- Derived from CoreDNS v1.15.0 plugin/rewrite/rewrite_test.go TestRewriteEDNS0Revert.
- Derived from CoreDNS v1.15.0 plugin/rewrite/rewrite_test.go TestRewriteEDNS0Subnet.
- Derived from CoreDNS v1.15.0 plugin/rewrite/rewrite_test.go.
- Derived from CoreDNS v1.15.0 plugin/rewrite/setup_test.go.
- Derived from CoreDNS v1.15.0 plugin/rewrite/ttl_test.go TestNewTTLRule.
- Derived from CoreDNS v1.15.0 plugin/rewrite/ttl_test.go TestTtlRewrite.
- Derived from CoreDNS v1.15.0 plugin/rewrite/ttl_test.go.

- [CoreDNS v1.15.0 `plugin/rewrite`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/rewrite)
