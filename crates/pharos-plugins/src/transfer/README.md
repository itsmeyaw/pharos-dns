# transfer

[CoreDNS v1.15.0 README](https://github.com/coredns/coredns/blob/v1.15.0/plugin/transfer/README.md)

## transfer

- Over `tls://` an AXFR or IXFR Query is answered only on a TLS 1.3 connection with ALPN `dot` (RFC 9103 §§7.1–7.2). On any other connection the Listener answers REFUSED before Plugin dispatch, with EDE 21 (Not Supported) when the Query has OPT (RFC 9103 §7.8). This applies to every Plugin, `forward` included, and to Zones Pharos does not serve. The refusal is not signed with TSIG, and the `log` Plugin does not see it. CoreDNS v1.15.0 passes these Queries to its Plugins on any TLS connection. A Secondary Server that sends no ALPN or uses TLS 1.2 no longer transfers: configure ALPN `dot` and TLS 1.3 on it, or transfer over `dns://` with TSIG. No option restores the old behaviour. Other Queries on such a connection are answered as before.
- UDP IXFR returns the current SOA rather than REFUSED, as decided in the Server compatibility notes (RFC 1995 §2).
- Kubernetes sends NOTIFY after initial sync and when its data changes (RFC 1996 §§3.1, 4.1); CoreDNS's Kubernetes Plugin does not send NOTIFY.
- `to` accepts CIDR prefixes as a Pharos extension for incoming AXFR/IXFR ACLs only. CIDR entries are not NOTIFY recipients: setup logs one WARN per entry and NOTIFY skips it, succeeding when every IP address succeeds. Use explicit IP addresses for NOTIFY.
- Transfer ACLs compare IP addresses rather than CoreDNS's configured text, accepting equivalent IPv6 and IPv4-mapped forms (RFC 5952 §§4, 8; RFC 4291 §2.5.5.2). Scoped `to` addresses are rejected at setup because scope-aware transfer authorization is not supported.
- **Partial** — RFC 1996 §2.1: NOTIFY does not derive its default set from the apex NS RRset minus the SOA MNAME. `to` is required, and outgoing NOTIFY targets only explicit IP destinations; the transfer Plugin receives no apex NS/SOA records for discovery. Configure explicit IPs.
- A Zone Transfer is served only for OPCODE QUERY; an UPDATE or NOTIFY with QTYPE AXFR or IXFR passes to Next. An AXFR Query with a nonzero RCODE, or with Answer or Authority records, gets FORMERR; CoreDNS's `transfer` looks at neither and transfers the Zone (RFC 5936 §2.1). IXFR keeps its Authority SOA.
- A transfer Query with OPT gets an option-free OPT in every Response Message, before any TSIG (RFC 9103 §6.3.4, RFC 6891 §6.1.1); CoreDNS also copies registered Query options into it.
- A transfer that fails while streaming ends with one SERVFAIL Message carrying the Question, signed when the Query was, and the TCP connection stays open (RFC 5936 §2.2).
- IXFR requires the Authority SOA owner and class to match the Question and returns SERVFAIL on mismatch, stricter than CoreDNS (RFC 1995 §3); RFC 1995 defines no RCODE, so SERVFAIL is a Pharos choice.
- IXFR serial ordering follows RFC 1982 §3.2, including wraparound. An equal or newer client serial gets one current SOA; CoreDNS's generic and Kubernetes paths check equality only (RFC 1995 §2).
- A TCP IXFR answered with only the current SOA clears AA, as CoreDNS does (#75); an IXFR client serial of 0 is an ordinary serial (RFC 1982 §7), whereas CoreDNS treats it as unknown and sends the full Zone.

## Sources

- [CoreDNS v1.15.0 `plugin/transfer`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/transfer)
