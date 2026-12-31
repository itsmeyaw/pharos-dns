# k8s_external

[CoreDNS v1.15.0 README](https://github.com/coredns/coredns/blob/v1.15.0/plugin/k8s_external/README.md)

## k8s_external

- LoadBalancer hostname Self Lookups use pooled buffers and futures (#86) but still allocate per Query: the result is copied out of the pool and the hostname Name is copied.
- Per-thread Query scratch grows on first use or when larger Services are queried; warmed Queries reuse it without allocating.
- EndpointSlice updates copy a Service's slice-index vector while an in-flight Query retains its snapshot.
- Zone Transfers encode the entire Zone under the Kubernetes store read lock before sending. Memory and worker time grow with Zone size; CoreDNS streams batches.
- Zone Transfers allocate one encoded snapshot, one shared Stream producer, and one reusable deduplication table, not per record. macOS also allocates the producer's mutex on first use.
- UDP IXFR returns the current SOA instead of CoreDNS's REFUSED, following RFC 1995 §2.
- SRV queries and AXFR require named ports. Query responses also require address-resolving, non-CNAME targets; missing target addresses suppress the SRV RR (RFC 2782).
- AXFR emits SRV records for hostname targets without resolving their address records; transfer generation is synchronous.
- A/AAAA alias queries keep their CNAME; the target lookup sets the final RCODE, and negative answers carry target Authority records (RFC 1034 §4.3.2, RFC 6604 §3, RFC 2308 §3).
- AXFR omits unavailable IPv6 address RRs and deduplicates repeated address and SRV records.
- AXFR leaves out Services under the apex label, for example a namespace named `dns`, because Queries never answer them. Their changes still advance the SOA serial.
- A Service publishes its external IP addresses. Without any, it publishes one load-balancer hostname: the first in case-insensitive order, so replicas and restarts agree. Queries, SRV and AXFR never use the other hostnames (RFC 1034 §3.6.2, RFC 2181 §10.1).
- A Service published by hostname is an alias: every QTYPE at its name gets the CNAME, so SRV records exist only at `_port._proto` names. A/AAAA Queries at those names get NODATA. An ingress entry without IP or hostname is ignored.
- QCLASS CH, HS and others pass to the next Plugin. QCLASS ANY gets the IN data with AA clear (RFC 1035 §§3.2.5, 6.2). The server refuses non-IN classes unless `forward` or `chaos` is configured on the Listener.
- A reverse name of a published address gets NODATA for QTYPEs other than PTR and ANY (RFC 1034 §4.3.2). With `fallthrough` they pass to the next Plugin instead, so it keeps serving its records there (ADR 0003); ANY still gets the PTR.
- With `headless`, a headless Service that has external addresses answers with those, at its name and at any endpoint name, also without ready endpoints. This is CoreDNS behaviour, documented in its README. Kubernetes DNS spec §2.4.1 describes the cluster zone, not this external zone.

## Sources

- [CoreDNS v1.15.0 `plugin/k8s_external`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/k8s_external)
- [CoreDNS v1.15.0 `plugin/kubernetes/external.go`](https://github.com/coredns/coredns/blob/v1.15.0/plugin/kubernetes/external.go)
