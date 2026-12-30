# kubernetes

[CoreDNS v1.15.0 README](https://github.com/coredns/coredns/blob/v1.15.0/plugin/kubernetes/README.md)

## kubernetes

- The Kubernetes data crate ignores addresses in EndpointSlices with address types other than IPv4 or IPv6; CoreDNS retains them.
- The accepted `ignore empty_service` option does not suppress ClusterIP or ClusterSetIP records without endpoints; empty headless Services naturally expose no endpoint records.
- Unlike CoreDNS v1.15.0, unnamed Service ports do not create SRV records in queries or AXFR (Kubernetes DNS spec 1.1.0 §2.3.2; CoreDNS `plugin/kubernetes/kubernetes.go` and `plugin/kubernetes/transfer.go`).
- Pharos accepts one- or two-label source-cluster IDs and encodes each as a separate DNS label; CoreDNS v1.15.0 parses only one cluster label (`plugin/kubernetes/parse.go`; KEP-1645 §§2.4.1–2.4.2).
- Shared with CoreDNS v1.15.0 and kube-dns: a headless Service's SRV records carry the EndpointSlice port (the `targetPort`), not the Service `port` that Kubernetes DNS spec 1.1.0 §2.4.2 names. The client connects straight to the Pod, so RFC 2782 ("the port on this target host") and the Kubernetes documentation ("the port number and the domain name of the Pod") call for the Pod's port.
- A named EndpointSlice port without a number takes the number of the Service port of the same name and protocol, in queries and AXFR, also for `k8s_external` (Kubernetes DNS spec 1.1.0 §2.4.2). CoreDNS v1.15.0 sends port 65535.
- IPv6 Service and endpoint addresses are stored in canonical form (RFC 5952), so PTR finds them however the API object spells them (Kubernetes DNS spec 1.1.0 §§2.3.3, 2.4.3), and the dashed name of an endpoint without a hostname uses that form. CoreDNS v1.15.0 compares the text as written, so a non-canonical address gets NXDOMAIN.
- Shared with CoreDNS v1.15.0: a reverse name for an IPv4-mapped IPv6 address (`::ffff:a.b.c.d` under `ip6.arpa`) answers as the IPv4 address.
- `service.alpha.kubernetes.io/tolerate-unready-endpoints=true` makes unready EndpointSlice addresses eligible for DNS answers and transfers.
- A `ClusterSetIP` ServiceImport has no per-cluster names: `<hostname>.<clusterid>.<service>.<namespace>.svc.<zone>` gets NXDOMAIN (a SOA Query gets the zone SOA with NOERROR, as for any name that does not exist), and AXFR lists no endpoints for one that has no IP yet (multicluster DNS specification §2.3.4, KEP-1645). CoreDNS v1.15.0 answers both from the cluster's EndpointSlices.
- Multicluster ServiceImport endpoints ignore this annotation and include only ready endpoints.
- With `namespace_labels` and `multicluster`, Pharos watches all ServiceImports and exposes those in matching Namespaces; CoreDNS matches the ServiceImports' own labels against `namespace_labels`, hiding imports in exposed Namespaces.
- PTR answers (ClusterIP, endpoint and `k8s_external` external-IP) follow the same namespace visibility as forward lookups, including `namespace_labels`, so a Service in a hidden Namespace gets NXDOMAIN. CoreDNS v1.15.0 filters PTR only for `namespaces` and still answers hidden Services under `namespace_labels` (`plugin/kubernetes/reverse.go`, `external.go`). The Kubernetes DNS spec 1.1.0 §§2.3.3 and 2.4.3 do not mention namespace filtering (#119).
- As in CoreDNS v1.15.0, Kubernetes NS discovery snapshots local addresses per Plugin instance.
- CoreDNS's CIDR-only selection yields no local NS addresses for explicit `bind` IP literals; Pharos matches that behavior.
- API client creation and kubeconfig validation occur during Startup rather than Corefile setup.
- Kubeconfig OIDC credentials use the configured ID token without refreshing it; CoreDNS includes the client-go OIDC authentication provider.
- Kubeconfig proxy URLs are not supported; CoreDNS can connect through them.
- An unreadable or invalid in-cluster CA file fails client creation; client-go logs the CA error and proceeds without that CA file.
- DNS programming latency observations for lists occur after the whole resource batch is installed, rather than after each individual EndpointSlice.
- Kubernetes REST request duration ends when response headers arrive, rather than after processing the response body.
- Kube's internal retries are counted once per request rather than once per attempt as in client-go.
- Client-side rate-limit waits are capped at 100 years for extremely small QPS.
- CoreDNS parses `NaN` and positive infinity for `apiserver_qps`; Pharos accepts them in the Corefile but rejects them when creating the API client.
- Pharos treats non-positive `startup_timeout` as an immediate timeout; CoreDNS's startup ticker panics for those values.
- Pharos lowercases the zone when matching NS queries at the zone and `ns.dns.<zone>`, so mixed-case queries are answered (RFC 4343). CoreDNS compares the lowercased name with the zone in the query's case (`handler.go:22,53`, `ns.go:11`) and answers NODATA or NXDOMAIN.
- Glue for NS answers and `ns.dns.<zone>` addresses are deduplicated (RFC 2181 §5); CoreDNS repeats glue when a local address is in several EndpointSlices of one Service.
- Zone Transfers send each RR once (RFC 5936 §2.2), comparing owner, type and data but not TTL: an address that several EndpointSlices repeat, the SRV of a dual-stack endpoint, one port number on two protocols, and glue that is also a Service record. CoreDNS v1.15.0 repeats them.
- The initial list is a consistent paginated list of 500 objects per page (kube-runtime default), served from etcd; CoreDNS uses a streaming WatchList or a `resourceVersion=0` read from the API server's cache. This never returns older data, but costs more etcd load when many DNS Pods restart together.
- The CA file is read once when the API client is created; a rotated CA needs a restart.
- An ExternalName name returns its CNAME for every query type (RFC 1034 §4.3.2 step 3a). CoreDNS returns it only for CNAME, A and AAAA queries and answers NODATA for other types such as TXT, SRV, MX and HTTPS (`kubernetes.go:116-121,168-185`). A/AAAA responses use the target lookup's final RCODE and carry its Authority records on negative answers.
- ExternalName A and AAAA Self Lookups use pooled buffers and futures (#86) but still allocate per Query: the result is copied out of the pool and the target Name is copied.
- Shared with CoreDNS v1.15.0: names with no records of their own (`dns.<zone>`, `_tcp.<service>.<namespace>.svc.<zone>`, and TXT at the zone, `svc.<zone>` and `<namespace>.svc.<zone>`) get NXDOMAIN instead of NODATA (RFC 8020; kept for CoreDNS parity, #43).
- Shared with CoreDNS v1.15.0: `dns-version.<zone>` A gets NXDOMAIN instead of NODATA (RFC 2308 §2.2; kept for CoreDNS parity, #43).
- A reverse name of a known address gets NODATA for QTYPEs other than PTR and ANY, where CoreDNS v1.15.0 gives NXDOMAIN (RFC 2308 §2.2). With `fallthrough` they pass to the next Plugin, as in CoreDNS, so it keeps serving its records there (ADR 0003); ANY gets the PTR.
- Shared with CoreDNS v1.15.0: a SOA query for a name that does not exist gets NOERROR instead of NXDOMAIN (RFC 2308; kept for CoreDNS parity, #43).
- Shared with CoreDNS v1.15.0: `dns-version` in a multicluster zone returns `1.1.0`; the multicluster DNS specification 1.0.0 (KEP-1645) says `1.0.0`.
- Shared with CoreDNS v1.15.0: a ServiceImport without ports gets NXDOMAIN for A/AAAA, and a ServiceImport port without a protocol never matches `_tcp`; the MCS API defaults the protocol to TCP only in its documentation.
- Shared with CoreDNS v1.15.0: ANY queries get NODATA, even at the zone (RFC 8482 §4 recommends at least one RRset).
- The SOA serial is the last change's Unix time, advanced by one when a Zone Transfer has already sent that value, so a change within the same second is still transferred (RFC 1034 §4.3.5). Every DNS-visible change advances it, including Service IPs, endpoint Pod names and Namespaces; a multicluster zone uses its own serial for both SOA Query and Zone Transfer, and `k8s_external` zones follow the same rule. CoreDNS v1.15.0 uses whole seconds, leaves several of these changes out, and transfers multicluster zones with the internal serial.
- Each process keeps its own SOA serial, so point Secondary Servers at one fixed replica: two replicas can give the same serial to different data, or a higher serial to older data (CoreDNS v1.15.0 shares this limit). A restarted process starts at the time of its first list, which is normally above the serial it served before. It is not if the new host's clock is behind, or if the old process had run ahead of the clock: each change that follows a Zone Transfer within the same second adds one step, so frequent transfers in a busy cluster can push the serial far ahead. The Secondary Server then keeps its old copy until a change brings the serial above the one it holds, or its copy is removed.
- Kubernetes sends NOTIFY after the initial sync, when the transfer Plugin is rebound, and on data changes (RFC 1996 §§3.1, 4.1); CoreDNS's Kubernetes Plugin does not send NOTIFY.
- Zone Transfers encode the entire Zone synchronously under the store's read lock before sending. Memory and worker time therefore grow with Zone size; CoreDNS streams the transfer in batches.
- Forward-zone transfers include the `dns-version` TXT record; reverse-zone PTR records are not yet reconstructed in the transfer snapshot.
- Zone Transfers allocate one encoded snapshot, one set of sent records and one shared Stream producer, not per record. macOS also allocates the producer's mutex on first use.
- Kubernetes NOTIFY coalesces changes received while an earlier NOTIFY is being sent, then sends again for the latest state.

## Sources

- Adapted from CoreDNS v1.15.0 plugin/kubernetes/parse_test.go.
- Derived from CoreDNS v1.15.0 plugin/kubernetes/metadata_test.go TestMetadataPodsVerified.

- [CoreDNS v1.15.0 `plugin/backend_lookup.go`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/backend_lookup.go)
- [CoreDNS v1.15.0 `plugin/kubernetes`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/kubernetes)
- [CoreDNS v1.15.0 `plugin/kubernetes/README.md`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/kubernetes/README.md)
- [CoreDNS v1.15.0 `plugin/kubernetes/metadata_test.go`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/kubernetes/metadata_test.go)
- [CoreDNS v1.15.0 `plugin/metadata`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/metadata)
- [CoreDNS v1.15.0 `plugin/pkg/dnsutil`](https://github.com/coredns/coredns/tree/v1.15.0/plugin/pkg/dnsutil)
