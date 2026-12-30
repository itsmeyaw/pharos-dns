# template

See the [CoreDNS template documentation](https://github.com/coredns/coredns/blob/v1.15.0/plugin/template/README.md).

## template

- Go templates and expressions use the supported subsets documented in the
  [template engine](../gotemplate/README.md) and [expression engine](../expression/README.md).
- Match expressions use Rust regex syntax and Unicode rules rather than Go RE2.
- Variables and expressions of one rule share 65,535 bytes of scratch;
  exhausting it returns SERVFAIL. Template rendering has a separate
  65,535-byte workspace per rule and worker.
- Each worker keeps a workspace per rule; first use may allocate. Memory grows
  with the regexes and their capture groups. Workspaces for removed rules are
  reclaimed on that worker's next workspace initialization or thread exit.
- Slot reuse relies on the standard library's current in-place `Vec` collection;
  warmed allocation tests check this optimization on the pinned Rust toolchain.
- On 64-bit macOS, README example rule workspaces measured 132,270 bytes
  (NXDOMAIN), 140,974 (address), 138,798 (reverse), 136,302 (hex), 143,278
  (LAN), 145,982 (two patterns), 136,878 (authority/MX), 132,366 (CNAME), and
  134,606 (search regex). These include scratch, matcher caches, capture slots,
  and workspace vectors, but exclude thread-local hash-table bookkeeping,
  allocator overhead, and shared compiled configuration.
- Failure metric `template` labels use the configured source, not Go's
  normalized template parse tree. Wildcard class/type metric labels allocate
  when a combination first matches; later increments use cached handles.
- Rendered text, owned records and record vectors allocate for matched Queries.
  Parsing a rendered A, AAAA, NS, CNAME, PTR, DNAME, MX, SOA, SRV, TXT or SPF
  record on one line, without escapes, comments or parentheses, does not
  allocate; any other text falls back to the allocating Zone parser.
- Rendered zone text cannot use `$INCLUDE`; unlike miekg/dns, it cannot read files during a Query.
- For a non-EDNS Query, the Listener removes the `ederror` OPT from the
  Response; CoreDNS can retain it. See the Server notes in `docs/compatibility.md`.
- CNAME Self Lookup uses pooled buffers and futures (#86) but still copies the target Name per Query; it is not allocation-free.
- A chased CNAME uses the terminal Self Lookup's RCODE when no non-NOERROR RCODE is configured (RFC 6604 §3).
- `ederror` EXTRA-TEXT is UTF-8; code 0 with no configured reason emits `Other error` (RFC 8914 §4.1).
- Answer CNAMEs restart Self Lookup for every QTYPE except CNAME and ANY, unlike CoreDNS v1.15.0, which follows only A/AAAA. Each matched CNAME can run a Self Lookup that copies its target Name (buffers and futures are pooled, #86) (RFC 1034 §§3.4.1, 3.6.2; [`plugin/template/template.go`](https://github.com/coredns/coredns/blob/v1.15.0/plugin/template/template.go)).
- For authoritative NXDOMAIN, a generated SOA is placed in Authority even when configured in Answer (RFC 2308 §3); CoreDNS v1.15.0 preserves the configured section ([`plugin/template/template.go`](https://github.com/coredns/coredns/blob/v1.15.0/plugin/template/template.go)).
- For NODATA, a SOA configured in Answer moves to Authority as RFC 2308 §§2.2, 3 require; CoreDNS v1.15.0 preserves the configured section ([`plugin/template/template.go`](https://github.com/coredns/coredns/blob/v1.15.0/plugin/template/template.go)). A positive QTYPE=SOA answer stays in Answer.
- A negative Response's SOA TTL is limited to min(TTL, MINIMUM) (RFC 2308 §3); CoreDNS v1.15.0 keeps the configured TTL.
