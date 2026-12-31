# CoreDNS compatibility

## acl

- [acl Plugin notes](../pharos-plugins/src/acl/README.md)

## any

- [any Plugin notes](../pharos-plugins/src/any/README.md)

## auto

- [auto Plugin notes](../pharos-plugins/src/auto/README.md)
- RFC 4343 §3: Auto uses case-insensitive name matching; no case-dependent Zone Cut logic remains.

## autopath

- [autopath Plugin notes](../pharos-plugins/src/autopath/README.md)
- RFC 1034 §4.3.2: a query for exactly the first search suffix is passed to the next Plugin; CoreDNS v1.15.0 returns SERVFAIL (#126).

## azure

- [azure Plugin notes](../pharos-plugins/src/azure/README.md)
- The properties are CoreDNS v1.15.0's `client` and `secret` with `RESOURCE_GROUP:ZONE` arguments, not the `client_id`, `client_secret` and `ZONE:RESOURCE_GROUP:HOSTED_ZONE` of issue #190. IMDS is not probed at setup (CoreDNS fails setup with `MSI not available`; Pharos logs the token error on each sync and answers SERVFAIL). Client certificate and username/password authentication are unavailable, as in CoreDNS. One Zone serves a name shared by several hosted zones. A record the Zone cannot hold (bad IP, out-of-range number) fails the whole update instead of panicking, and Private DNS zones get an apex NS from the SOA's MNAME.

## bind

- [bind Plugin notes](../pharos-plugins/src/bind/README.md)
- RFC 5625 §6.2: the default listener uses an unspecified address and can expose a `forward` proxy on every interface; configure `bind` to restrict listener addresses (conf/infra #105).
- RFC 4007 §11.2: Listener bind addresses still resolve IPv6 zone text only through `if_nametoindex`; decimal zone IDs, including `%0`, remain unsupported.

## bufsize

- [bufsize Plugin notes](../pharos-plugins/src/bufsize/README.md)

## cache

- [cache Plugin notes](../pharos-plugins/src/cache/README.md)
- Unlike CoreDNS, each cache shard limits stored wire bytes to 4,096 times its effective entry capacity, including retained last-known-good Responses; entries too large for a shard bypass caching. Metadata and TTL indexes are outside this budget.
- RFC 9520 §3.2: `servfail 0` and sub-second failure TTLs are raised to one second; CoreDNS permits disabling or truncating failure caching below that minimum.
- RFC 9520 §3.2: cached SERVFAIL and REFUSED entries are never prefetched, and suppress prefetch and stale refresh for the same Query until they expire; CoreDNS refreshes them.
- RFC 9520 §§2 and 3.2: a prefetch or stale refresh that ends without a Response, and a stale refresh answered with SERVFAIL or REFUSED, count as resolution failures; for a positive answer the failure is cached no longer than that answer stays usable, unless the refresh ends after that. CoreDNS caches none of these.
- RFC 8767 §4: `serve_stale_policy prefer_positive`, off by default, keeps the positive answer over an authoritative NXDOMAIN refresh, matching CoreDNS.
- RFC 8020 §2: no NXDOMAIN cut, as in CoreDNS; names below a cached NXDOMAIN still reach later Plugins.
- RFC 2308 §8: `disable denial` retains CoreDNS behavior and can leave positive caching enabled.
- RFC 4035 §4.6: Upstream AD is retained for clients requesting AD/DO without a secure-channel policy, matching CoreDNS behavior.
- RFC 2181 §5.2: Cache hits retain each RRset's own minimum TTL rather than CoreDNS's response-wide minimum.
- RFC 5452 §6: Cache hits omit non-OPT Additional records, unlike CoreDNS's Extra retention, to avoid caching unvalidated glue.
- RFC 6672 §§3.2, 3.4.1: Cached DNAME Answers are not synthesized for descendant QNAMEs; those Queries go upstream.
- `test.`, `invalid.`, and RFC 6303 reverse names bypass cache by default; configured file Zones retain precedence. `forward { allow_special }` enables upstream resolution only for test and reverse names; otherwise `forward` returns NXDOMAIN for `.invalid` (RFC 6761 §§6.1, 6.2, 6.4).

## cancel

- [cancel Plugin notes](../pharos-plugins/src/cancel/README.md)

## chaos

- [chaos Plugin notes](../pharos-plugins/src/chaos/README.md)

## clouddns

- [clouddns Plugin notes](../pharos-plugins/src/clouddns/README.md)
- The managed-zone check and first load run at Startup, not at Corefile parse time; a failure still stops the server. A record set that does not parse, or lies outside its zone, is skipped with a warning where CoreDNS silently stops at it. A hosted zone that fails to refresh keeps its last good Zone, and the other hosted zones of the same name still refresh. `external_account` credentials with an `aws`, `executable` or `certificate` source are not supported (#195).

## debug

- [debug Plugin notes](../pharos-plugins/src/debug/README.md)

## dns64

- [dns64 Plugin notes](../pharos-plugins/src/dns64/README.md)

## dnssec

- [dnssec Plugin notes](../pharos-plugins/src/dnssec/README.md)

## dnstap

- [dnstap Plugin notes](../pharos-plugins/src/dnstap/README.md)
- The default `version` is `Pharos-<crate version>`, not `CoreDNS-1.15.0`. Pharos redials a lost collector with exponential backoff, where CoreDNS retries on a fixed 10 second tick, and adds `pharos_dnstap_*` metrics.

## dynupdate

- [dynupdate Plugin notes](../pharos-plugins/src/dynupdate/README.md)
- Seed, stored, and candidate dynamic Zones require apex NS (RFC 2181 §6.1). The server ignores a final-apex-NS deletion (RFC 2136 §3.4.2.4; §2.5.4 defines single-RR deletion syntax).
- Persistent databases use the pharos-kv format, not bbolt: Pharos converts a bbolt file on first use and keeps the original as `<database>.bbolt.bak`; CoreDNS cannot read the converted file (#93).
- An UPDATE that adds a record with RDATA malformed for its type, including empty RDATA where the type needs data, gets FORMERR and changes nothing (RFC 2136 §3.4.1; RFC 3596 §2.2; RFC 4025 §2.3; RFC 8777 §4.2.4). Types Pharos does not decode follow the Zone-file rules for `\#` data (RFC 3597 §5), so unknown types, NULL and APL may be empty. CoreDNS accepts empty RDATA for any type. Deletions are unchanged.
- A database from an earlier version keeps loading and serving empty or short records it stored; remove them with a class ANY RRset deletion. IPSECKEY or AMTRELAY with a wrong gateway or relay length never loaded; startup still fails and now names the record, so recreate the database from a corrected seed. Undefined gateway and relay types now load.
- CDS and CDNSKEY are ordinary data in seed Zones, databases and UPDATE, at any owner name (RFC 7344 §§3.1–3.2; RFC 8078 §4; RFC 9615 §2), where CoreDNS rejects them. Earlier Pharos versions cannot load a database that holds them.
- A parent changes the DS from CDS and CDNSKEY, so an `allow` rule with type `*` does not cover them: a rule must name `CDS` or `CDNSKEY` to add or delete them, for example `allow key.example.org. @ CDS CDNSKEY` next to a `*` rule. Otherwise the UPDATE is REFUSED. Deleting all RRsets at a name needs only `ANY` or `*`, as for any other type, and removes them too; without CDS and CDNSKEY a parent leaves the DS unchanged (RFC 7344 §4.1).
- Before upgrading a persistent NS-less database:
  1. Back up the database.
  2. Run the previous build and UPDATE to add apex NS; if UPDATE is unavailable, AXFR the full Zone, add apex NS to the export, and recreate the database from it.
  3. Verify apex NS, then upgrade. Alternatively, recreate the database from a corrected complete seed.
  Startup fails fast rather than load-with-warning; the error names the database path and repair. Serving an NS-less authoritative Zone violates RFC 2181 §6.1.

## errors

- [errors Plugin notes](../pharos-plugins/src/errors/README.md)

## erratic

- [erratic Plugin notes](../pharos-plugins/src/erratic/README.md)

## etcd

- [etcd Plugin notes](../pharos-plugins/src/etcd/README.md)
- Pharos reads etcd through a bounded view that a watch on the key prefix keeps current; CoreDNS reads etcd on every Query and never watches. A write is visible once its watch event arrives (typically milliseconds), a lease TTL in an answer can be up to five seconds stale, and while the watch is down every Query reads etcd as CoreDNS does. Only the etcd v3 gRPC API is used, never the JSON gateway.
- A failed endpoint is tried last for one second, and the endpoints share the five second call time (CoreDNS `etcdTimeout`), which also covers the lease lookups of one read; an etcd that cannot be read is SERVFAIL.
- An alias keeps its CNAME when the chain finds nothing, with the RCODE of the last target (NXDOMAIN or NODATA with the SOA of the target's zone, or SERVFAIL); a CNAME loop is SERVFAIL; a chain over the length limit is answered in part; a target below its alias is followed (RFC 1034 §4.3.2, RFC 6604 §3, RFC 9520 §2.5). CoreDNS drops the CNAME and answers NODATA for a target in its zones, a loop, a long chain and a lookup it cannot make, answers NOERROR for a failed target elsewhere, and never follows a target below its alias.
- A `*` or `any` label in a Query name matches any label of a key, as in CoreDNS and SkyDNS, against RFC 4592 §2.3 (ADR 0002: SkyDNS clients use wildcard queries).
- The `etcd` Directive is allowed once per Server Block, where CoreDNS accepts several. `unix:` and other non-HTTP etcd endpoints are rejected at setup. A missing endpoint port is 443, as in grpc-go.
- JSON syntax error messages and the handling of invalid UTF-8 in a Service value differ from Go's `encoding/json`; JSON nesting deeper than 128 levels is an error.
- A service whose `host` is not a valid domain name is skipped where CoreDNS fails to pack the Response; loop and duplicate checks compare names ignoring case; a Response that does not fit drops the records that do not fit and sets TC where CoreDNS lets the Server truncate it; the lookup of a target outside the zones fails where Self Lookup is unavailable or nested ten deep.
- `Domain` of a key too short to hold a name is the root where CoreDNS panics.
- Differential scenarios are skipped: they need a real etcd server.
- The warm path allocates nothing in Pharos for A, AAAA, TXT, CNAME, PTR, MX, SRV, SOA, NODATA and NXDOMAIN; a host that is a name (CNAME chain), a wildcard name, a large set of services (over 64, or over 16 for SRV and MX) or a `group` takes an allocating path with the same answers; see the Plugin notes.

## file

- [file Plugin notes](../pharos-plugins/src/file/README.md)
- Unconfigured `test.`, `invalid.`, and RFC 6303 reverse names return authoritative NXDOMAIN; explicit file Zones take precedence (RFC 6761 §§6.1, 6.2, 6.4; RFC 6303 §3).
- Pharos intentionally differs from CoreDNS where RFC-conformant Zone behavior requires it:
  - Zone construction requires apex NS and confines owners to the Zone (RFC 1034 §4.2; RFC 2181 §6.1; for AXFR, see RFC 5936 §3.1). CoreDNS v1.15.0's file parser checks SOA ownership but does not require apex NS.
  - At an apex, conflicting ZONEMD records with the same Scheme/Hash Algorithm are rejected, while identical duplicates are deduplicated (RFC 8976 §2.5); CoreDNS v1.15.0 retains duplicate tree entries.
  - QCLASS=ANY Zone replies can contain selected-class records but clear AA; CoreDNS v1.15.0 keeps file replies authoritative (RFC 1035 §6.2).
  - An apex query for an absent type returns NOERROR/NODATA with the SOA (RFC 2308 §2.2); CoreDNS v1.15.0 returns NXDOMAIN for an SOA/NS-only apex.
  - A CNAME or DNAME chain with no record of the queried type is classified by its Authority section: NODATA with an SOA, a Referral with NS at or above the target (RFC 2308 §2.2). `cache` and `minimal` therefore keep the Authority of such Responses, and `file`/`auto` pass on a Referral returned for an alias target with its glue; CoreDNS v1.15.0 counts any NOERROR Response with Answer records as positive.
  - Master-file loading rejects multiple SOAs, CNAME RRsets with multiple targets, and DNAME descendant data; CoreDNS retains the last SOA and can retain conflicting aliases.
  - Pharos stops an NS-QTYPE CNAME chain after one alias before target referral processing; RFC 1034 §3.6.2 otherwise restarts for QTYPEs other than CNAME.
  - DNAME substitution restarts at its target even for QTYPE=ANY (RFC 6672 §3.2); a target CNAME then answers ANY without another restart (RFC 1034 §§3.4.1, 3.6.2).
  - SOA serial 0 is valid for initial load and refresh (RFC 1982 §7); CoreDNS's file loader uses 0 as its initial no-change sentinel.
  - When an SVCB/HTTPS RRset contains AliasMode and ServiceMode, Zone queries ignore ServiceMode records as RFC 9460 §2.4.1 requires; CoreDNS can return the mixed RRset.
  - Overlong DNAME substitution returns YXDOMAIN with exactly one DNAME and no Self Lookup (RFC 6672 §2.2); the older Pharos path returned SERVFAIL and could recurse through Self Lookup.
  - A chain found by Self Lookup takes the last lookup's RCODE, so YXDOMAIN, NOTIMP and FORMERR are not turned into NOERROR (RFC 6604 §3); an extended RCODE becomes SERVFAIL. REFUSED stays NOERROR: the target is not served here, so the resolver restarts there (RFC 1034 §4.3.2). CoreDNS v1.15.0 keeps only NXDOMAIN and SERVFAIL.
  - A chain that ends in a looked-up NXDOMAIN or NODATA returns the SOA, NSEC, NSEC3 and their RRSIGs of that lookup, and a looked-up wildcard answer keeps its NSEC (RFC 2308 §2.1; RFC 4035 §3.1.3). CoreDNS v1.15.0 returns the SOA of the Zone holding the alias, without proof.
  - A CNAME or DNAME to a name of the same Zone without the queried type returns the SOA and, with DO, that name's NSEC (RFC 2308 §2.2; RFC 4035 §3.1.3.1). CoreDNS v1.15.0 returns the apex NS RRset.
  - Stored NSEC records and their RRSIGs are answered with at most min(SOA TTL, SOA.MINIMUM) (RFC 9077 §3.2). Zone Transfers keep the stored TTL. CoreDNS v1.15.0 answers with the stored TTL.
  - An NSEC is sent as a denial only if its owner and next name cover the denied name (RFC 4035 §3.1.3.5); a broken or minimally covering chain yields a Response without that proof. Names occupied only by glue are skipped. CoreDNS v1.15.0 sends the preceding name's NSEC unchecked.
  - A DS Query at a child Apex goes to the nearest ancestor `file` Zone of the same Server Block that holds a Zone Cut at or above that Apex, for the DS RRset, parent-side NODATA or a Referral (RFC 4035 §3.1.4.1, Erratum 5226). A cut at or above a nearer configured Zone does not count, also while that Zone has failed to load, so the Referral never points back to this server. Without such a cut the child answers NODATA. CoreDNS v1.15.0 always asks the child Zone.

## secondary

- [secondary Plugin notes](../pharos-plugins/src/secondary/README.md)
- AXFR snapshots without apex NS or with out-of-zone owners are rejected before publish (RFC 1034 §4.2; RFC 2181 §6.1; see RFC 5936 §3.1 for AXFR processing); CoreDNS v1.15.0's file Zone insertion does not enforce those boundaries.
- Names below a DNAME owner in a transfer are kept and transferred onwards, but never answered (RFC 5936 §3.5; RFC 6672 §2.4). Only master-file loading refuses them.
- RFC 4007 §11.2: secondary primary matching accepts ASCII-decimal zone IDs, including `%0` and leading-zero spellings, and compares the numeric index to the peer scope ID. This RFC behavior differs from CoreDNS's interface-name-only matching (ADR 0002).

## forward

- [forward Plugin notes](../pharos-plugins/src/forward/README.md)
- `forward { allow_special }` permits upstream resolution for `.test` and RFC 6303 reverse names. `forward` returns NXDOMAIN for `.invalid`; an earlier explicit file Zone retains precedence (RFC 6761 §§6.1, 6.2, 6.4).
- `forward` supports `tls://`, `quic://` and `https://` Upstreams with `tls`, `tls_servername` and (for `https://`) `doh_method`; `grpc://` and `unix://` Upstreams fail setup. A non-2xx HTTP status from a DoH Upstream fails the exchange (RFC 8484 §4.2.1); CoreDNS accepts it. An `https://HOST/path` Upstream fails setup, as in CoreDNS: the request path is always `/dns-query` (issue #180). An `https://IP%NAME` zone sets the TLS server name; CoreDNS ignores it for HTTPS. Building a DoH request allocates in hyper, so the warm DoH path is not allocation-free. AD is also cleared on Responses from `tls://`, `quic://` and `https://` Upstreams (RFC 4035 §4.6, issue #110); CoreDNS preserves it. TLS server names are lowercased, so `tls://IP%Name` and `tls://IP%name` are one Upstream, likewise `quic://` and `https://`. A `quic://` Upstream uses one QUIC connection, so `max_idle_conns` does not apply to it (see the forward Plugin notes).
- A `resolver` lookup whose TCP Response is still marked TC fails instead of using the partial addresses (RFC 2181 §9).
- A Response to an unsigned forwarded Query that carries both a TSIG and AD reaches the client without either (RFC 4035 §4.6, RFC 8945 §5.3.1); CoreDNS relays both.
- A signed (TSIG or SIG(0)) Query that carries edns-tcp-keepalive is never forwarded over UDP: it goes over TCP, byte-identical (RFC 7828 §3.2.1, RFC 8945 §5.5, RFC 2931 §3.1). CoreDNS does not change its transport.
- `forward` does not send a Query to a `quic://` Upstream that cannot carry it: a SIG(0) Query (RFC 9250 §4.2.1, RFC 2931 §3.1) or a TSIG-signed Query with edns-tcp-keepalive (RFC 9250 §5.5.2, RFC 8945 §5.5). Each other Upstream of the block gets it once, and NOTIMP answers it when none can carry it. AXFR and IXFR are not moved to another Upstream: they stay NOTIMP when the picked one is `quic://`. CoreDNS sends a signed Query over DoQ anyway.
- `forward` and `grpc` treat a Response with another OPCODE as a mismatch (RFC 1035 §4.1.1); CoreDNS does not compare it.
- `forward` removes the client's COOKIE option from unsigned Queries (RFC 7873 §4.1, RFC 6891 §6.2.6); CoreDNS forwards it. Signed (TSIG or SIG(0)) Queries keep it.
- **Partial**: Without the optional `local` Plugin, cache/forward may send `localhost.` queries upstream rather than synthesize loopback/negative answers (RFC 6761 §6.3).

## header

- [header Plugin notes](../pharos-plugins/src/header/README.md)

## grpc

- [grpc Plugin notes](../pharos-plugins/src/grpc/README.md)
- `grpc` TOs follow CoreDNS `HostPortOrFile`, including schemes and file nameservers that only fail at the first Query. A service-name port such as `:domain` fails the call, where grpc-go dials it. AD is cleared on replies (RFC 4035 §4.6), CoreDNS preserves it; a signed reply to a signed Query is left unchanged, and a TSIG goes with the AD bit on a reply to an unsigned Query (RFC 8945 §§5.3.1, 5.5).
- `grpc` handles EDNS Client Subnet where CoreDNS passes it through: unsigned Queries are sent with SCOPE PREFIX-LENGTH 0 and without edns-tcp-keepalive or the client's COOKIE (RFC 7873 §4.1), REFUSED ECS Queries are retried without ECS, and replies with mismatched ECS are discarded (RFC 7871 §§6, 7.3, 11.2). An IPv6 zone is not sent in `:authority` (RFC 9844 §6).

## grpc_server

- [grpc_server Plugin notes](../pharos-plugins/src/grpc_server/README.md)

## health

- [health Plugin notes](../pharos-plugins/src/health/README.md)
- Operational HTTP endpoints allow GET and HEAD only; recognized other methods return 405 and unknown methods return 501. This changes `/health` from CoreDNS's normal response for every method.

## hosts

- [hosts Plugin notes](../pharos-plugins/src/hosts/README.md)
- RFC 4592 §§2.2.1, 3.3: `hosts` replaces only the leftmost QNAME label for wildcard lookup and does not search closest-encloser ancestors, matching CoreDNS v1.15.0 (ADR 0002).
- RFC 1035 §6.2 / RFC 2308 §2: `hosts` answers positive QCLASS=ANY hits with selected IN data and AA clear; missing/negative names pass through instead of asserting denial from IN-only data. A terminal miss maps to SERVFAIL ([Listener mapping](../pharos-server/src/server.rs#L583)), matching CoreDNS v1.15.0's unmapped-host response; CoreDNS leaves AA set on positive answers.

## k8s_external

- [k8s_external Plugin notes](../pharos-plugins/src/k8s_external/README.md)

## kubernetes

- [kubernetes Plugin notes](../pharos-plugins/src/kubernetes/README.md)

## loadbalance

- [loadbalance Plugin notes](../pharos-plugins/src/loadbalance/README.md)

## local

- [local Plugin notes](../pharos-plugins/src/local/README.md)
- RFC 1035 §6.2 / RFC 2308 §2: `local` answers positive QCLASS=ANY hits with selected IN data and AA clear; negative/NODATA cases pass through rather than asserting a denial from IN-only data. A terminal pass-through maps to SERVFAIL ([Listener mapping](../pharos-server/src/server.rs#L583)); this matches CoreDNS for names outside intercepted zones. For recognized `localhost.` NODATA, CoreDNS returns a synthetic SOA instead.
- Pharos serves the complete RFC 6303 empty-zone catalogue by default and allows per-zone `disable`; reverse Queries reach later `hosts`, `kubernetes`, `auto`, and `secondary` owners before local empty-zone answers. See [`MIGRATION.md`](../../MIGRATION.md).

## log

- [log Plugin notes](../pharos-plugins/src/log/README.md)

## geoip

- [geoip Plugin notes](../pharos-plugins/src/geoip/README.md)

## metadata

- [metadata Plugin notes](../pharos-plugins/src/metadata/README.md)

## loop

- [loop Plugin notes](../pharos-plugins/src/loop/README.md)

## minimal

- [minimal Plugin notes](../pharos-plugins/src/minimal/README.md)

## multisocket

- [multisocket Plugin notes](../pharos-plugins/src/multisocket/README.md)

## nomad

- [nomad Plugin notes](../pharos-plugins/src/nomad/README.md)
- The syntax is CoreDNS v1.15.0's: one optional `ZONE`, `address`, `filter`, `token` and `ttl`. The issue text (`nomad [ZONES...]`, `fallthrough`) is not v1.15.0; `fallthrough` fails setup as an unknown property, and a Query outside the zone goes to the next Plugin.
- With several `address` URLs, a Query fails over to the next one on an error instead of probing `/v1/agent/self` first, and Ready comes from a background probe every 5 seconds instead of a probe per `/ready` request. Every Nomad request ends after 5 seconds and replies over 8 MiB are refused; the Go client has no overall timeout.
- A failed lookup is one SERVFAIL Response; CoreDNS writes an empty authoritative NOERROR and then a second SERVFAIL packet. The error of the NXDOMAIN-with-SOA-in-Answer path is not passed to `errors`.
- A service without an address of the family asked is NODATA with the zone SOA in Authority, where CoreDNS sends none (RFC 2308 §3).
- Repeated `nomad` Directives in a Server Block each serve their own zone, chained in order; CoreDNS v1.15.0 reads only the first.
- `pharos_nomad_*_requests_total` keeps at most 64 distinct `namespace` values per `server` and counts the rest under `_other`; the label comes from the Query name, and CoreDNS does not bound it.
- `NOMAD_SKIP_VERIFY` and `NOMAD_CAPATH` fail setup. Differential scenarios are skipped: the harness has no shared fake Nomad API.

## nsid

- [nsid Plugin notes](../pharos-plugins/src/nsid/README.md)

## on

- [on Plugin notes](../pharos-plugins/src/on/README.md)
- `on` accepts the events of coredns/caddy v1.1.4's `onevent` (`startup`, `shutdown`, `certrenew`). Commands run directly, never through a shell, and never block Query serving or Reload; a blocking `shutdown` command is killed after five seconds, and a blocking `startup` command still running when its instance stops (Reload or exit) is killed; `&` commands are never stopped. `certrenew` never fires, as in CoreDNS.

## pprof

- [pprof Plugin notes](../pharos-plugins/src/pprof/README.md)
- Endpoints: `/debug/pprof/` (index), `profile`, `cmdline` and `symbol` are served; `/debug/pprof` redirects with 302. Go-only profiles (`allocs`, `block`, `goroutine`, `heap`, `mutex`, `threadcreate`) and `trace` return 404, because Rust has no equivalent runtime data.
- `profile` is a 100 Hz CPU profile in uncompressed pprof protobuf (Go emits gzip) and one profile runs at a time. `seconds` is percent-decoded and defaults to 30 when absent, as in Go; where Go silently uses 30 for an unparsable or non-positive value, Pharos answers 400 `invalid seconds`, and it caps `seconds` at 300 (400 `profile duration too long`), which Go does not. The Listener keeps connections for up to 330 s instead of 5 s so such profiles complete; shutdown and reload still drain for 5 s and cut a longer profile. `symbol` answers GET with `num_symbols: 0` and does not symbolise POSTed addresses.
- `block [RATE]` is parsed like CoreDNS but ignored (no Rust block profiler); `mutex` is not a property in CoreDNS v1.15.0 and is rejected as unknown.
- Operational HTTP endpoints allow GET and HEAD only; recognized other methods return 405 and unknown methods return 501. CoreDNS serves the pprof handlers for every method.


## prometheus

- [prometheus Plugin notes](../pharos-plugins/src/prometheus/README.md)
- `/metrics` returns 405, not its previous 404, for recognized methods other than GET and HEAD; HEAD now shares GET status and headers.

## quic

- [quic Plugin notes](../pharos-plugins/src/quic/README.md)
- A DoQ Query cancelled with STOP_SENDING keeps its worker until the Plugin Chain ends (RFC 9250 §4.3.1, SHOULD NOT continue); CoreDNS stops it. Pharos's QUIC library can only report STOP_SENDING through a heap allocation per Query. A closed connection does stop its Queries.

## ready

- [ready Plugin notes](../pharos-plugins/src/ready/README.md)
- `/ready` returns 405, not its previous 404, for recognized methods other than GET and HEAD; HEAD now shares GET status and headers.
- A 503 `/ready` body prefixes the reported state with `Service temporarily unavailable:`; readiness probes should key on the status.

## reload

- [reload Plugin notes](../pharos-plugins/src/reload/README.md)

## rewrite

- [rewrite Plugin notes](../pharos-plugins/src/rewrite/README.md)

## route53

- [route53 Plugin notes](../pharos-plugins/src/route53/README.md)
- RFC 1034 §4.2 / RFC 1035 §6.1: `route53` serves each hosted zone through the `file` Zone engine, so a hosted zone without an apex SOA and NS RRset fails setup (CoreDNS answers SERVFAIL), and record sets outside the ZONE are dropped with a warning (CoreDNS inserts but never serves them).
- Alias record sets are skipped, as in CoreDNS v1.15.0, which reads only `ResourceRecords`.
- RFC 1034 §3.6: non-IN QCLASS Queries pass to the next Plugin; CoreDNS does not gate QCLASS before its file lookup.

## siit

- [siit Plugin notes](../pharos-plugins/src/siit/README.md)

## sign

- [sign Plugin notes](../pharos-plugins/src/sign/README.md)
- The signer rejects source Zones without apex NS or with out-of-zone owners, following the shared Zone invariant (RFC 2181 §6.1; RFC 1034 §4.2).

## tsig

- [tsig Plugin notes](../pharos-plugins/src/tsig/README.md)

## transfer

- [transfer Plugin notes](../pharos-plugins/src/transfer/README.md)
- Over `tls://` an AXFR or IXFR Query is answered only on a TLS 1.3 connection with ALPN `dot` (RFC 9103 §§7.1–7.2). On any other connection the Listener answers REFUSED before Plugin dispatch, with EDE 21 (Not Supported) when the Query has OPT (RFC 9103 §7.8). This applies to every Plugin, `forward` included, and to Zones Pharos does not serve. The refusal is not signed with TSIG ([#271](https://github.com/itsmeyaw/pharos-dns/issues/271)), and the `log` Plugin does not see it. CoreDNS v1.15.0 passes these Queries to its Plugins on any TLS connection. A Secondary Server that sends no ALPN or uses TLS 1.2 no longer transfers: configure ALPN `dot` and TLS 1.3 on it, or transfer over `dns://` with TSIG. No option restores the old behaviour. Other Queries on such a connection are answered as before.
- `to` accepts CIDR prefixes as a Pharos extension for incoming AXFR/IXFR ACLs. CIDR entries are not NOTIFY recipients: setup logs one WARN per entry and NOTIFY skips it, succeeding when every IP address succeeds (an error only when no IP address is configured). Use explicit IP addresses for NOTIFY.
- **Partial** — RFC 1996 §2.1: The transfer Plugin has no implicit NOTIFY Set. `to` is required, and outgoing NOTIFY targets only explicit IP destinations; `Transfer::notify` receives the Zone name, not its apex NS RRset or SOA MNAME. CIDR `to` entries remain incoming AXFR/IXFR ACLs and are skipped for NOTIFY; configure explicit IPs.
- A Zone Transfer is served only for OPCODE QUERY. An AXFR Query with a nonzero RCODE, or with Answer or Authority records, gets FORMERR; CoreDNS v1.15.0's `transfer` looks at neither and transfers the Zone (RFC 5936 §§2.1.1, 2.1.3, 2.1.4).
- A transfer Query with OPT gets an option-free OPT in every Response Message, before any TSIG; CoreDNS v1.15.0 also copies registered Query options into it (RFC 9103 §6.3.4; RFC 6891 §6.1.1).
- A transfer that fails while streaming ends with one SERVFAIL Message carrying the Question, signed when the Query was, and the TCP connection stays open (RFC 5936 §2.2).
- An AXFR or IXFR Query matching no Server Block gets NOTAUTH; CoreDNS v1.15.0 answers REFUSED (RFC 5936 §2.2.1). Other Queries still get REFUSED.
- IXFR requires the Authority SOA owner and class to match the Question; mismatches return SERVFAIL. This is stricter than CoreDNS's parser (RFC 1995 §3); RFC 1995 defines no RCODE for it, so SERVFAIL is a Pharos choice.
- A TCP IXFR answered with only the current SOA clears AA, as CoreDNS does (#75); RFC 5936 §2.2.1 sets AA on AXFR Responses and RFC 1995 §2 is silent.
- IXFR treats a client serial of 0 as an ordinary serial (RFC 1982 §7): the current SOA alone is returned when the Zone serial is 0 or 0 is ahead in RFC 1982 order. CoreDNS treats 0 as unknown and sends the full Zone.
- IXFR serial ordering uses RFC 1982 §3.2, including wraparound. An equal or newer client serial gets one current SOA; CoreDNS's generic and Kubernetes transfer paths check equality only (RFC 1995 §2).

## root

- [root Plugin notes](../pharos-plugins/src/root/README.md)

## shed

- [shed Plugin notes](../pharos-plugins/src/shed/README.md)

## proxyproto

- [proxyproto Plugin notes](../pharos-plugins/src/proxyproto/README.md)
- PROXY headers apply to the `dns://`, `tls://`, `https://`, `grpc://`, `quic://` and `https3://` Listeners. TCP Transports read the header before the TLS handshake; the QUIC Transports strip it from datagrams before QUIC reads them, and a Spectrum style header-only first datagram needs `udp_session_tracking`.
- The differential suite compares PROXY headers on `dns://`, `tls://`, `https://` and `grpc://`; it does not send them ahead of a QUIC handshake, so `quic://` and `https3://` PROXY handling is not compared with CoreDNS.

## timeouts

- [timeouts Plugin notes](../pharos-plugins/src/timeouts/README.md)

## https

- [https Plugin notes](../pharos-plugins/src/https/README.md)

## https3

- [https3 Plugin notes](../pharos-plugins/src/https3/README.md)

## tls

- [tls Plugin notes](../pharos-plugins/src/tls/README.md)
- RFC 8555: `tls { acme ... }` implements DNS-01 only with Pharos's own minimal client and storage layout (not certmagic's); ARI, EAB, OCSP stapling and other challenge types are not implemented, and a name has no certificate until the first issuance completes ([`plugin/tls/acme.go`](https://github.com/coredns/coredns/blob/v1.15.0/plugin/tls/acme.go)).
- The differential suite does not compare `tls { acme }`, which needs a live ACME CA, and sends no client certificate, so `client_auth` is compared only for handshake refusal and `nocert`.
- `tls://` Listeners select ALPN `dot` (RFC 9103 §7.1); CoreDNS selects none. Clients that send no ALPN are served as before. ALPN on `https://`, `grpc://`, `https3://` and `quic://` is unchanged.
- A `tls://` client that offers ALPN values without `dot`, such as only `h2`, now fails the handshake with `no_application_protocol`: RFC 7301 §3.2 says the server SHALL send it. CoreDNS v1.15.0 completes the handshake.

## template

- [template Plugin notes](../pharos-plugins/src/template/README.md)
- RFC 1034 §§3.4.1, 3.6.2: template CNAME targets restart for every QTYPE except CNAME and ANY; CoreDNS v1.15.0 restarts only A/AAAA ([`plugin/template/template.go`](https://github.com/coredns/coredns/blob/v1.15.0/plugin/template/template.go)).
- RFC 2308 §3: an authoritative NXDOMAIN template SOA is placed in Authority even if configured as Answer; CoreDNS v1.15.0 keeps the configured section ([`plugin/template/template.go`](https://github.com/coredns/coredns/blob/v1.15.0/plugin/template/template.go)).
- RFC 2308 §§2.2, 3: Pharos moves a configured NODATA SOA from Answer to Authority; CoreDNS v1.15.0 preserves the configured section ([`plugin/template/template.go`](https://github.com/coredns/coredns/blob/v1.15.0/plugin/template/template.go)). Positive QTYPE=SOA answers stay in Answer.
- RFC 2308 §3: Pharos limits the TTL of a negative template SOA to min(TTL, MINIMUM); CoreDNS v1.15.0 keeps the configured TTL.
- RFC 1035 §6.2: QCLASS=ANY template replies can contain selected-class records but clear AA; CoreDNS v1.15.0 marks template replies authoritative.

## view

- [view Plugin notes](../pharos-plugins/src/view/README.md)

## trace

- [trace Plugin notes](../pharos-plugins/src/trace/README.md)

## whoami

- [whoami Plugin notes](../pharos-plugins/src/whoami/README.md)
- RFC 2782 §2: Pharos emits `_whoami._udp.Name` / `_whoami._tcp.Name` SRV owners; CoreDNS emits `_udp.Name` / `_tcp.Name`. Pharos keeps the required `_Service._Proto.Name` format rather than matching CoreDNS.

## Expressions and templates

- The shared [expression engine](../pharos-plugins/src/expression/README.md) supports only the documented subset; unsupported expressions fail compilation. Expressions are limited to 1,024 tokens and 16 parse/evaluation levels.
- The shared [template engine](../pharos-plugins/src/gotemplate/README.md) supports only the documented subset. Templates are limited to eight combined action/parenthesis levels and 64 live argument values. All `range` iterations share a 65,535-iteration budget per render, exceeding which returns a render error, unlike CoreDNS; some invalid fields or function arguments fail at render time. Default rendering serializes concurrent renders of the same template; caller-owned scratch permits parallel rendering.

## General

- Deviation policy: ADR 0003 governs Corefile key/import semantics (CoreDNS behavior wins); ADR 0002 governs RFC behavior (RFCs win unless deployment reliance is evidenced).
- CoreDNS v1.15.0 uses miekg/dns v1.1.73, whose `IsDomainName` accepts four 63-octet labels with `off == 256`; `off` excludes root, so wire name is 257 octets (`defaults.go`). Pharos rejects it under RFC 1035 §2.3.4 per ADR 0002; no DNS Message can carry it.
- CoreDNS v1.15.0's `plugin.SplitHostPort` caps server-block key presentation at 255 bytes before DNS wire-length validation (`plugin/normalize.go`, `core/dnsserver/register.go`). Pharos preserves this under ADR 0003 (CoreDNS wins), so some RFC 1035 §2.3.4-valid escaped names with longer presentation remain rejected.
- CoreDNS v1.15.0 normalizes server-block names with Go 1.26.0 `strings.ToLower` and rejects IPv6 CIDRs beginning with `:` or `0` followed by `:` (`plugin/normalize.go`). Pharos preserves those Corefile behaviors under ADR 0003 (CoreDNS wins), despite RFC 4343 §3 and RFC 4291 §2.3. Pharos writes non-ASCII UTF-8 octets in normalized key text as RFC 4343 `\DDD` escapes so the ASCII DNS presentation parser can consume them; wire labels remain the same octets.
- CoreDNS v1.15.0's caddy v1.1.4 import parser rejects patterns with multiple `*` or `?` wildcards and all bracket expressions (`caddyfile/parse.go`); Pharos preserves those limits under ADR 0003 (CoreDNS wins).
- Only `root`, `cancel`, `timeouts`, `debug`, `shed`, `acl`, `any`, `auto`, `autopath`, `azure`, `bind`, `bufsize`, `cache`, `chaos`, `clouddns`, `dns64`, `dnssec`, `dnstap`, `errors`, `erratic`, `etcd`, `file`, `forward`, `geoip`, `header`, `health`, `hosts`, `https`, `https3`, `k8s_external`, `kubernetes`, `loadbalance`, `local`, `log`, `loop`, `metadata`, `minimal`, `multisocket`, `nomad`, `nsid`, `on`, `pprof`, `prometheus`, `proxyproto`, `quic`, `ready`, `reload`, `rewrite`, `route53`, `secondary`, `siit`, `sign`, `template`, `tls`, `trace`, `transfer`, `tsig`, `view` and `whoami` are implemented. Other built-in Directives are disabled by default; explicitly enabling their Cargo features makes setup fail with a not-implemented error rather than accepting their configuration.
- CoreDNS v1.15.0 (coredns/caddy v1.1.4) re-scans a token after each `{$VAR}` / `{%VAR%}` replacement, so a value that contains its own reference loops forever. Pharos reports an error instead, and also stops after 10,000 replacements or 16 MiB of expanded text.
- A first Zone record with an omitted owner is rejected: miekg/dns accepts it with an empty owner, which cannot be encoded as a valid DNS name without inventing one.
- Zone records whose parsed data cannot be encoded on the wire are rejected. miekg/dns can accept such records during parsing, including invalid base64, duplicate SVCB keys and RDATA over 65,535 octets, but then fails to pack them.
- LOC altitude rounding follows the default Go architecture behavior; an x86-64 Go binary built with `GOAMD64=v3` may fuse floating-point operations and differ at rounding boundaries.

## CLI

- Pharos uses POSIX-style flags rather than CoreDNS's single-dash long flags; legacy spellings report their replacements.
- RFC 6761 §§6.3–6.5: localhost RDATA is fixed to loopback and cannot be overridden; `.invalid` names default to NXDOMAIN, but explicit file Zones remain available as a compatibility exception; example names remain reserved for documentation.
- The Corefile lookup also checks `/etc/pharos/pharos.conf` before `./Corefile`.
- Version and startup banners identify Pharos and include Rust rather than Go build information.
- `--log-format json` switches log lines to JSON; the startup banner stays text.
- SIGUSR2 upgrades are not yet implemented.
- After SIGINT's Shutdown hooks, Pharos drains Listeners before exiting; Caddy exits without calling `Stop()` on SIGINT.
- Exit codes, compared with CoreDNS v1.15.0's `coremain/run.go` and coredns/caddy v1.1.4's `sigtrap.go`, `sigtrap_posix.go` and `caddy.go`: 0 for help, version, Plugin listing, SIGQUIT, or successful shutdown; 1 for configuration, startup, or log-format error; 2 for invalid flag or second SIGINT during shutdown; 3 for Listener stop failure on SIGTERM (Caddy's `Stop()` currently always returns nil); 4 for Shutdown hook failure.

## Logging

- Pharos writes UTC RFC3339 timestamps, unbracketed levels and Plugin names to stdout; CoreDNS uses the Go logger's date and time and bracketed levels such as `[INFO] plugin/x:`.
- Pharos also supports JSON lines selected at startup.

## Metrics

- Pharos exports the six core process metrics on Linux when their `/proc` data is available.
- On macOS it exports the open-file count; other process metrics are omitted.
- CoreDNS's Prometheus Go client also collects process metrics on macOS.
- Pharos does not export Go runtime metrics.
- The build information label `goversion` is named `rustc` in Pharos.
- The current Listener reports the encoded Query size; CoreDNS's metrics Plugin reports the decoded Message length.
- Malformed Messages that cannot be parsed are not counted.
- View metrics use the last matching nonempty View name. A DS Query at a cut evaluates only the exact child-apex block and records once under the selected authoritative Zone.
- A wildcard Listener is labelled as an unbound address even when explicitly bound to an unspecified IP.
- Plugin attribution identifies the Plugin that returned the Response; CoreDNS's nested writers can attribute the outer Plugin instead.
- Pharos counts dropped Queries only on a Listener with at least one `prometheus` Server Block; CoreDNS's server-level error reporting counts them unconditionally.
- Concurrent scrapes can observe histogram buckets and sums at slightly different instants, unlike the Go client's synchronized histogram snapshot.

## Server

- RFC 9293 §3.7.4: DNS-over-TCP server and proxy upstream connections disable Nagle (`TCP_NODELAY`) to send responses promptly and protect tail latency; this intentionally omits the RFC's SHOULD to implement Nagle. The latency rationale has not yet been benchmarked.
- `/health` and `/ready` 200 responses carry SHA-256 strong ETags; `/metrics` omits ETag on ordinary scrapes and computes one for conditional requests as a performance exception to RFC 9110 §8.8.3.1. 304/412 retain the selected validator. Byte ranges are ignored as RFC 9110 §14.2 permits. Cleartext HTTP rejects absolute-form HTTPS targets with 421, and the listener caps HTTP/1 request buffering at 16 KiB.
- Each UDP worker handles up to 256 waiting Queries concurrently and retains one
  active or spare slot plus at most 16 completed slots for reuse. Each plain slot reserves 65,535
  bytes each for its Query and Response, plus coroutine storage; shed Responses
  use the shared stack. Forwarded Responses may exceed the client's UDP limit.
  At capacity one ordinary Query waits; further ordinary datagrams are dropped,
  with a shed counter only for shed-eligible Queries when the stack is full.
  Forwarding-loop probes remain serviceable.
  Linux may have already received a batch of up to 16 datagrams. Ready Queries
  remain inline; Listener shutdown cancels in-flight Queries.
- View-aware routing and metrics perform per-Query dispatch checks and initialize Metadata before routing even when no View is configured; no View filters run in that case.
- The Rust `Server` API stores its Router in an `Arc`; callers adding blocks after construction must obtain unique access with `Arc::get_mut`.
- The Rust Plugin API's `Context` has separate Query and Metadata lifetimes to support allocation-free internal Query rewrites.
- Without `multisocket`, Pharos uses the CPU-quota-aware worker count for UDP; CoreDNS uses one socket.
- RFC 2181 §4.1: a wildcard UDP Listener replies from the address each Query was sent to on Linux and macOS. A broadcast or multicast destination, or a link-local IPv6 destination queried from a non-link-local address, gets its reply from an address the kernel chooses. On other platforms the kernel chooses every reply's source address. If the kernel refuses `IP_PKTINFO` or `IPV6_RECVPKTINFO`, the Listener starts, logs one warning and the kernel chooses the source.
- CoreDNS v1.15.0 uses miekg/dns v1.1.73.
- TSIG accepts RFC 8945-permitted truncated MACs and enforces their minimum length and optional local policy; miekg/dns v1.1.73's default provider compares only full-length MACs.
- TSIG rejects misplaced, duplicate, non-ANY, nonzero-TTL, or malformed TSIG records and compressed algorithm names; miekg/dns does not enforce all of these checks.
- TSIG maps an unsupported algorithm on a known key to BADSIG, as CoreDNS does, rather than RFC 8945's BADKEY. Each `TsigKey` is pinned to one supported algorithm; CoreDNS accepts any supported algorithm for a configured secret.
- In-zone TSIG requests with unknown keys return BADKEY, matching CoreDNS and RFC 8945 §5.2.1. Out-of-zone TSIG Messages pass unchanged to Next for forwarding (RFC 8945 §5.5). Pharos returns FORMERR for malformed final Additional TSIGs and TSIGs in Answer/Authority, even out-of-zone; CoreDNS checks the zone first for these cases. Nonfinal Additional TSIGs return FORMERR in both.
- Stream verification includes unsigned intermediate Messages in the running MAC and requires signed first and last Messages, following RFC 8945; miekg/dns does not accumulate unsigned intermediates.
- Subsequent stream TSIGs with an Error or Other Data are rejected because those fields are not authenticated by the stream MAC; miekg/dns does not reject them.
- Stream signatures reject decreasing Time Signed values; miekg/dns does not track previous times. The stream API also permits callers to feed unsigned intermediate Messages for legacy interoperability, although RFC 8945 requires senders to sign every Response.
- TSIG uses the supplied zero Time Signed or Fudge literally; miekg/dns substitutes the current time or 300 seconds. Signed NOTAUTH Responses can be verified by Pharos, whereas miekg/dns rejects NOTAUTH before checking the MAC.
- BADTIME Responses retain the Query's Fudge as RFC 8945 requires; CoreDNS's TSIG Plugin defaults it to 300 seconds.
- TSIG error Responses retain the Query TSIG's Original ID; CoreDNS's TSIG Plugin uses the Response header ID.
- TSIG key-file parsing takes UTF-8 input, reads lines beyond Go's 64 KiB scanner limit, and uses Rust Unicode lowercasing, which can differ from Go for names such as a word-final capital sigma. CoreDNS can silently stop reading an overlong key-file line.
- TSIG accepts secrets shorter than HMAC output lengths for CoreDNS compatibility; setup logs INFO for decoded secrets shorter than 64 octets (RFC 8945 §8).
- TSIG Response signing and verification require a valid-length Query MAC. The RFC 8945 exception for a signed Response to an unsigned TKEY Query is not supported by this API; miekg/dns allows generating a Response without a Query MAC.
- Pharos rejects compression pointers that do not point backwards, while miekg/dns follows them until its hop limit.
- Pharos also rejects targets whose encoding overlaps the pointer; miekg/dns accepts them.
- Pharos permits up to 255 pointer hops per name and 8192 aggregate pointer hops across Message QNAME/owner-name parsing; this bounds repeated pointer traversal. miekg/dns v1.1.73 permits 126 per name (RFC 1035 §4.1.4; conf/server #101).
- Pharos rejects decimal name escapes above 255 instead of wrapping them to an octet as miekg/dns v1.1.73 does in `defaults.go`; RFC 1035 §5.1 governs per ADR 0002.
- SIG(0) and TSIG must be the final Additional RR; OPT may precede them (RFCs 6891 §6.1.1, 2931 §3.1, 8945 §§5.1–5.2).
- The protocol parser rejects duplicate OPT records, OPT records outside Additional, and non-root OPT owners as invalid Messages intended for FORMERR. A second or malformed OPT is FORMERR on NOTIFY too (RFC 6891 §§6.1.1, 7); other malformed NOTIFY Additional data is still ignored (RFC 1996 §3.9).
- An unsupported EDNS version gets BADVERS before any other check, including an unimplemented opcode, QDCOUNT above one, a refused class and TKEY (RFC 6891 §6.1.3); CoreDNS v1.15.0 answers NOTIMP or FORMERR for the first two without looking at the version.
- An Upstream's `edns-tcp-keepalive` option is removed from the Response, and Pharos sends none of its own; CoreDNS relays it (RFC 7828 §3.3.2).
- A Query with a non-zero ECS SCOPE PREFIX-LENGTH is answered, and its option is echoed with scope 0. CoreDNS echoes the received scope; BIND returns FORMERR. RFC 7871 §6 says only that the field "MUST be set to 0" in Queries.
- A Response over the UDP limit loses its EDE EXTRA-TEXT first, then the EDE option (with TC set), before any record (RFC 8914 §3); CoreDNS truncates records and keeps EDE.
- A TSIG- or SIG(0)-signed Response relayed to a signed Query (or to a TKEY Query) is passed on unchanged, so its OPT, keepalive and ECS are the Upstream's. Over the UDP limit it becomes a truncated Response of the Question and OPT, without a TSIG, so the client retries over TCP (RFC 8945 §§5.3, 5.5).
- DSO session Primary TLVs are unsupported; the Listener suppresses ID-zero DSO requests without inspecting their Primary TLV (RFC 8490 §5.4.1).
- The DNS Listener silently drops datagrams or TCP messages shorter than the 12-octet DNS header: no Message ID is guaranteed, and a reply to a one-byte datagram would amplify 12x. RFC 5625 §6.3 allows dropping intrinsically malformed packets (MAY) though it prefers a synthesized error (SHOULD); CoreDNS/miekg/dns likewise drops headers it cannot unpack. Messages with a complete header and malformed body receive FORMERR.
- TKEY QTYPE Queries reach the Plugin Chain only in a Server Block with `forward` or `grpc`, and only an Upstream's Response is returned (RFC 5625 §4.3); TKEY Responses are never cached. Elsewhere, including names those Plugins do not serve, the answer is NOTIMP, because Pharos has no TKEY service (RFC 2930 §3).
- If UPDATE is disabled, the Listener returns NOTIMP before validating UPDATE section framing; accepted malformed UPDATEs return FORMERR (RFC 2136 §3, §3.1.1).
- The DNS Listener ignores the reserved header Z bit on receipt, as RFC 6895 §2.1 recommends, and clears it in generated Responses (conf/server #101).
- Zero-question QUERY Messages route to the root Server Block when configured; CoreDNS's standard query path also permits QDCOUNT=0 (RFC 9619 §4; conf/server #101).
- For DS at a configured zone cut, Pharos uses the nearest non-root parent Server Block; CoreDNS v1.15.0 uses the topmost one. With none, both route to the child block, even when a root Server Block exists. A child authority there returns authoritative NODATA. RFC 4035 §3.1.4.1 (Erratum 5226) requires that of a server with no authority above the child and no recursion. Pharos keeps CoreDNS's choice when the child or root block forwards. RFC 4035 sets no MUST for a server that offers recursion; its normal processing names the DS RRset or an error response, not child NODATA. The router cannot tell a forwarding root from an authoritative one (conf/server #101, #223).
- Response OPT advertises Pharos's 4096-octet responder capacity, as RFC 6891 §§6.2.3–6.2.4 and RFC 3226 §3 recommend. The UDP send limit remains the normalized request size capped at 4096 (512 when OPT is absent). CoreDNS `bufsize` echoes its reduced size in the response OPT; Pharos keeps server capacity in the OPT instead (conf/server #101).
- AD is preserved on local Responses, but cleared by default on unsigned forwarded Responses from plain UDP/TCP, TLS, QUIC and HTTPS Upstreams (RFC 4035 §4.6). This differs from CoreDNS, which preserves upstream AD; the trust-policy decision is tracked in [issue #110](https://github.com/itsmeyaw/pharos-dns/issues/110). Signed (TSIG or SIG(0)) Responses to a signed Query are left unchanged by `forward` to preserve their signature. The Listener also clears AD when it re-signs a forwarded Response without upstream transaction security (RFC 8945 §5.5); `forward` has no upstream TSIG mode.
- Message-level RRSIG inception and expiration validation uses RFC 4034 §3.1.5 serial arithmetic from RFC 1982 §3.2; logging and offline signer refresh comparisons remain open (conf/server #101).
- DNS RCODE 16 displays as BADVERS (RFC 6895 §2.3; RFC 6891 §9); miekg `RcodeToString` displays BADSIG. Template `rcode` accepts BADSIG and rejects BADVERS, matching miekg's input names. Metrics use BADVERS; TSIG Error 16 is BADSIG (RFC 8945 §3; conf/server #101).
- CoreDNS returns FORMERR on option unpacking errors; HTTP and QUIC report transport errors. Pharos `https://` answers every Query that fails to parse or is rejected by the accept policy with HTTP 400 (see the https Plugin notes).
- Pharos returns a header-only FORMERR for malformed Messages, whereas CoreDNS may retain a partially decoded Question.
- For a header-only Message claiming one Question, Pharos returns FORMERR; CoreDNS returns SERVFAIL.
- For pass-through Responses, Pharos truncates the encoded Message without recompression; CoreDNS may fit more records by recompressing first.
- If an OPT precedes other Additional records and its options change, Pharos drops the following records rather than shifting their compression pointers; Listener size truncation does not set TC solely for optional Additional omission (RFC 2181 §9). The `nsid` plugin instead drops records after OPT and sets TC.
- When the size limit cuts an Answer or Authority RRset, the Listener moves the cutoff before the whole RRset and retains earlier complete RRsets. Interleaved RRsets may require dropping their entire overlapping span (RFC 2181 §9). A single RRset larger than the limit therefore yields zero records in its section and TC=1, where earlier versions emitted a partial RRset; RFC 2181 §9 only says a partial RRset "may be left" when TC is set, so omitting it is conforming.
- A peer FIN closes only its TCP send direction. The Listener answers Queries it already read, then closes; the drain is bounded by the TCP `idle` timeout and a failed write after RST aborts it. RFC 7766 §6.2.4 says a server MUST NOT send pending Responses once the client has closed the session; Pharos deliberately deviates for FIN, which may be a half-close (RFC 9293 §3.6.1), and RST or a failed write cancels in-flight Query and Transfer tasks. A FIN also cancels running AXFR/IXFR streams between Messages (RFC 5936 §4.1.2). CoreDNS (miekg/dns) reads one Query at a time and stops on any read error, so it answers Queries it has already read after FIN, and on RST its write fails.
- Pharos removes OPT from a Response to a non-EDNS Query, as RFC 6891 requires; CoreDNS may preserve a Plugin-supplied OPT in that case.
- Pharos answers Plugin errors with SERVFAIL. CoreDNS ignores returned errors and bases the Response on the separately returned RCODE; without `errors` it does not log ordinary chain errors. Pharos likewise logs those errors only when `errors` is configured, while logging recovered panics at the Listener.
- A UDP IXFR that reaches a Zone Transfer stream returns the current SOA only, following RFC 1995 §2; CoreDNS's `transfer` returns REFUSED instead.
- The AXFR client API supports TSIG; CoreDNS v1.15.0's `secondary` does not sign transfer requests, even when a TSIG key is configured. Pharos's `secondary` Plugin matches this, so its SOA checks and AXFR are unauthenticated; RFC 5936 §6 recommends TSIG (RFC 8945) for AXFR.
- `secondary` has no IXFR client (RFC 1995): it polls the SOA serial and always transfers the whole Zone with AXFR (RFC 5936), as CoreDNS does, so every change costs a full transfer.
- Transfer producers must leave room for the 11-octet OPT and for TSIG within the 65,535-octet Message limit; otherwise the Listener closes the connection rather than emitting an unsigned Message.
- Pharos also rejects Client Subnet address lengths that do not match the prefix and non-zero host bits, which miekg/dns accepts. It validates the supported typed options and framing; other option codes are passed through without the additional type-specific validation miekg/dns applies to some of them.
- EDE parsing preserves invalid UTF-8 EXTRA-TEXT bytes and renders replacement characters; encoding rejects invalid UTF-8. This parse/encode asymmetry follows CoreDNS rendering compatibility while RFC 8914 §2 requires UTF-8.
- ECS FAMILY 0 is rejected; RFC 7871 §6 defines FAMILY 1 for IPv4 and FAMILY 2 for IPv6.
- The requested record-data families are complete: the typed RDATA parser supports A, AAAA, NS, CNAME, PTR, MX, SOA, TXT, HINFO, CAA, URI, SRV, NAPTR, DS, CDS, DNSKEY, CDNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, SVCB, HTTPS, TLSA, SSHFP, ZONEMD and TSIG.
- Legacy name-bearing types (MD, MF, MB, MG, MR, MINFO, RP, AFSDB, RT, NSAP-PTR, SIG, PX, NXT, KX, TALINK, LP) are decoded and written with names uncompressed (RFC 3597 §4), and print in RFC 3597 form. IPSECKEY, HIP, AMTRELAY and TKEY stay opaque and are rejected if a name is compressed. Other types remain opaque, preserve their bytes and print in RFC 3597 form rather than using their CoreDNS presentation. CoreDNS v1.15.0's `miekg/dns` v1.1.73 accepts malformed generic RDATA layouts and short NSEC3/ZONEMD cases that Pharos rejects under RFC 3597 §§3, 5, RFC 5155 §3.1.6, and RFC 8976 §2.2.3; see the live differential tests.
- Zone-file presentation parsing is separate from the wire RDATA parser.
- TTLs are unsigned 32-bit values on the wire and in master files: a TTL with the high bit set is kept as that unsigned value instead of being treated as zero (RFC 8767 §4, replacing RFC 2181 §8). RRset TTL normalization, the negative-answer SOA rules and `rewrite` still change TTLs as before, and `cache` stores at most 604800 seconds.
- A record without RDATA (for example `www IN A`, `www IN TXT` or `www IN MX`) is rejected with its line and column (RFC 1035 §5.1). miekg/dns accepts it and packs empty or zero-filled RDATA, its form for dynamic update records, so such a Zone file loads in CoreDNS and serves malformed answers. Write `\# 0` (RFC 3597 §5) where an empty RDATA is meant; APL may still hold zero items (RFC 3123 §4).
- A record missing trailing RDATA fields is rejected (RFC 1035 §3.3.13, RFC 6698 §2.1, RFC 4255 §3.1). miekg/dns zero-fills a SOA's missing serial and timers, and accepts TLSA and SSHFP without association data or fingerprint. When a record lacks its last field and another line follows, miekg/dns takes that line's first item as the field (`a IN MX 2` then `b` reads as `a IN MX 2 b`).
- A NULL record (`NULL` or `TYPE10` with `\# ...` RDATA) in zone-file text is rejected, so the whole Zone file fails to load (RFC 1035 §3.3.10). CoreDNS v1.15.0 (miekg/dns v1.1.73) accepts the generic form. NULL records received by Zone Transfer or dynamic update are kept. `template` answers use the same parser, so a NULL answer fails there too.
- A, WKS, AAAA, APL, DHCID, KX, NSAP, PX, SRV, SVCB and HTTPS records are accepted in class IN only (RFC 3596 §2.1, RFC 9460 §2.1 and the other type definitions), so a `CH` or `HS` Zone holding one fails to load. CoreDNS v1.15.0 (miekg/dns v1.1.73) accepts them, though it has no `WKS` or `NSAP` mnemonic. `template` answers use the same parser. Zone Transfer and dynamic update data is not affected by this parser rule.
- Type codes 128 through 255 (`TYPE128` to `TYPE248` included) are rejected as zone data, because they are QTYPEs and Meta-TYPEs (RFC 6895 §3.1); type bitmaps may still name them. CoreDNS v1.15.0 (miekg/dns v1.1.73) loads `TYPE129 \# 1 ab`.
- DS, CDS, DLV and TA zone records, in typed or `\# ...` form, need a 20, 32 or 48 octet digest for digest type 1, 2 or 4 (RFC 4034 §5.1.4, RFC 4509 §2.2, RFC 6605 §2); otherwise the Zone file fails to load. CoreDNS v1.15.0 (miekg/dns v1.1.73) accepts any length. Received DS records keep their length for types 1 and 4, so relayed Responses are not affected.
- DNSKEY and CDNSKEY zone records need reserved flag bits clear and Protocol 3, also in `\# ...` form (RFC 4034 §§2.1.1–2.1.2). CoreDNS v1.15.0 (miekg/dns v1.1.73) accepts any flags and Protocol. Received keys are not changed by this check.
- A comment may touch the item before it (RFC 1035 §5.1), so `a 60 TXT;c` followed by RDATA inside parentheses reads `TXT` as the type. miekg/dns does not recognize a type mnemonic directly before `;` and rejects the record. After a comment inside parentheses, miekg/dns also reads a following class or type mnemonic as a header field and rejects the record; Pharos reads it as RDATA.
- An empty APL written as `TYPE42` at the end of a line is accepted (RFC 3123 §4, RFC 3597 §5). miekg/dns rejects it because its lexer does not recognize numeric type mnemonics at a newline; adding a space after `TYPE42` works.
- An unmatched `)` is always rejected. miekg/dns ignores it at the end of an NSEC, NSEC3 or CSYNC type bitmap and drops the item touching it (`NSEC = A x)` gives bitmap `A`).
- Pharos rejects a name ending in a lone backslash (RFC 1035 §5.1); miekg/dns accepts it in names and X25 data but rejects it in TXT data. It also skips the 63-octet label check (RFC 1035 §2.3.4) for a final label ending that way.
- HINFO escaped blanks remain part of a character-string (`HINFO \ b os`); a lone HINFO field is rejected because HINFO requires two strings (RFC 1035 §5.1). miekg/dns splits escaped blanks and may accept the resulting empty field.
- DNS name presentation parsers reject raw non-ASCII octets; use `\DDD` escapes (RFC 4343 §2.1). Character-string and octet-valued RDATA still accept raw bytes. Raw name octets 0x00–0x20 and 0x7F remain accepted on input, so escape enforcement for those stays partial; output escapes them. Hosts logs and skips invalid names. Rewrite outputs with raw non-ASCII names fail parsing.
- Type bitmaps require known type mnemonics or `TYPE` followed by a decimal code (RFC 3597 §5). miekg/dns accepts a token with any first four bytes when its remaining bytes are a decimal code, for example `I2000` as `TYPE0` in NXT RDATA (`scan.go:typeToInt`).
- NXT uses RFC 2535's unwindowed bitmap. Pharos sets TYPE30 and pads to at least four octets; generic NXT RDATA must include TYPE30 and omit trailing zero octets. This differs from miekg/dns's windowed bitmap output.
- Escapes in a `$GENERATE` template keep their RFC 1035 §5.1 meaning: `\t` is `t` and `\065` is `A`. miekg/dns drops the escaped character (`\t` becomes nothing, `\065` becomes `65`) and rejects `\\`; only `\$` matches.
- An unterminated quote is always rejected. miekg/dns accepts one in a `$GENERATE` template, copying the following lines into the generated RDATA, and one touching the previous item in the last record of the file (`w IN HTTPS 0" `).
- A quoted string where a domain name is expected is rejected. miekg/dns accepts `""` followed by a blank in MINFO RDATA and reads the quote and blank characters as names.
- Numeric RDATA fields decode valid escapes before parsing (RFC 1035 §5.1): `MX \049\048 a` is `MX 10 a`. A malformed escape, a backslash with one or two digits such as `\9`, is rejected there. miekg/dns rejects any backslash in a numeric field.
- A backslash with one or two digits in an owner name, a `$ORIGIN` or `$INCLUDE` name or a generic RDATA word is rejected (RFC 1035 §5.1). miekg/dns accepts it in names, so `a\1.example.` loads in CoreDNS.
- A Zone file without a final newline is parsed as if it had one. miekg/dns treats an incomplete last line differently at end of file: it accepts `www` or `www IN A ` (dropping the line or emitting empty RDATA) and rejects `www IN A`, the reverse of its result when the line ends with a newline. Complete last lines parse the same. miekg/dns re-parses each `$GENERATE` template the same way, so it also accepts incomplete templates such as `$GENERATE 1-1 a\\` that Pharos rejects.
- Unlike miekg/dns, incomplete typed records are rejected rather than accepted as partial values.
- Pharos rejects a zero-length TXT RDATA, which lacks the required character string; miekg/dns accepts it. TXT strings of length zero are accepted.
- SPF (TYPE99) and DLV (TYPE32769) zone records remain accepted for compatibility: live miekg/dns v1.1.74-0.20261103100211-b2d6c9f4480a accepts both, despite RFC 7208 §14.1 and RFC 8749 §4 discouraging or retiring these types.
- Pharos rejects empty and non-alphanumeric CAA tags as required by RFC 8659; miekg/dns accepts them. CAA presentation lowercases tags (RFC 8659 §4.1.1); miekg/dns preserves tag case.
- CAA and URI presentation escapes literal backslashes byte-for-byte; it does not interpret `\DDD` or `\.` sequences in wire values (RFC 1035 §5.1).
- NAPTR zone-file flags, services, and regexp values require UTF-8 (RFC 3403 §3); wire parsing preserves raw character-string octets for CoreDNS interoperability.
- SRV targets and NAPTR replacements may be decoded from compressed names, but are always written uncompressed. RRSIG signer names and NSEC next names have the same behavior.
- TLSA and SSHFP accept empty tails like miekg/dns's wire decoder and domain 0.12.3.
- ZONEMD digests shorter than 12 octets are rejected as required by RFC 8976; miekg/dns v1.1.73's `zmsg.go` unpacker accepts them, while domain also rejects them.
- TSIG algorithm names accept compression on decode but are written literally.
- `Record::display_tsig()` renders the full miekg/dns pseudo-section; `Rdata` display contains only its data fields.
- SVCB and HTTPS targets likewise accept compressed names on decode and are written uncompressed. Their parameters must be ordered with no duplicate or reserved keys.
- As required by RFC 9460 and ADR-0002, wire parsing enforces mandatory-list ordering, key presence, and `no-default-alpn` dependencies. Empty `alpn=` lists are rejected in wire and Zone-file data (RFC 9460 §7.1.1); miekg/dns v1.1.73 accepts them.
- Domain 0.12.3 wire decoding checks parameter framing and order but not individual values or the reserved key, so it accepts empty hints and IPv4-mapped IPv6 hints. Pharos still rejects empty hints but now accepts IPv4-mapped IPv6 hints (RFC 9460 §7.3; conf/proto #99).
- AliasMode semantics are not enforced by the wire codec; consumers must ignore parameters in AliasMode records.
- NSEC and NSEC3 bitmap windows must be ordered, nonempty, at most 32 octets, complete, and have a nonzero final octet (RFC 4034 §4.1.2; ADR-0002). miekg/dns and domain 0.12.3 accept trailing zero octets and all-zero windows; domain also accepts duplicate or disordered windows. Pharos rejects NSEC with no bitmap blocks and accepts empty NSEC3 bitmaps (RFC 6840 §6.4).
- CoreDNS v1.15.0 has no connection cap or per-connection in-flight cap (`core/dnsserver/server.go`, `tcpMaxQueries = -1`). Pharos limits a Listener to 1,024 simultaneous TCP connections and 16 in-flight Queries per connection. Excess connections wait in the TCP backlog; excess Queries wait for a slot.
- The default TCP read, write, and idle timeouts are 3, 5, and 10 seconds, respectively, matching CoreDNS v1.15.0 `core/dnsserver/server.go`.
- On Linux, each `sendmmsg` sends one Response (nix-rust/nix#2797).
- Self Lookup is limited to 10 nested Self Lookups; CoreDNS v1.15.0 does not enforce a depth limit. This prevents unbounded recursion, for example from a cycle of ExternalName Services. Exceeding the limit returns a Plugin error, normally answered with SERVFAIL.
- Copying a Query for Self Lookup re-encodes its records. It fails if RDATA is malformed or the resulting Message exceeds 65,535 bytes; CoreDNS copies its decoded Message instead.

## Conformance branch compatibility notes

- These entries document behavior changed or explicitly retained by conformance branches. Source evidence is included when reports provide it; unsupported CoreDNS comparisons are omitted.

- **Zone and file**

- The apex remains an existing name when it lacks the queried QTYPE, so lookup returns NOERROR/NODATA under RFC 2308 §2.2 (conf/zone #95).
- Primary Zone loading rejects multiple SOAs, multi-target CNAME RRsets, and DNAME descendant data (RFC 1035 §5.2; RFC 2181 §10.1; RFC 6672 §§2.3–2.4). The offline signer retains the last SOA to match CoreDNS v1.15.0 `plugin/sign`; the primary Zone path rejects it.
- SOA serial zero is accepted on initial load and reload (RFC 1982 §7); CoreDNS's file loader uses zero as its initial no-change sentinel.
- Overlong DNAME substitution returns YXDOMAIN with one DNAME and no Self Lookup (RFC 6672 §2.2). The earlier Pharos path returned SERVFAIL and could recurse through Self Lookup.
- Zone RRset TTLs are normalized to the minimum, duplicate RRs are suppressed, and available sibling nameserver glue is included (RFC 2181 §§5.1–5.2; RFC 9471 §3.2).
- A Referral whose in-domain glue does not fit sets TC, whether Pharos built it or relays it; sibling glue is written after it and left out without TC (RFC 9471 §§3.1–3.2). CoreDNS v1.15.0 `request.Scrub` drops Additional records without setting TC.
- An optional Additional RRset that does not fit is omitted whole, never cut short (RFC 2181 §9); CoreDNS v1.15.0 can return part of one. When trimming a Response whose Additional RRsets interleave (or exceed 64 runs) and hold over 128 records, Pharos drops the whole Additional section instead of comparing them.

- **Cache**

- A positive configured minimum TTL raises zero-TTL records before cache admission; default is five seconds. This retains the selected minimum-TTL compatibility policy despite RFC 1035 §3.2.1 and RFC 8767 §4 (ADR 0002; conf/cache #97).
- `denial_min_ttl` is accepted for configuration compatibility but ignored, because RFC 2308 §3 does not permit raising a negative TTL above its SOA-derived lifetime.
- REFUSED is cached as a resolution failure under RFC 9520 §§2.2 and 3.2; this differs from the previous cache behavior (conf/cache #97).
- ECS-bearing queries and responses bypass the cache. This conservative subset does not implement RFC 7871 §7.3 prefix-aware scope matching.
- Failure-cache keys omit the upstream address because the cache context does not expose the selected upstream (RFC 2308 §7.1; conf/cache #97).
- SOA-less NODATA is classified as negative but is not cached (RFC 2308 §2.2; conf/cache #97).
- Failure TTLs use whole-second durations, and repeated failures back off exponentially up to five minutes (RFC 9520 §3.2; conf/cache #97).
- Expired resolution failures are never served stale (RFC 9520 §3.2; conf/cache #97).
- The #97 report contains no before/after `pharos-bench` run for `ndots` amplification; p99 latency and negative-cache hit throughput remain unverified.

- **DNSSEC**

- SPF (TYPE99) and DLV (TYPE32769) remain accepted in zone files for migration compatibility. CoreDNS v1.15.0, using miekg/dns v1.1.73 (`go.mod`), loaded sample records and answered `TYPE99` and `TYPE32769` UDP queries with RCODE 0 and one Answer (RFC 7208 §14.1; RFC 8749 §4).
- Dynamic UPDATE rejects SPF (TYPE99) even though ordinary zone-file data remains accepted, following RFC 7208 §14.1; the proto decision retains static-zone compatibility only (conf/dynupdate #96; conf/proto #99).
- Algorithm 10 signing is rejected under RFC 9904 §3's NOT RECOMMENDED policy; the public SHA-1 DS/CDS digest API is removed under RFC 9904 §4 and RFC 9905 §5.
- Apex DNSKEY interception and DO signing apply only to QCLASS IN or ANY; other classes pass to Next unsigned. CoreDNS intercepts DNSKEY without the class gate (RFC 1035 §3.2.5).
- With split keys, Pharos uses the KSK only for the apex DNSKEY RRset and the ZSK for non-apex DNSKEY RRsets. CoreDNS signs all DNSKEY RRsets with the KSK (RFC 6781 §3.1).
- For existing-name NODATA, Pharos keeps and signs an exact-owner NSEC supplied by the upstream instead of adding a black lie; CoreDNS passes through NSEC-bearing responses and only black-lies SOA-only denials (`plugin/dnssec/dnssec.go`; RFC 4035 §3.1.3.1).
- Calendar-form RRSIG times at a distance of 2^31 seconds or more from the current time are rejected. miekg/dns converts and wraps such dates into 32-bit values instead (RFC 4034 §3.1.5; RFC 1982 §3.2).
- RSA DNSKEY parsing rejects leading zero octets and the three-octet exponent-length form for exponents shorter than 256 octets. miekg/dns accepts these encodings (RFC 3110 §2).
- If the offline signer's Unix-time SOA serial is not newer under RFC 1982 arithmetic, Pharos advances the existing serial by one. CoreDNS assigns the Unix time directly, which can repeat or move the serial backward (RFC 1982 §3.2; RFC 4033 §8.2).
- Offline signing omits NSEC/RRSIG at empty non-terminals: RFC 4035 §2.3 forbids introducing owners without pre-sign RRsets; §3.1.3.1 NODATA applies to names with RRsets, while §3.1.3.2 handles ENT name errors with a covering proof. RFC 7129 §5 confirms NSEC chains omit ENTs. Re-signing removes prior Pharos-generated ENT proofs; CoreDNS v1.15.0 also walks stored RR owners (`plugin/sign/signer.go`, `plugin/file/tree/auth_walk.go`).
- DNSSEC NXDOMAIN answers use NOERROR with a synthetic NXNAME NSEC in Authority. CoreDNS v1.15.0 also maps NXDOMAIN to NOERROR but puts its black-lie NSEC in Answer (RFC 9824 §3.1; see the DNSSEC README). Owner-specific NODATA bitmaps remain open under §3.2.
- With `dnssec`, a CNAME chain ending in NXDOMAIN has signed CNAME RRsets and an NSEC owned by the last target; a target in no signed Zone keeps RCODE NXDOMAIN without an NSEC. CoreDNS leaves the CNAMEs unsigned and denies the QNAME (RFC 4035 §3.1.1; RFC 6604 §3).
- A Self Lookup of another name by a Backend reads a compact denial as NXDOMAIN when its NXNAME NSEC is owned by the last name of that lookup's chain, so a CNAME to a missing name ends the same way with and without DO. If no `dnssec` Zone covers that name, the DO client gets NXDOMAIN. `rewrite` and `dns64` answer the client with their lookup, so there a DO client gets NOERROR with the proof. CoreDNS sees NOERROR under DO (RFC 6604 §3; RFC 9824 §§5, 5.1).
- With `dnssec`, the NSEC owned by the denied name is the whole denial: stored NSEC, NSEC3 and wildcard signatures of that Zone are removed. DS and the NSEC of a DS NODATA are signed by the parent Zone only (RFC 9824 §3.1; RFC 4035 §§2.4, 3.1.3).
- With `dnssec`, a Referral after a CNAME has signed CNAMEs, unsigned delegation NS and glue, and a DS or NSEC only when this server signs the parent Zone. CoreDNS v1.15.0 signs it as a positive answer, NS and glue included (RFC 4035 §§2.2, 2.4).
- With `dnssec`, an unsigned Referral's NSEC is owned by the delegation, asserts only NS, RRSIG and NSEC, follows the NS RRset, and takes its TTL from the Zone's SOA through a Self Lookup (0 if none). CoreDNS owns it by the QNAME, asserts more types and uses the NS TTL (RFC 9824 §3.4; RFC 4035 §§2.3, 3.1.4; RFC 9077 §3.2).
- For a record whose RDATA does not decode, `sign` signs the octets when the type holds no names, and otherwise writes that RRset without RRSIG and warns (RFC 3597 §7; see the `sign` README).
- `sign` and `dnssec` lowercase the A6 Prefix Name; CoreDNS keeps its case (RFC 4034 §6.2).
- `sign` fails on a zone file holding NXNAME (TYPE128) records, as for other meta-types (RFC 9824 §7.1; RFC 4034 §4.1.2).
- Synthetic black-lie NSEC spans are not checked against authoritative zone contents and may cover existing descendant names; the signer lacks a zone inventory (RFC 4470 §3; DNSSEC README; conf/dnssec #100).
- A DO negative response without SOA fails with SERVFAIL rather than returning an unsigned denial. CoreDNS returns the upstream negative response.
- Only DNAME-synthesized CNAMEs are unsigned; real CNAME RRsets remain signed (RFC 6672 §5.3.1).
- A sole apex CDS/CDNSKEY delete signal is retained and signed; CoreDNS drops it while replacing publication records (RFC 8078 §4).
- Offline NSEC TTL is `min(SOA TTL, SOA.MINIMUM)` (RFC 9077 §3.1); apex NS RRSIG TTL matches the NS RRset TTL (RFC 4034 §3).
- `dnssec` keys are bound to their owner zone; a private key cannot sign another configured zone (RFC 8080 §8).
- Signing cache-miss and RSA allocations remain open in issue #106; cache memory budget and miss-path scans remain open in issue #107.
- NSEC3 chain construction requires zero iterations and empty salt. Full end-to-end NSEC3 zone signing remains unsupported (RFC 9276 §3.1; conf/dnssec #100).

- **Server and protocol**

- DSO Primary-TLV parsing remains unsupported; ID-zero DSO requests are suppressed without inspecting Primary TLVs (RFC 8490 §5.4.1; conf/server #101).
- `secondary` accepts the Pharos-only `max_records` and `max_bytes` properties and abandons an AXFR that runs longer than 10 minutes, so an oversized or stalled primary cannot exhaust memory; CoreDNS applies no bound. Defaults are 4,000,000 records and 1 GiB of owner and RDATA octets.
- Secondary SOA timers retain a one-second floor to prevent an immediate refresh/retry loop; zero-timer semantics remain deferred (RFC 1034 §4.3.5; conf/secondary #98).
- When the DNSSEC plugin is in-chain, any explicit QTYPE 128 receives FORMERR, including names outside signed zones (RFC 9824 §3.5).

- **Corefile and plugin behavior**

- `any` uses CPU `RFC8482`; its OS remains `See RFC 8482` for CoreDNS compatibility (RFC 8482 §4.2; CoreDNS v1.15.0 `plugin/any`).
- `any` passes non-IN ANY questions through rather than returning IN HINFO; local, hosts, and whoami also pass through non-IN questions (RFC 1034 §4.3.1; CoreDNS v1.15.0 plugin READMEs).
- `any` synthesizes HINFO before checking CNAME and cannot sign the generated answer when DO=1 (RFC 8482 §4.2); CoreDNS v1.15.0 `plugin/any` has the same behavior.
- `hosts` returns authoritative NXDOMAIN with a synthetic SOA for unmapped names instead of CoreDNS's SERVFAIL (RFC 1034 §4.3.2; RFC 2308 §3; CoreDNS v1.15.0 `plugin/hosts/hosts_test.go` `hostsExample`).
- `hosts` authoritative NODATA also includes a synthetic SOA for negative caching (RFC 2308 §3).
- `hosts` returns NODATA, not NXDOMAIN, for empty non-terminals and for PTR owners queried for another type, unless `fallthrough` passes them on; CoreDNS answers SERVFAIL (RFC 8020 §3.1).
- The local plugin returns negative NODATA for `localhost.` apex NS/SOA queries as RFC 6761 §6.3 requires; CoreDNS's positive apex records are not retained.
- The local plugin serves the RFC 6303 reverse-zone catalogue with authoritative negative answers and per-zone `disable`; configured file Zones take precedence.
- Local answers set AA; local NS and SOA MNAME use resolvable `localhost.`, and SOA RNAME is `nobody.invalid.` (RFC 1034 §4.3.2; RFC 2181 §7.3; RFC 6303 §3; CoreDNS v1.15.0 `plugin/local`).
- DNS64 and SIIT reject non-/96 RFC 6052 Well-Known Prefixes and nonzero /96 reserved octets; CoreDNS v1.15.0 DNS64 setup tests accept `64:ff9b::/32` (`plugin/dns64/setup_test.go`). DNS64 synthesized AA/RA come from the initial AAAA response (RFC 6052 §§2.1–2.2; RFC 6147 §5.4; CoreDNS v1.15.0 `plugin/dns64` and `plugin/siit`).
- With the RFC 6052 Well-Known Prefix, DNS64 and SIIT do not synthesize or translate non-global IPv4 addresses; custom prefixes and explicit EAMs retain their configured behavior (RFC 6052 §3.1).
- DNS64 synthesizes after a server failure of the AAAA lookup, including a `forward` timeout with no wire Response, where CoreDNS v1.15.0 `plugin/dns64` returns the failure. The A lookups after a failed AAAA lookup end five seconds after that lookup started, and then the failure is returned; the AAAA lookup itself is limited only by the Plugin that answers it. A refusal or a rejected Query starts no A lookup. A records in a failed A lookup are never synthesized (RFC 6147 §§5.1.2–5.1.3, 5.1.6).
- DNS64 answers an IN PTR Query under its prefix or the Well-Known Prefix, which CoreDNS v1.15.0 does not handle: when the rest of the chain has neither records nor an authoritative empty answer, and the embedded IPv4 address has PTR data, it returns a CNAME to the `IN-ADDR.ARPA` name with that data. Real `IP6.ARPA` answers are kept. It applies to the same clients as AAAA synthesis (RFC 6147 §5.3.1).
- DNS64 leaves a Query with both DO and CD set alone: no AAAA or PTR synthesis, no second lookup, and IPv4-mapped AAAA pass too, where CoreDNS v1.15.0 `plugin/dns64` synthesizes (RFC 6147 §3 case 4, §5.5 item 3).
- DNS64 follows an A lookup that ends in a CNAME, from the last link of its chain, for up to eight sequential Self Lookups before SERVFAIL; a DNAME without its synthesized CNAME is not chased (RFC 6147 §5.1.5).
- After a NOERROR AAAA answer, a successful empty A lookup returns the original AAAA response unless it contains excluded IPv4-mapped AAAA, which Pharos removes (RFC 6147 §§5.1.4, 5.4); this differs from the former Pharos behavior.
- The `header` plugin can override AA on Queries and non-authoritative Responses; this retains CoreDNS v1.15.0 `plugin/header` behavior (RFC 1035 §4.1.1).
- Header query rules still rewrite RD sent to Next, but Response RD copies the received Query as RFC 1035 §4.1.1 requires; response RD rules are rejected at setup, unlike CoreDNS overrides.
- ACL scoped IPv6 rules accept numeric zone IDs; unscoped `block`/`drop`/`filter` matches all zones to prevent fail-open, while unscoped `allow` does not match scoped clients. Thus `allow net fe80::/10` followed by `block net *` blocks scoped link-local clients; a scoped allow can match first (RFC 4007 §§11–12).
- Rewrite `edns0 subnet` applies only to IN Queries and caps prefixes at /24 IPv4, /56 IPv6, and the incoming ECS SOURCE; no cap opt-out is provided (RFC 7871 §§5, 7.1.1, 11.1).

- **Kubernetes and forwarding**

- Kubernetes ExternalName returns a CNAME for every QTYPE; CoreDNS limits it to CNAME/A/AAAA (Kubernetes DNS spec §2.5).
- Unnamed Service ports produce no SRV records in Kubernetes and k8s_external queries or AXFR; CoreDNS v1.15.0 behavior differs (Kubernetes DNS spec §2.3.2; `plugin/kubernetes/kubernetes.go`, `plugin/kubernetes/transfer.go`).
- A headless SRV record for a named EndpointSlice port without a number uses the Service port of that name in `kubernetes` and `k8s_external`; CoreDNS v1.15.0 sends port 65535 (Kubernetes DNS spec §2.4.2).
- `kubernetes` stores IPv6 addresses in canonical form, so PTR and dashed endpoint names do not depend on the API object's spelling; CoreDNS v1.15.0 answers NXDOMAIN to PTR for a non-canonical one (RFC 5952; Kubernetes DNS spec §2.4.3).
- A `ClusterSetIP` ServiceImport has no per-cluster names, so `<hostname>.<clusterid>.<service>…` gets NXDOMAIN; CoreDNS v1.15.0 answers it with that cluster's endpoints (multicluster DNS specification §2.3.4).
- `kubernetes` AXFR sends each RR once; CoreDNS v1.15.0 repeats records that several EndpointSlices, ports or the NS glue produce (RFC 5936 §2.2).
- Kubernetes SOA serials advance for every DNS-visible change, also within one second of a Zone Transfer, and a multicluster zone transfers its own serial; CoreDNS v1.15.0 misses such changes (RFC 1034 §4.3.5).
- Kubernetes SOA serials are kept per process: transfer from one fixed replica. Another replica, or a restart on a slower clock or after the serial ran ahead of the clock under frequent transfers, can repeat or lower a serial, and the Secondary Server keeps its old copy until the serial passes the one it holds.
- k8s_external suppresses SRV when a hostname target lacks a non-CNAME A/AAAA RRset (RFC 2782); AXFR still cannot resolve hostname targets synchronously.
- k8s_external publishes a Service's external IP addresses, or else one load-balancer hostname (the first in case-insensitive order). CoreDNS v1.15.0 emits a CNAME for every hostname, also next to addresses; with several hostnames, or hostnames and addresses, the other hostnames are now absent from queries, SRV and AXFR (RFC 1034 §3.6.2, RFC 2181 §10.1).
- A k8s_external Service published by hostname answers every QTYPE at its name with the CNAME: CoreDNS v1.15.0 sends SRV records there, and NODATA for other types. Query `_port._proto.<service>…` for SRV. A/AAAA at those names is NODATA, and their AXFR SRV target is the full hostname, where CoreDNS v1.15.0 drops its first two labels (RFC 1034 §3.6.2).
- k8s_external passes QCLASS other than IN and ANY to the next Plugin, and clears AA for QCLASS ANY; CoreDNS v1.15.0 answers any class with IN records (RFC 1035 §§3.2.5, 6.2).
- Without `fallthrough`, k8s_external answers NODATA for other QTYPEs at the reverse name of a published address; CoreDNS v1.15.0 answers NXDOMAIN (RFC 1034 §4.3.2). With `fallthrough` both pass them to the next Plugin, except ANY, which Pharos answers with the PTR (RFC 1035 §3.2.3).
- k8s_external AXFR gives the SRV records and weights that Queries give at Service, port and headless endpoint names; CoreDNS v1.15.0 transfers one bare SRV per Service name for external addresses and weight 100 at endpoint names (RFC 5936 §3).
- k8s_external AXFR leaves out Services under the apex label (`dns`), which Queries never answer; CoreDNS v1.15.0 includes them (RFC 5936 §3).
- `kubernetes` and `k8s_external` keep one canonical form of each Service external IP, so PTR finds any spelling, an IPv4-mapped address counts as IPv4 and repeats are answered once (RFC 5952 §4, RFC 4291 §2.5.5.2).
- Without `fallthrough`, `kubernetes` answers NODATA for QTYPEs other than PTR and ANY at the reverse name of a known address; CoreDNS v1.15.0 answers NXDOMAIN (RFC 2308 §2.2). With `fallthrough` both pass them to the next Plugin, except ANY, which Pharos answers with the PTR (RFC 1035 §3.2.3).
- Multicluster accepts only `clusterset.local`; two-label source-cluster IDs are encoded as separate DNS labels, while CoreDNS v1.15.0 parses one cluster label (`plugin/kubernetes/parse.go`; KEP-1645 §§2.1,2.4.1–2.4.2).
- `ignore empty_service` is accepted but does not suppress ClusterIP/ClusterSetIP records. `key!=value` selectors and repeated-key conjunctions are supported (conf/k8s #103).
- Chased A/AAAA RCODE is NOERROR if any target answers; otherwise the final failed cycle determines RCODE (RFC 6604 §3; conf/k8s #103).
- Template CNAME Self Lookup propagates the terminal RCODE when its configured RCODE is NOERROR; explicitly configured error RCODEs remain unchanged (RFC 6604 §3).
- Template `ederror 0` adds `Other error` when no text is configured; configured UTF-8 text is preserved (RFC 8914 §4.1).
- Rewrite CNAME chasing returns SERVFAIL at the documented depth limit rather than a partial NOERROR chain (RFC 1034 §3.6.2).
- A rewritten CNAME Response takes the final lookup's 12-bit RCODE; CoreDNS v1.15.0 keeps the first Response's RCODE (RFC 6604 §3; RFC 6891 §6.1.3).
- `tolerate-unready-endpoints=true` enables ordinary Service endpoint answers/transfers; ServiceImport endpoints ignore the annotation (KEP-752; conf/k8s #103).
- Malformed multicluster names such as `bad..zone` are rejected; CoreDNS accepts and drops the malformed token (conf/k8s #103).
- `forward` clamps `max_connect_attempts` to 1–3 per upstream/transport; zero means one. Unsigned ECS Queries reserve one attempt for the RFC 7871 §7.3 retry. Configured three therefore allows only two ECS-bearing attempts (RFC 9520 §3.1; CoreDNS default is `2n`).
- Mismatched upstream responses are discarded; if no valid response arrives, clients receive SERVFAIL rather than FORMERR (RFC 1035 §4.1.1).
- ECS response FAMILY/SOURCE/ADDRESS are validated, longer SCOPE is accepted, outgoing SCOPE is zero, and REFUSED retries without ECS. Signed (TSIG or SIG(0)) Queries are not rewritten (over `quic://` the Message ID of a TSIG-signed Query is zeroed, and a SIG(0) Query is not sent) and do not receive the ECS retry (RFC 7871 §§6,7.1.3,7.3; RFC 7828 §3.2.1; RFC 2931 §3.1).
- Cross-section repeated RRsets are relayed unchanged because RFC 2181 §5.5 is SHOULD NOT. Mixed-TTL RRsets are normalized to their lowest TTL; RRSIGs group by the type they cover, with that RRset (RFC 4034 §3), and signed Responses keep their TTLs.
- UDP source sockets remain pooled and reuse ports for warmed zero-allocation forwarding; unpredictable source-port rotation remains deferred to issue #109 (RFC 5452 §9.2).
