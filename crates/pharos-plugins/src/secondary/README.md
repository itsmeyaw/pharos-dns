# secondary

See the [CoreDNS secondary documentation](https://github.com/coredns/coredns/tree/v1.15.0/plugin/secondary).

## secondary

- Transferred Zones require an apex NS RRset and confine owners to the Zone before publication (RFC 1034 §4.2; RFC 2181 §6.1; for AXFR, see RFC 5936 §3.1).
- The shared Zone lookup may allocate for CNAME or DNAME Self Lookups for missing
  tree names, NS queries, and apex SOA targets; see #86 and the file Plugin notes.
- Zone Transfer streams allocate once per transfer, as in the shared Zone module.
- Pharos extension: `max_records <n>` (default 4000000) and `max_bytes <n>` (default 1073741824, owner
  plus RDATA octets) cap one AXFR. A transfer that exceeds either is rejected with a WARN log, keeping
  the Zone in service. One AXFR must also finish within 10 minutes. CoreDNS has no such bounds.
- A refresh asks the Primary Servers in turn. If the SOA check or the transfer of one fails, the next is
  asked at once, and the refresh fails only after the last (RFC 1034 §4.3.5). A later one with the local
  serial confirms the copy, so a newer version that only an earlier one holds waits for the next REFRESH.
- A failed NOTIFY-triggered SOA check or transfer enters the RETRY state (RFC 1996 §3.11; RFC 1034 §4.3.5).
  A retry already pending keeps its time: a NOTIFY check asks one Primary Server, so repeated failures
  there do not stop the periodic check from reaching the others.
- RETRY is measured from the failure (RFC 1035 §3.3.13). CoreDNS starts its retry ticker at the last
  success, so its first retry can follow the failure at once.
- EXPIRE runs from the last SOA check or transfer that confirmed the copy, including NOTIFY-triggered
  ones (RFC 1034 §4.3.5; RFC 1996 §3.11). An unchanged SOA check also revives an expired Zone. A check
  that finds a newer serial does not renew it: a Primary Server that answers SOA but never completes a
  transfer cannot keep the old copy alive past EXPIRE (RFC 1035 §3.3.13: "the upper limit on the time
  interval that can elapse before the zone is no longer authoritative"). The deadline applies on time,
  also during a slow check or transfer, whose later success revives the Zone.
- With EXPIRE shorter than REFRESH, the Zone answers SERVFAIL from EXPIRE until the next check. CoreDNS
  expires a Zone only after a failed refresh.
- Only an equal serial confirms the copy. A Primary Server with an older serial counts as a failed check
  (RFC 1982 §3.2): the next one is tried, then RETRY, and EXPIRE is not renewed. An expired Zone takes
  the older copy. CoreDNS treats an older serial as a successful refresh.
- After a Restart or catalog migration, a kept copy is checked by SOA serial and transferred only if it
  changed. Failures, an older serial too, back off from 250 ms, doubling up to RETRY (RFC 1035 §3.3.13),
  so a short outage does not cost a RETRY wait. CoreDNS transfers the whole Zone again, backing off up
  to 10 seconds.
- An expired Zone answers SERVFAIL to Queries, AXFR and IXFR (RFC 1034 §4.3.5). The copy stays in
  memory, unused, so an unchanged serial can revive it without a transfer. CoreDNS still transfers an
  expired Zone to its own Secondary Servers.
- Known gap (RFC 9432 §5.2), shared with CoreDNS: a catalog member clashes only with Zones of this
  `secondary` block ([#265](https://github.com/itsmeyaw/pharos-dns/issues/265)). A member named like a Zone of another Plugin (`file`, `auto`, `hosts`,
  `kubernetes`, `etcd` and so on) or of another Server Block is still added and transferred. Plugins
  earlier in the Plugin Order answer first, but the member answers what they let Fallthrough, shadows a
  later `etcd` Zone and, for AXFR, a `dynupdate` Zone. Restrict `catalog <suffix>...` so that members
  cannot name a locally configured Zone.
- SOA checks and AXFR are not TSIG-signed, matching CoreDNS; RFC 5936 §6 recommends TSIG for AXFR (RFC 8945).
- No IXFR client (RFC 1995): every change costs a full AXFR (RFC 5936).
