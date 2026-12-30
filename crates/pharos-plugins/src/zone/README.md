# Zone

Immutable authoritative Zones provide indexed lookup, record iteration, atomic snapshots,
Zone Transfer streams and an outgoing NOTIFY binding for Zone-serving Plugins.

- A DNSSEC denial uses the stored NSEC records only. If none covers the name, the Response carries
  no NSEC for it and a validator treats it as bogus (RFC 4035 §3.1.3.5).
- Stored NSEC records are answered with at most the negative TTL (RFC 9077 §3.2).
- Records that a DNAME occludes stay in the Zone for transfers and are never answered
  (RFC 5936 §3.5).
