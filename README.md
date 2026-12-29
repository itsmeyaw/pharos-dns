<p align="center">
  <img src="https://raw.githubusercontent.com/itsmeyaw/pharos-dns/main/docs/assets/banner.svg" alt="Pharos: faster DNS in safe Rust. A lighthouse at night, its beam sweeping over the name." width="100%">
</p>

<p align="center">
  <a href="https://crates.io/crates/pharos-dns"><img src="https://img.shields.io/crates/v/pharos-dns?style=flat-square&label=crates.io&labelColor=0b1a2a&color=f2a93b" alt="Version on crates.io"></a>
  <a href="https://github.com/itsmeyaw/pharos-dns/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/itsmeyaw/pharos-dns/ci.yml?branch=main&style=flat-square&label=ci&labelColor=0b1a2a" alt="CI status"></a>
  <a href="https://github.com/itsmeyaw/pharos-dns/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2f6b60?style=flat-square&labelColor=0b1a2a" alt="Apache 2.0 license"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-fast-is-it">Benchmarks</a> ·
  <a href="#coming-from-coredns">Migrate</a> ·
  <a href="#run-it-in-kubernetes">Kubernetes</a> ·
  <a href="#plugins">Plugins</a> ·
  <a href="#where-to-next">Docs</a>
</p>

Pharos is a DNS server that runs your CoreDNS Corefile. Point it at a cluster, a
zone file or an upstream resolver, and it answers.

The first Pharos was the lighthouse of Alexandria, which guided ships into
harbor. This one guides queries to an address. Less romantic, but it happens a
lot more often.

- Reads the Corefile you already have and targets compatibility with CoreDNS v1.15.0.
- Ships 62 built-in Plugins, from `kubernetes` and `forward` to `dnssec` and `route53`.
- Speaks DNS over UDP, TCP, TLS, HTTPS, HTTP/3, QUIC and gRPC.
- Keeps p99 latency at 0.135 ms under 120,000 queries per second on four cores.
- Forbids `unsafe` Rust in every crate, including the packet parser.

## Quick start

You need Rust, a C compiler and CMake.

```sh
cargo install --locked pharos-dns
```

Time for a coffee: this took five and a half minutes on an 8-core server.

Save this as `Corefile`. It answers one name itself, forwards everything else,
and caches what comes back.

```corefile
.:1053 {
    bind 127.0.0.1
    log
    cache 30
    hosts /dev/null {
        192.0.2.10 hello.example
        fallthrough
    }
    forward . 1.1.1.1 9.9.9.9
}
```

Check it, then start it. The check also prints notes on how each Plugin differs
from CoreDNS, so expect some reading material.

```sh
pharos check --conf Corefile
pharos --conf Corefile
```

Ask it something from a second terminal:

```sh
dig @127.0.0.1 -p 1053 hello.example +short   # 192.0.2.10, from your Corefile
dig @127.0.0.1 -p 1053 example.com +short     # from 1.1.1.1 or 9.9.9.9
```

That's a working DNS server. `Ctrl-C` stops it.

> [!TIP]
> The order of lines inside a Server Block doesn't matter. Plugins always run in
> the order set by [`plugin.cfg`](https://github.com/itsmeyaw/pharos-dns/blob/main/crates/pharos-plugins/plugin.cfg),
> as they do in CoreDNS.

<details>
<summary>More things the <code>pharos</code> command can do</summary>

| Command | What it does |
| --- | --- |
| `pharos check --conf Corefile` | Validate a Corefile and list the CoreDNS differences that apply to it |
| `pharos --conf stdin` | Read the Corefile from standard input |
| `pharos --port 1053` | Change the default DNS port |
| `pharos --plugins` | List the Plugins in this build |
| `pharos --log-format json` | Log JSON lines instead of text |
| `pharos --help` | Show every option |

Without `--conf`, Pharos looks for `/etc/pharos/pharos.conf`, then `./Corefile`,
then falls back to a built-in default.

</details>

## How fast is it?

Both servers ran Kubernetes DNS for 10,000 Services on four cores, with the same
Corefile and the same queries.

| | Pharos | CoreDNS 1.15 |
| :--- | ---: | ---: |
| p99 latency at 120k queries/s | **0.135 ms** | 5.25 ms |
| p99.9 latency at 120k queries/s | **0.183 ms** | 11.8 ms |
| Peak throughput | **333k answers/s** | 134k answers/s |
| CPU time per million answers, at peak | **11.3 s** | 24.5 s |
| Startup to first answer | **124 ms** | 322 ms |
| Process memory when ready | 128 MiB | **112 MiB** |

CoreDNS takes that last row fair and square. At 120k queries/s it flips: Pharos
peaks at 130 MiB and CoreDNS at 148 MiB.

These are medians from a c7i.metal-24xl host on 27 December 2026, measured at
commit `b586de7`. The [benchmark harness](https://github.com/itsmeyaw/pharos-bench)
is public, so you can rerun them. For a quick comparison on your own machine, see
[Benchmarks](https://github.com/itsmeyaw/pharos-dns/blob/main/docs/benchmarks.md).

## Coming from CoreDNS

Keep your Corefile, ports and probes. Change the image and one flag:

```diff
 containers:
   - name: coredns
-    image: registry.k8s.io/coredns/coredns:v1.15.0
-    args: ["-conf", "/etc/coredns/Corefile"]
+    image: ghcr.io/itsmeyaw/pharos:v0.4.1
+    args: ["--conf", "/etc/coredns/Corefile"]
```

Then rename the metric prefix in your dashboards and alerts:

```diff
-rate(coredns_dns_requests_total[5m])
+rate(pharos_dns_requests_total[5m])
```

Pharos follows the DNS RFCs where CoreDNS strays from them, unless real
deployments depend on the CoreDNS behavior. `pharos check --conf Corefile` prints
the known differences for the Plugins you use, so run it before you switch. The
[migration guide](https://github.com/itsmeyaw/pharos-dns/blob/main/MIGRATION.md)
covers the rest.

> [!WARNING]
> If you use `dynupdate` with a persistent database, back it up first. Pharos
> converts the file on first use, and CoreDNS cannot read the converted version.

## Run it in Kubernetes

Each release publishes an image for `linux/amd64` and `linux/arm64`:

```sh
docker pull ghcr.io/itsmeyaw/pharos:v0.4.1
```

To build your own from a checkout, you need Docker Buildx and Cargo.

```sh
git clone https://github.com/itsmeyaw/pharos-dns && cd pharos-dns

docker buildx build --load -t pharos:local \
  --build-arg VERSION="$(cargo pkgid -p pharos-dns | sed 's/.*@//')" \
  --build-arg REVISION="$(git rev-parse HEAD)" .
```

The image is distroless, runs as UID 65532 and works with a read-only root
filesystem. For a multi-platform image, replace `--load` with
`--platform linux/amd64,linux/arm64 --push` and use a tag in your registry.

For a new cluster, open
[`deploy/kubernetes/pharos.yaml`](https://github.com/itsmeyaw/pharos-dns/blob/main/deploy/kubernetes/pharos.yaml),
set `image` to `ghcr.io/itsmeyaw/pharos:v0.4.1` and `clusterIP` to your cluster DNS
address, then apply it:

```sh
kubectl apply -f deploy/kubernetes/pharos.yaml
```

> [!IMPORTANT]
> The manifest creates a `kube-dns` Service. If your cluster already has DNS,
> don't apply it. Follow the [in-place migration](https://github.com/itsmeyaw/pharos-dns/blob/main/MIGRATION.md#deployment) instead.

Before production, pin the image digest and limit
who can reach the metrics on port 9153. The manifest also uses kubeadm's `pods insecure`, which answers Pod
names from the IP in the name without checking that the Pod exists. Use
`pods verified` if you want that check.

## Plugins

A Corefile line turns on a Plugin, and the Plugins form a chain that each query
walks through. All 62 are compiled in by default.

| You want to | Reach for |
| --- | --- |
| Serve your own records | `file` `auto` `secondary` `hosts` `template` `transfer` `dynupdate` `sign` `dnssec` `whoami` `chaos` |
| Discover services | `kubernetes` `k8s_external` `etcd` `nomad` `route53` `azure` `clouddns` |
| Forward and cache | `forward` `grpc` `cache` `loop` |
| Shape queries and responses | `rewrite` `header` `minimal` `any` `loadbalance` `autopath` `dns64` `siit` `bufsize` `nsid` `local` `view` `metadata` `geoip` |
| Encrypt and control access | `tls` `quic` `https` `https3` `grpc_server` `proxyproto` `acl` `tsig` |
| See what's going on | `prometheus` `log` `errors` `dnstap` `trace` `debug` `pprof` `health` `ready` `erratic` |
| Tune the server | `root` `bind` `reload` `multisocket` `cancel` `timeouts` `shed` `on` |

Each one has a README in
[`crates/pharos-plugins/src`](https://github.com/itsmeyaw/pharos-dns/tree/main/crates/pharos-plugins/src)
that covers its behavior and any difference from CoreDNS.

### Transports

Put a scheme in front of the Server Block's name to choose how clients connect,
for example `tls://.:853`. Encrypted schemes take their certificate from the
`tls` Plugin.

| Protocol | Serve clients | Query an Upstream |
| --- | --- | --- |
| DNS over UDP and TCP | `dns://`, the default | `forward . 192.0.2.1` |
| DNS over TLS | `tls://` | `forward . tls://192.0.2.1` |
| DNS over HTTPS | `https://` | `forward . https://192.0.2.1` |
| DNS over HTTP/3 | `https3://` | Not supported |
| DNS over QUIC | `quic://` | `forward . quic://192.0.2.1` |
| DNS over gRPC | `grpc://` | `grpc . 192.0.2.1:443` |

## Why trust the parser?

A DNS server reads packets from strangers all day, so Pharos is strict about how
it does that.

- `#![forbid(unsafe_code)]` is set in every Pharos crate. Dependencies such as
  Tokio and rustls may still use `unsafe` internally.
- Tests compare the parser with two independent ones, `domain` and Hickory. Fuzz
  targets are a `cargo xtask fuzz` away.
- A differential suite sends the same queries to Pharos and CoreDNS v1.15.0 and
  compares the responses.
- Protocol decisions cite their RFC section in the code, so you can check our
  reading of it.

## Where to next

| Read | For |
| --- | --- |
| [Migration guide](https://github.com/itsmeyaw/pharos-dns/blob/main/MIGRATION.md) | Flags, metrics, logs and special-use names |
| [Compatibility notes](https://github.com/itsmeyaw/pharos-dns/blob/main/crates/pharos/compatibility.md) | Every known difference from CoreDNS, by Plugin |
| [Design decisions](https://github.com/itsmeyaw/pharos-dns/tree/main/docs/adr) | Why Pharos works the way it does |
| [Glossary](https://github.com/itsmeyaw/pharos-dns/blob/main/GLOSSARY.md) | What we mean by Plugin, Upstream, Zone and friends |
| [Contributing](https://github.com/itsmeyaw/pharos-dns/blob/main/CONTRIBUTING.md) | Build, test and compare against CoreDNS |
| [Third-party notices](https://github.com/itsmeyaw/pharos-dns/blob/main/THIRD_PARTY_NOTICES) | Licenses of the code we build on |

It's always DNS. When it's this DNS, ask in
[Discussions](https://github.com/itsmeyaw/pharos-dns/discussions) or open an
[issue](https://github.com/itsmeyaw/pharos-dns/issues/new/choose). Report
security problems [privately](https://github.com/itsmeyaw/pharos-dns/security/advisories/new).
