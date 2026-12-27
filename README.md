# Pharos

Pharos is a DNS server written in Rust. It reads CoreDNS Corefiles and targets
compatibility with CoreDNS v1.15.0.

Moving from CoreDNS? Start with the [migration guide](https://github.com/itsmeyaw/pharos-dns/blob/main/MIGRATION.md)
and check the [compatibility notes](https://github.com/itsmeyaw/pharos-dns/blob/main/crates/pharos/compatibility.md)
for differences that affect your configuration.

## Try it locally

From a [source checkout](https://github.com/itsmeyaw/pharos-dns) with Rust
installed, serve one record on loopback port 1053. This Corefile reads only the
inline address and sends no queries upstream.

```sh
cargo run --locked -p pharos-dns -- --conf stdin <<'EOF'
.:1053 {
    bind 127.0.0.1
    hosts /dev/null {
        192.0.2.10 hello.example
        reload 0
    }
}
EOF
```

In a second terminal:

```sh
dig @127.0.0.1 -p 1053 hello.example. A +short
# 192.0.2.10
```

Stop the server with `Ctrl-C`. The command above builds `target/debug/pharos`.
To use your own Corefile, validate it before starting the server:

```sh
target/debug/pharos check --conf Corefile
target/debug/pharos --conf Corefile
```

## Transports

Pharos accepts DNS over UDP, TCP, TLS (`tls://`), HTTPS (`https://`), HTTP/3
(`https3://`), QUIC (`quic://`), and gRPC (`grpc://`). The `proxyproto` Plugin
accepts PROXY headers on all of these Listeners. For encrypted Upstreams,
`forward` supports TLS, QUIC, and HTTPS. The `grpc` Plugin forwards over gRPC.

## Container image

Build for the host with Docker Buildx, Cargo and Python 3 (or use
`--platform linux/amd64,linux/arm64` and push or export the multi-platform image):

```sh
version=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "pharos-dns"))')
docker buildx build --load -t pharos:local \
  --build-arg VERSION="$version" --build-arg REVISION="$(git rev-parse HEAD)" .
```

The image runs as UID/GID 65532 and supports a read-only root filesystem.
Use a trusted builder and keep its caches separate from untrusted builds.

## Kubernetes

The [example manifest](https://github.com/itsmeyaw/pharos-dns/blob/main/deploy/kubernetes/pharos.yaml)
creates a `kube-dns` Service for a new installation. Set the cluster DNS IP and
replace `pharos:local` with an image your nodes can pull. Pin its digest in
production. The Service also exposes metrics on TCP port 9153; limit access to
your monitoring clients.

The example follows kubeadm's `pods insecure` setting. Pharos can answer a
Pod DNS query using the IP in the name without checking that a matching Pod
exists. Use `pods verified` to check the IP against Pods in that namespace.

For an existing cluster, follow the [in-place migration steps](https://github.com/itsmeyaw/pharos-dns/blob/main/MIGRATION.md#deployment)
to preserve your current Service and configuration.

## Contributing

See [Contributing](https://github.com/itsmeyaw/pharos-dns/blob/main/CONTRIBUTING.md)
for prerequisites, checks, CoreDNS comparisons, and Kubernetes tests.
[Report security issues privately](https://github.com/itsmeyaw/pharos-dns/security/advisories/new).

Pharos is licensed under [Apache-2.0](https://github.com/itsmeyaw/pharos-dns/blob/main/LICENSE).
See [third-party notices](https://github.com/itsmeyaw/pharos-dns/blob/main/THIRD_PARTY_NOTICES).
