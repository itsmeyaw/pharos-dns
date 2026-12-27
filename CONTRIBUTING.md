# Contributing to Pharos

Use [Discussions](https://github.com/itsmeyaw/pharos-dns/discussions) for setup
questions and [Issues](https://github.com/itsmeyaw/pharos-dns/issues/new/choose)
for reproducible bugs and feature requests. Follow the [security policy](SECURITY.md)
for suspected vulnerabilities.

## Build and test

Use a Unix-like system with [rustup](https://rustup.rs/), a C toolchain and
CMake. The repository pins Rust in [rust-toolchain.toml](rust-toolchain.toml).
Install Go for the interoperability tests; CI uses the version in the
[zone oracle module](crates/pharos-proto/tests/fixtures/zone-oracle/go.mod).
Install [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) with
`cargo install --locked cargo-deny --version 0.22.3` to check advisories,
licenses, bans and sources against [deny.toml](deny.toml).

Run these checks from the workspace root:

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo deny --locked --all-features check
cargo test --locked --workspace
```

To enable the optional [pre-commit hook](.githooks/pre-commit), run
`git config core.hooksPath .githooks`. It formats the workspace when Rust files
are staged, re-stages those files, and refuses partially staged Rust files.

## DNS behavior changes

- Add a focused regression test. For CoreDNS comparisons, follow the
  [differential testing guide](tests/differential/README.md).
- Cite the relevant standard and section beside protocol decisions. See the
  [coding standards](CODING_STANDARDS.md) and [design decisions](docs/adr/).
- Document intentional differences in the [compatibility notes](crates/pharos/compatibility.md)
  or the relevant Plugin README. Update [migration guidance](MIGRATION.md)
  when operators need to change configuration.
- Use synthetic DNS names and addresses in examples. Keep credentials,
  production logs, and generated audit reports out of Git.

## Kubernetes end-to-end test

`cargo xtask e2e` requires Docker Buildx with Linux containers, kind, kubectl,
public container registries, and DNS. It builds a host image, creates a
`pharos-e2e` kind cluster, compares CoreDNS with an in-place Pharos migration,
checks probes and reloads, and deletes the cluster on exit. It refuses to
replace an existing cluster with that name.

Use `cargo xtask e2e --keep` to retain the cluster and kubeconfig for debugging.
Baseline answers are saved in `target/e2e/coredns.txt`. Without Git metadata,
set `PHAROS_IMAGE_REVISION` to the source commit. To remove a retained or
interrupted test cluster, run `kind delete cluster --name pharos-e2e`.
