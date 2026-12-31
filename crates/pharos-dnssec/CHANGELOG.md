# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0](https://github.com/itsmeyaw/pharos-dns/compare/pharos-dnssec-v0.4.1...pharos-dnssec-v0.5.0) - 2026-12-31

### Fixed

- *(sign)* serial times, keyless zones, bad records ([#281](https://github.com/itsmeyaw/pharos-dns/pull/281))
- *(dnssec)* sign aliases and prove the right name ([#279](https://github.com/itsmeyaw/pharos-dns/pull/279))
- *(proto)* keep TTLs, legacy names and glue intact ([#255](https://github.com/itsmeyaw/pharos-dns/pull/255))

### Other

- fix CodeQL hang and integer alerts ([#212](https://github.com/itsmeyaw/pharos-dns/pull/212))

## [0.4.1](https://github.com/itsmeyaw/pharos-dns/compare/pharos-dnssec-v0.4.0...pharos-dnssec-v0.4.1) - 2026-12-27

### Other

- *(dnssec)* cite standards in code comments

## [0.3.0](https://github.com/itsmeyaw/pharos-dns/compare/pharos-dnssec-v0.2.0...pharos-dnssec-v0.3.0) - 2026-11-20

### Other

- *(test)* move large inline test modules to separate files

## [0.2.0](https://github.com/itsmeyaw/pharos-dns/compare/pharos-dnssec-v0.1.0...pharos-dnssec-v0.2.0) - 2026-11-18

### Added

- *(dnssec)* verify RFC 6605 ECDSA signatures

### Fixed

- *(dnssec)* reject URL-safe PEM alphabet
- *(dnssec)* accept RFC 7468 PEM text
- *(dnssec)* enforce RFC 3110 RSA key encoding
- *(dnssec)* tighten review tests and citations
- *(dnssec)* prepare signing keys before queries
- *(dnssec)* fail closed on incomplete denial proofs
- *(dnssec)* correct proof and response handling
- *(dnssec)* [**breaking**] reject unsafe signing algorithms
- *(dnssec)* canonicalize DNAME targets

### Other

- drop hand-written CHANGELOG.md stubs
- *(release)* add per-crate CHANGELOG.md for release-plz
- *(dnssec)* cite ECDSA verifier coverage
- *(dnssec)* assert parsed key identity
- *(dnssec)* format remediation changes
- *(dnssec)* cover RFC 6605 verifier bounds
- *(dnssec)* sign ECDSA and Ed25519 with aws-lc-rs
- *(dnssec)* assert algorithm 10 refusal
- *(dnssec)* record RFC behavior differences
- *(pharos-dnssec)* cite spec sections above protocol logic
- main into m2-query-plugins
