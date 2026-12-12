# Changelog

All notable changes to `tahiti-client-rust` are documented in this file.

## [Unreleased]

### Added
- `KeyExchangePolicy` (`Hybrid` default, `Classical` opt-out for legacy middleboxes) and `crypto_provider(KeyExchangePolicy)` helper in `tahiti-client`.
- `Client::new_with_key_exchange` and `Client::new_with_provider` constructors for middlebox fallback and cryptographic agility while preserving TLS 1.3, explicit root trust, mTLS, and `http/1.1` ALPN invariants.
- TLS 1.3 and hybrid PQC conformance tests covering `X25519MLKEM768` negotiation, classical `X25519` fallback against legacy servers, `KeyExchangePolicy::Classical` opt-out, 256-bit cipher-suite enforcement (`TLS13_AES_128_GCM_SHA256` rejection), and TLS 1.2 server rejection.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`), `deny.toml`, and `scripts/check-tls-policy.sh`.

### Changed
- Migrated `tahiti-client` (`rustls >= 0.23.49`, `tokio-rustls`, and dev `rcgen`) from `ring` to `aws-lc-rs`, removing `ring` from `Cargo.toml` and the active dependency graph.
- Enabled hybrid `X25519MLKEM768` key exchange by default (with automatic `X25519` fallback) and restricted TLS 1.3 cipher suites to 256-bit suites (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`).
- Pinned test certificate generation in `tests/support` to `rcgen::PKCS_ECDSA_P384_SHA384` and explicit `ServerConfig::builder_with_provider` / `WebPkiClientVerifier::builder_with_provider`.
- Protocol version remains unchanged at `1.9.0`.

### Semver and Compatibility Notes
- **API compatibility:** Existing public API signatures (`Client::new`, `ClientIdentity`, `IdempotencyKey`, `ClientError`, and all protocol operation methods) are unchanged; new APIs are purely additive.
- **Build & behavioral impact:** Because `aws-lc-sys` introduces a C/CMake build dependency (which can affect cross-compilation, musl, and Windows consumers) and `TLS13_AES_128_GCM_SHA256`-only servers are now rejected, release this change as at least a minor version bump (`0.2.0` pre-1.0) and verify target-matrix builds before publishing.
