# Tahiti Rust Client

Official versioned Rust protocol client (`tahiti-client`) and protocol models
(`tahiti-protocol`) for the [Tahiti](https://github.com/petal-labs/tahiti)
agent sandbox.

## Protocol Version

- **Protocol version:** `1.9.0` (synced from `petal-labs/tahiti`, including bounded `ExecResult` on `execSandbox` with v1.6–1.8 `202 Accepted` compatibility).
- Extracted from `petal-labs/tahiti` at `0562492`. `protocol/openapi.yaml` and `protocol/fixtures/` are synced from `petal-labs/tahiti` for standalone conformance testing.

## TLS 1.3 and Post-Quantum Cryptography

`tahiti-client` uses `rustls` (`>= 0.23.49`) backed by `aws-lc-rs` (`ring` has been removed):

- **TLS 1.3 only:** Every connection enforces TLS 1.3 and explicit server root verification (`roots`), with optional mutual TLS (`ClientIdentity`). TLS 1.2 servers are rejected and `rustls/tls12` is not enabled.
- **256-bit cipher suites:** Built-in providers allow only `TLS13_AES_256_GCM_SHA384` and `TLS13_CHACHA20_POLY1305_SHA256`, aligned with `petal-labs/tahiti`'s `tahiti-tls` policy (`TLS13_AES_128_GCM_SHA256`-only servers are rejected).
- **Hybrid `X25519MLKEM768` by default:** `Client::new` prefers hybrid post-quantum key exchange (`X25519MLKEM768`) with automatic fallback to classical `X25519` when talking to older `ring`-based Tahiti services. Client and server can migrate independently.
- **Middlebox opt-out:** Callers behind legacy middleboxes that drop larger hybrid `ClientHello` records can opt out explicitly with `Client::new_with_key_exchange(..., KeyExchangePolicy::Classical)` (TLS 1.3 and 256-bit cipher suites remain enforced).
- **Crypto-agility:** Advanced callers can supply a custom `Arc<rustls::crypto::CryptoProvider>` via `Client::new_with_provider(...)` while keeping TLS 1.3, explicit roots, mTLS, and `http/1.1` ALPN enforced.

### Build Requirements and Licensing (`aws-lc-sys`)

- `aws-lc-rs` / `aws-lc-sys` compiles C/assembly code. Standard Linux/macOS targets build with a C compiler and `cmake` (or prebuilt bindings where supported); cross-compilation, musl, and Windows targets require a compatible C/CMake toolchain (see [`aws-lc-rs` build requirements](https://aws.github.io/aws-lc-rs/requirements/index.html)).
- `aws-lc-rs` and `aws-lc-sys` are covered by the permissive licenses (`Apache-2.0`, `ISC`, `MIT`, `BSD-3-Clause`) allowed in [`deny.toml`](deny.toml).

## Verification

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
./scripts/check-tls-policy.sh
```
