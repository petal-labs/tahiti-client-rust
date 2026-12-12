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

## Usage

Add `tahiti-client`, `tahiti-protocol`, `rustls-pki-types`, and `tokio` to your `Cargo.toml`, then construct a mutual-TLS `Client` with the Tahiti server CA certificate and your workload identity:

```rust
use std::time::Duration;

use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use tahiti_client::{Client, ClientIdentity, IdempotencyKey};
use tahiti_protocol::{
    ExecRequest, ProtocolVersion, SandboxSpec, SandboxState,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = CertificateDer::from_pem_file("/path/to/tahiti-ca.pem")?;
    let chain = CertificateDer::pem_file_iter("/path/to/client.crt")?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file("/path/to/client.key")?;

    let client = Client::new(
        "https://tahiti.example.internal:8443",
        &[root],
        Some(ClientIdentity::new(chain, key)),
    )?
    .with_timeout(Duration::from_secs(60));

    let key = IdempotencyKey::new("claim-demo-1")?;
    let spec = SandboxSpec {
        version: ProtocolVersion::current(),
        sandbox_id: "demo-1".to_owned(),
        image: "ghcr.io/petal-labs/tahiti-guest@sha256:...".to_owned(),
        scopes: vec!["process.exec".to_owned()],
    };

    // Acquire the sandbox and replay with the same IdempotencyKey until Ready.
    let mut claim = client.create_sandbox(&key, &spec).await?;
    while claim.state == SandboxState::Pending {
        tokio::time::sleep(Duration::from_secs(2)).await;
        claim = client.create_sandbox(&key, &spec).await?;
    }

    // Run a command under the acquired lease (v1.9 returns bounded output).
    let result = client
        .exec(
            &claim.lease_id,
            &ExecRequest {
                version: ProtocolVersion::current(),
                sandbox_id: claim.sandbox_id.clone(),
                argv: vec!["/bin/echo".to_owned(), "hello from tahiti".to_owned()],
                cwd: None,
                timeout_ms: 10_000,
                scopes: vec!["process.exec".to_owned()],
            },
        )
        .await?;
    if let Some(exec) = result {
        println!("{}", String::from_utf8_lossy(&exec.decoded_stdout()?));
    }

    // Always release the sandbox using the same IdempotencyKey.
    client.release_sandbox(&key, &claim.sandbox_id).await?;
    Ok(())
}
```

For networks with legacy middleboxes that drop larger hybrid `X25519MLKEM768` `ClientHello` records, replace `Client::new(...)` with:

```rust
use tahiti_client::{Client, KeyExchangePolicy};

let client = Client::new_with_key_exchange(
    "https://tahiti.example.internal:8443",
    &[root],
    Some(ClientIdentity::new(chain, key)),
    KeyExchangePolicy::Classical,
)?;
```

A complete runnable example covering directory creation, SHA-256 file writes, reads, listings, command execution, lease renewal, and cleanup lives in [`crates/tahiti-client/examples/basic.rs`](crates/tahiti-client/examples/basic.rs):

```sh
TAHITI_URL=https://localhost:8443 \
TAHITI_CA_CERT=/path/to/ca.pem \
TAHITI_CLIENT_CERT=/path/to/client.crt \
TAHITI_CLIENT_KEY=/path/to/client.key \
TAHITI_IMAGE=ghcr.io/petal-labs/tahiti-guest@sha256:... \
  cargo run -p tahiti-client --example basic
```

## Verification

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
./scripts/check-tls-policy.sh
```

## Contributing & Security

- See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) for development setup and contribution guidelines.
- Report security vulnerabilities privately following [`SECURITY.md`](SECURITY.md).

## License

Licensed under the [MIT License](LICENSE).
