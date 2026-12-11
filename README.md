# Tahiti Rust Client

Official versioned Rust protocol client (`tahiti-client`) and protocol models
(`tahiti-protocol`) for the [Tahiti](https://github.com/petal-labs/tahiti)
agent sandbox.

## Protocol Version

- **Protocol version:** `1.9.0` (synced from `petal-labs/tahiti`, including bounded `ExecResult` on `execSandbox` with v1.6–1.8 `202 Accepted` compatibility).
- Extracted from `petal-labs/tahiti` at `0562492`. `protocol/openapi.yaml` and `protocol/fixtures/` are synced from `petal-labs/tahiti` for standalone conformance testing.

## Verification

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
```
