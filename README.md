# Tahiti Rust Client

Official versioned Rust protocol client (`tahiti-client`) and protocol models
(`tahiti-protocol`) for the [Tahiti](https://github.com/petal-labs/tahiti)
agent sandbox.

## Provenance

Extracted from `petal-labs/tahiti` at commit `0562492d61a921fb3810b6c784de6890c354334f` (`0562492`, protocol `v1.8.0`).
`protocol/openapi.yaml` and `protocol/fixtures/` are synced from `petal-labs/tahiti`
for standalone conformance testing.

## Verification

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
```
