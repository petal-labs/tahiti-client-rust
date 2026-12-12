# Contributing to Tahiti Rust Client

Thank you for your interest in `tahiti-client-rust`. This guide explains how to set up your environment, make changes, and open a pull request.

## Code of Conduct

Follow the rules in [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) in all issues, pull requests, and discussions.

## Prerequisites

Install these tools before you start:

- **Rustup** — Cargo selects the pinned Rust toolchain from [`rust-toolchain.toml`](rust-toolchain.toml).
- **C compiler and CMake** — Required to build `aws-lc-sys` on targets without prebuilt artifacts.
- **`cargo-deny`** *(optional locally, enforced in CI)* — Install the pinned dependency policy tool and RustSec database:

```sh
cargo install cargo-deny --version 0.20.2 --locked
git clone https://github.com/RustSec/advisory-db.git .advisory-db/advisory-db-3157b0e258782691
git -C .advisory-db/advisory-db-3157b0e258782691 checkout 9af89d8dc6de67777f9d58b78106c8add835ea2b
cargo fetch --locked
```

## Workflow

1. Create a branch from an up-to-date `main`.
   - Issue work: `feature/issue-<number>-<short-slug>`
   - Bug fix: `fix/<short-slug>`
   - Documentation: `docs/<short-slug>`
2. Write failing tests first when fixing bugs or adding behavior, then make the smallest passing change.
3. Make small, focused commits with semantic messages, such as `feat(client): ...`, `fix(protocol): ...`, or `docs(client): ...`.
4. Run all verification checks before pushing.
5. Open a pull request against `main` and wait for CI checks to pass.

## Security Coding Rules

Every pull request must follow these rules:

- **No `unsafe` Rust.** The workspace sets `unsafe_code = "forbid"`.
- **Fail closed.** Reject unknown fields, invalid inputs, empty or invalid roots, invalid providers, and malformed or oversized responses.
- **Keep schemas closed.** Use `#[serde(deny_unknown_fields)]` on every external protocol struct.
- **Enforce TLS 1.3 and `aws-lc-rs`.** Do not reintroduce `ring`, enable `rustls/tls12`, or use `dangerous()` certificate verifiers in production code.
- **Do not log secrets or payloads.** Never expose private keys, credentials, or untrusted request/response bodies in `Display`, `Debug`, errors, or logs.

## Checks

Run these commands from the repository root:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --workspace --all-targets --all-features --no-deps -- -Funsafe-code
cargo test --workspace --all-targets --all-features
./scripts/check-tls-policy.sh
```

If you have `cargo-deny` and the pinned RustSec database set up locally, also run:

```sh
cargo deny --offline --locked --all-features check advisories bans licenses sources
```

## Protocol Changes

The canonical Tahiti HTTP protocol lives in [`petal-labs/tahiti`](https://github.com/petal-labs/tahiti). Do not change `protocol/openapi.yaml` or `protocol/fixtures/` independently here; update them upstream in `petal-labs/tahiti` first, then sync `protocol/`, `crates/tahiti-protocol`, and `crates/tahiti-client` to match.

## License

By contributing to `tahiti-client-rust`, you agree that your contributions are licensed under the MIT License in [`LICENSE`](LICENSE).
