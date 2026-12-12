## Summary

<!-- Explain what changed, why it changed, and its effect on callers. -->

Closes #

## Verification

<!-- List the exact commands used to validate this change. -->

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- [ ] `cargo clippy --workspace --all-targets --all-features --no-deps -- -Funsafe-code`
- [ ] `cargo test --workspace --all-targets --all-features`
- [ ] `./scripts/check-tls-policy.sh`

## Checklist

- [ ] The change is focused and described clearly.
- [ ] New behavior and error paths are covered by tests.
- [ ] `README.md` and `CHANGELOG.md` are updated where needed.
- [ ] No `unsafe` Rust, `ring`, `rustls/tls12`, or `dangerous()` verifiers were introduced.
- [ ] No secrets, credentials, or sensitive data are included.
- [ ] Any breaking changes or semver impact are documented.
