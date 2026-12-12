# Security Policy

Security is a primary goal of the Tahiti Rust client (`tahiti-client` and `tahiti-protocol`). This document explains how to report a vulnerability and summarizes the client's enforced security invariants.

## Supported Versions

We provide security fixes for the latest release and the `main` branch.

| Version | Supported |
| --- | --- |
| `main` / latest `0.x` | Yes |
| Earlier snapshots | No |

## Reporting a Vulnerability

**Do not open a public GitHub issue for a security vulnerability.**

Report vulnerabilities privately through GitHub Security Advisories:

1. Open the **Security** tab in `petal-labs/tahiti-client-rust`.
2. Select **Report a vulnerability**.
3. Describe the affected crate or component, reproduction steps, and security impact.

For vulnerabilities in the Tahiti control-plane service, guest helper, or sandbox isolation rather than this Rust client, report them through GitHub Security Advisories in [`petal-labs/tahiti`](https://github.com/petal-labs/tahiti/security/advisories/new).

Include a minimal proof of concept if you can. Do not test against systems you do not own.

## Response Process

- **Acknowledgment:** We aim to acknowledge your report within 3 business days.
- **Triage:** We confirm the issue, assess severity, and agree on a fix timeline with you.
- **Fix and disclosure:** We develop a fix in a private branch, publish a patched release, and credit you in the advisory if you wish.

## Security Invariants

`tahiti-client` and `tahiti-protocol` enforce the following transport and contract invariants:

- **TLS 1.3 only with hybrid post-quantum key exchange:** Connections enforce TLS 1.3 via `rustls` + `aws-lc-rs`, restrict built-in cipher suites to 256-bit suites (`TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`), and prefer hybrid `X25519MLKEM768` by default (with an explicit `KeyExchangePolicy::Classical` opt-out for legacy middleboxes).
- **Explicit trust anchors and mutual TLS:** Callers must supply explicit CA root certificates (`roots`); ambient OS trust stores are never used implicitly, and `dangerous()` certificate verifiers are forbidden in library code.
- **Strict closed schemas and version fencing:** Requests are validated locally before sending, models reject unknown fields (`#[serde(deny_unknown_fields)]`), response sizes are strictly bounded, and negotiated minor versions are checked against required security guarantees (such as lease fencing).
- **Redacted errors and no `unsafe` Rust:** The workspace sets `unsafe_code = "forbid"`, and `ClientError` / `Debug` implementations never echo secrets, private keys, or untrusted request/response bodies.
