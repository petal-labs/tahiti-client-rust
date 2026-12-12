#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT_DIR

fail() {
  printf 'TLS policy check failed: %s\n' "$1" >&2
  exit 1
}

# 1. No workspace manifest may enable rustls/tls12 or ring.
if grep -Eq 'tls12|"ring"|^ring[[:space:]]*=' "${ROOT_DIR}"/crates/*/Cargo.toml; then
  fail 'a workspace Cargo.toml enables tls12 or ring'
fi

# 2. No ring crate may be active in the dependency graph on any target or feature.
ring_tree="$(cargo tree --manifest-path "${ROOT_DIR}/Cargo.toml" --locked --offline --all-features --target all -i ring 2>/dev/null || true)"
if [[ -n "${ring_tree}" ]]; then
  printf '%s\n' "${ring_tree}" >&2
  fail 'ring crate is active in the workspace dependency graph'
fi

# 3. No deprecated rustls::crypto::ring references anywhere in crates/.
if grep -R -Eq 'crypto::ring' "${ROOT_DIR}/crates"; then
  fail 'deprecated rustls::crypto::ring reference found in crates/'
fi

# 4. Production crypto provider construction must stay isolated to tls.rs.
provider_hits="$(grep -R -l -E 'crypto::aws_lc_rs' "${ROOT_DIR}"/crates/*/src || true)"
if [[ "${provider_hits}" != "${ROOT_DIR}/crates/tahiti-client/src/tls.rs" ]]; then
  fail "crypto::aws_lc_rs found outside crates/tahiti-client/src/tls.rs: ${provider_hits}"
fi

# 5. No implicit protocol versions, providerless rustls builders, or implicit rcgen keygen.
if grep -R -Eq 'with_safe_default_protocol_versions|(ServerConfig|ClientConfig)::builder\(|KeyPair::generate\(' "${ROOT_DIR}/crates"; then
  fail 'implicit protocol versions, providerless rustls builder, or implicit rcgen::KeyPair::generate() found in crates/'
fi

# 6. No dangerous() verifiers in production code.
if grep -R -Eq 'dangerous\(' "${ROOT_DIR}"/crates/*/src; then
  fail 'dangerous() verifier found in production source'
fi

# 7. Cargo feature unification must not pull in rustls/tls12 or rustls/ring.
tree_output="$(cargo tree --manifest-path "${ROOT_DIR}/Cargo.toml" --locked --offline -p tahiti-client -e features -i rustls)"
if grep -Fq 'rustls feature "tls12"' <<<"${tree_output}"; then
  printf '%s\n' "${tree_output}" >&2
  fail 'tahiti-client enables rustls/tls12 via feature unification'
fi
if grep -Fq 'rustls feature "ring"' <<<"${tree_output}"; then
  printf '%s\n' "${tree_output}" >&2
  fail 'tahiti-client enables rustls/ring via feature unification'
fi
if ! grep -Eq 'rustls feature "(aws-lc-rs|aws_lc_rs)"' <<<"${tree_output}"; then
  printf '%s\n' "${tree_output}" >&2
  fail 'tahiti-client does not enable rustls aws-lc-rs feature'
fi

printf 'TLS policy check passed (aws-lc-rs only, no ring, no rustls/tls12)\n'
