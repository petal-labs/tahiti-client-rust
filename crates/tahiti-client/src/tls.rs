//! TLS 1.3 and post-quantum cryptographic policy for `tahiti-client`.
//!
//! Aligned with `tahiti-tls` (`petal-labs/tahiti#213`, `#214`):
//! - Uses `aws-lc-rs` as the sole built-in `rustls` cryptographic provider.
//! - Restricts TLS 1.3 cipher suites to 256-bit suites
//!   (`TLS13_AES_256_GCM_SHA384` and `TLS13_CHACHA20_POLY1305_SHA256`).
//! - Prefers hybrid `X25519MLKEM768` key exchange by default, with automatic
//!   classical fallback against older servers and an explicit
//!   [`KeyExchangePolicy::Classical`] opt-out for legacy middleboxes that drop
//!   larger post-quantum `ClientHello` records.

use std::sync::Arc;

use rustls::{
    CipherSuite, NamedGroup, SupportedCipherSuite,
    crypto::{CryptoProvider, SupportedKxGroup},
};

/// Ordered 256-bit TLS 1.3 cipher suites permitted for Tahiti endpoints.
const INTERNAL_CIPHER_SUITES: [CipherSuite; 2] = [
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// Classical key-exchange groups permitted under [`KeyExchangePolicy::Classical`].
const CLASSICAL_KX_GROUPS: [NamedGroup; 3] = [
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

/// Key-exchange group policy applied to a TLS 1.3 [`CryptoProvider`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum KeyExchangePolicy {
    /// Prefer hybrid post-quantum key exchange (`X25519MLKEM768`), falling back
    /// automatically to classical groups when the server does not offer ML-KEM.
    #[default]
    Hybrid,
    /// Offer only classical key-exchange groups (`X25519`, `secp256r1`,
    /// `secp384r1`), omitting `X25519MLKEM768`. Intended only as an explicit
    /// opt-out for networks with legacy middleboxes that drop larger hybrid
    /// `ClientHello` records.
    Classical,
}

/// Returns the `aws-lc-rs` [`CryptoProvider`] configured with Tahiti's 256-bit
/// TLS 1.3 cipher suites and the requested [`KeyExchangePolicy`].
#[must_use]
pub fn crypto_provider(policy: KeyExchangePolicy) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = select_cipher_suites(&provider.cipher_suites);
    provider.kx_groups = select_kx_groups(policy, provider.kx_groups);
    Arc::new(provider)
}

fn select_cipher_suites(available: &[SupportedCipherSuite]) -> Vec<SupportedCipherSuite> {
    INTERNAL_CIPHER_SUITES
        .iter()
        .filter_map(|target| {
            available
                .iter()
                .find(|candidate| candidate.suite() == *target)
                .copied()
        })
        .collect()
}

fn select_kx_groups(
    policy: KeyExchangePolicy,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Vec<&'static dyn SupportedKxGroup> {
    match policy {
        KeyExchangePolicy::Hybrid => {
            let mut hybrid = Vec::with_capacity(groups.len());
            let mut rest = Vec::with_capacity(groups.len());
            for group in groups {
                if group.name() == NamedGroup::X25519MLKEM768 {
                    hybrid.push(group);
                } else {
                    rest.push(group);
                }
            }
            hybrid.extend(rest);
            hybrid
        }
        KeyExchangePolicy::Classical => groups
            .into_iter()
            .filter(|group| CLASSICAL_KX_GROUPS.contains(&group.name()))
            .collect(),
    }
}
