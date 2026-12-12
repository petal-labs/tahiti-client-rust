mod support;

use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::{
    CipherSuite, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, SupportedKxGroup},
    server::WebPkiClientVerifier,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tahiti_client::{Client, ClientErrorKind, ClientIdentity, KeyExchangePolicy, crypto_provider};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Negotiated {
    version: Option<ProtocolVersion>,
    cipher_suite: Option<CipherSuite>,
    kx_group: Option<NamedGroup>,
}

struct InspectServer {
    url: String,
    root: CertificateDer<'static>,
    authority: rcgen::Issuer<'static, rcgen::KeyPair>,
    negotiated: Arc<Mutex<Vec<Negotiated>>>,
}

impl InspectServer {
    async fn start(provider: Arc<CryptoProvider>, require_client_auth: bool) -> Self {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("ca key");
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
        let root = ca_cert.der().clone();
        let authority = rcgen::Issuer::new(ca_params, ca_key);

        let leaf_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("leaf key");
        let leaf_cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("leaf params")
            .signed_by(&leaf_key, &authority)
            .expect("leaf cert");

        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3");
        let builder = if require_client_auth {
            let mut roots = RootCertStore::empty();
            roots.add(root.clone()).expect("root");
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .expect("client verifier");
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let mut config = builder
            .with_single_cert(
                vec![leaf_cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("server config");
        config.alpn_protocols = vec![b"http/1.1".to_vec()];

        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let negotiated = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&negotiated);

        let lease_body = lease_response_body();
        tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let recorded = Arc::clone(&recorded);
                let lease_body = lease_body.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let conn = stream.get_ref().1;
                    recorded.lock().expect("lock").push(Negotiated {
                        version: conn.protocol_version(),
                        cipher_suite: conn.negotiated_cipher_suite().map(|s| s.suite()),
                        kx_group: conn
                            .negotiated_key_exchange_group()
                            .map(SupportedKxGroup::name),
                    });
                    let service = service_fn(move |_req: Request<Incoming>| {
                        let body = lease_body.clone();
                        async move {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .header("tahiti-protocol-version", "1.9")
                                    .body(Full::new(body))
                                    .expect("response"),
                            )
                        }
                    });
                    let _served = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });

        Self {
            url: format!("https://localhost:{port}"),
            root,
            authority,
            negotiated,
        }
    }

    fn client_identity(&self) -> ClientIdentity {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).expect("client key");
        let cert = rcgen::CertificateParams::new(vec!["petalflow.test".to_owned()])
            .expect("client params")
            .signed_by(&key, &self.authority)
            .expect("client cert");
        ClientIdentity::new(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    fn take_negotiated(&self) -> Vec<Negotiated> {
        std::mem::take(&mut *self.negotiated.lock().expect("lock"))
    }
}

fn lease_response_body() -> Bytes {
    let fixture = support::fixtures()
        .into_iter()
        .find(|(name, _)| name == "get-lease")
        .expect("get-lease fixture")
        .1;
    Bytes::from(serde_json::to_vec(&fixture["response"]["json"]).expect("lease json"))
}

fn provider_with_only_suite(suite: CipherSuite) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .cipher_suites
        .retain(|candidate| candidate.suite() == suite);
    assert_eq!(provider.cipher_suites.len(), 1, "expected suite {suite:?}");
    Arc::new(provider)
}

/// Builds a TLS 1.2 `ServerHello` record (version 0x0303, no TLS 1.3
/// `supported_versions` extension).
fn tls12_server_hello() -> Vec<u8> {
    let mut body = Vec::new();
    // server_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte random
    body.extend_from_slice(&[0x11; 32]);
    // session_id length = 0
    body.push(0x00);
    // cipher_suite: TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (0xc02c)
    body.extend_from_slice(&[0xc0, 0x2c]);
    // compression_method = 0
    body.push(0x00);

    let mut handshake = Vec::new();
    handshake.push(0x02); // ServerHello
    let body_len = u32::try_from(body.len()).expect("body len");
    handshake.extend_from_slice(&body_len.to_be_bytes()[1..4]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.extend_from_slice(&[0x16, 0x03, 0x03]);
    let rec_len = u16::try_from(handshake.len()).expect("rec len");
    record.extend_from_slice(&rec_len.to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Extracts all version codes from the TLS `supported_versions` (0x002b)
/// extension in a `ClientHello` TLS record.
fn parse_client_hello_supported_versions(record: &[u8]) -> Vec<u16> {
    assert!(record.len() > 9 && record[0] == 0x16 && record[5] == 0x01);
    let hs_len = ((record[6] as usize) << 16) | ((record[7] as usize) << 8) | (record[8] as usize);
    let body = &record[9..9 + hs_len];

    let mut offset = 2 + 32; // legacy_version + random
    let session_id_len = body[offset] as usize;
    offset += 1 + session_id_len;
    let cipher_suites_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
    offset += 2 + cipher_suites_len;
    let compression_len = body[offset] as usize;
    offset += 1 + compression_len;
    let extensions_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
    offset += 2;
    let end = offset + extensions_len;

    while offset + 4 <= end {
        let ext_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let ext_len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        offset += 4;
        if ext_type == 0x002b {
            let list_len = body[offset] as usize;
            let list = &body[offset + 1..offset + 1 + list_len];
            return list
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect();
        }
        offset += ext_len;
    }
    Vec::new()
}

#[test]
fn crypto_provider_policies_enforce_256_bit_suites_and_kx_ordering() {
    let hybrid = crypto_provider(KeyExchangePolicy::Hybrid);
    let hybrid_suites: Vec<CipherSuite> = hybrid
        .cipher_suites
        .iter()
        .map(rustls::SupportedCipherSuite::suite)
        .collect();
    assert_eq!(
        hybrid_suites,
        vec![
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ]
    );
    assert_eq!(
        hybrid.kx_groups.first().map(|group| group.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert!(
        hybrid
            .kx_groups
            .iter()
            .any(|group| group.name() == NamedGroup::X25519),
        "hybrid policy must retain classical fallback groups"
    );

    let classical = crypto_provider(KeyExchangePolicy::Classical);
    let classical_suites: Vec<CipherSuite> = classical
        .cipher_suites
        .iter()
        .map(rustls::SupportedCipherSuite::suite)
        .collect();
    assert_eq!(classical_suites, hybrid_suites);
    assert!(
        classical
            .kx_groups
            .iter()
            .all(|group| group.name() != NamedGroup::X25519MLKEM768),
        "classical policy must never offer X25519MLKEM768"
    );
    let classical_groups: Vec<NamedGroup> = classical
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    assert_eq!(
        classical_groups,
        vec![
            NamedGroup::secp384r1,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
        ]
    );
}

#[tokio::test]
async fn default_client_negotiates_x25519_mlkem768_and_256_bit_suite_with_aws_lc_rs_server() {
    let server = InspectServer::start(crypto_provider(KeyExchangePolicy::Hybrid), true).await;
    let client = Client::new(
        &server.url,
        std::slice::from_ref(&server.root),
        Some(server.client_identity()),
    )
    .expect("client");

    let lease = client.get_lease("lease_01").await.expect("mTLS call");
    assert_eq!(lease.lease_id, "lease_01");

    let negotiated = server.take_negotiated();
    assert_eq!(negotiated.len(), 1);
    assert_eq!(negotiated[0].version, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(negotiated[0].kx_group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(
        negotiated[0].cipher_suite,
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
}

#[tokio::test]
async fn default_client_accepts_chacha20_and_rejects_aes_128_gcm_only_server() {
    let chacha_server = InspectServer::start(
        provider_with_only_suite(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
        false,
    )
    .await;
    let client = Client::new(
        &chacha_server.url,
        std::slice::from_ref(&chacha_server.root),
        None,
    )
    .expect("client");
    client.get_lease("lease_01").await.expect("chacha20 call");
    let negotiated = chacha_server.take_negotiated();
    assert_eq!(negotiated.len(), 1);
    assert_eq!(
        negotiated[0].cipher_suite,
        Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
    );
    assert_eq!(negotiated[0].kx_group, Some(NamedGroup::X25519MLKEM768));

    let aes128_server = InspectServer::start(
        provider_with_only_suite(CipherSuite::TLS13_AES_128_GCM_SHA256),
        false,
    )
    .await;
    let client = Client::new(
        &aes128_server.url,
        std::slice::from_ref(&aes128_server.root),
        None,
    )
    .expect("client");
    let error = client
        .get_lease("lease_01")
        .await
        .expect_err("AES-128-GCM-only server must be rejected");
    assert_eq!(error.kind(), ClientErrorKind::Transport);
    assert_eq!(aes128_server.take_negotiated(), []);
}

#[tokio::test]
async fn default_client_falls_back_to_x25519_against_classical_only_legacy_server() {
    // Simulates a legacy ring-based Tahiti server offering classical X25519 without ML-KEM.
    let mut legacy_provider = (*crypto_provider(KeyExchangePolicy::Classical)).clone();
    legacy_provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519);
    assert_eq!(legacy_provider.kx_groups.len(), 1);

    let server = InspectServer::start(Arc::new(legacy_provider), true).await;
    let client = Client::new(
        &server.url,
        std::slice::from_ref(&server.root),
        Some(server.client_identity()),
    )
    .expect("client");

    let lease = client
        .get_lease("lease_01")
        .await
        .expect("fallback to X25519 must succeed");
    assert_eq!(lease.lease_id, "lease_01");

    let negotiated = server.take_negotiated();
    assert_eq!(negotiated.len(), 1);
    assert_eq!(negotiated[0].version, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(negotiated[0].kx_group, Some(NamedGroup::X25519));
    assert_eq!(
        negotiated[0].cipher_suite,
        Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
    );
}

#[tokio::test]
async fn classical_key_exchange_opt_out_negotiates_classical_group_against_hybrid_server() {
    let server = InspectServer::start(crypto_provider(KeyExchangePolicy::Hybrid), true).await;
    let client = Client::new_with_key_exchange(
        &server.url,
        std::slice::from_ref(&server.root),
        Some(server.client_identity()),
        KeyExchangePolicy::Classical,
    )
    .expect("classical client");

    let lease = client
        .get_lease("lease_01")
        .await
        .expect("classical opt-out call");
    assert_eq!(lease.lease_id, "lease_01");

    let negotiated = server.take_negotiated();
    assert_eq!(negotiated.len(), 1);
    assert_eq!(negotiated[0].version, Some(ProtocolVersion::TLSv1_3));
    assert!(
        matches!(
            negotiated[0].kx_group,
            Some(NamedGroup::secp384r1 | NamedGroup::X25519 | NamedGroup::secp256r1)
        ),
        "expected classical kx group, got {:?}",
        negotiated[0].kx_group
    );
    assert_ne!(negotiated[0].kx_group, Some(NamedGroup::X25519MLKEM768));
}

#[tokio::test]
async fn tls12_only_server_is_rejected_and_client_offers_only_tls13() {
    let tls = support::Tls::bind(false).await;
    for policy in [KeyExchangePolicy::Hybrid, KeyExchangePolicy::Classical] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (versions_tx, versions_rx) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            let (mut stream, _peer) = listener.accept().await.expect("accept");
            let mut header = [0_u8; 5];
            stream.read_exact(&mut header).await.expect("record header");
            let rec_len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut record = Vec::with_capacity(5 + rec_len);
            record.extend_from_slice(&header);
            record.resize(5 + rec_len, 0);
            stream
                .read_exact(&mut record[5..])
                .await
                .expect("record body");

            let versions = parse_client_hello_supported_versions(&record);
            let _ = versions_tx.send(versions);

            let _ = stream.write_all(&tls12_server_hello()).await;
            let _ = stream.flush().await;
            // Hold briefly so the client receives and rejects the ServerHello.
            let mut drain = [0_u8; 64];
            let _ = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut drain)).await;
        });

        let client = Client::new_with_key_exchange(
            &format!("https://localhost:{port}"),
            std::slice::from_ref(&tls.root),
            None,
            policy,
        )
        .expect("client")
        .with_timeout(Duration::from_secs(5));

        let error = client
            .get_lease("lease_01")
            .await
            .expect_err("TLS 1.2 server must be rejected");
        assert_eq!(error.kind(), ClientErrorKind::Transport);

        let offered = versions_rx.await.expect("client hello captured");
        assert_eq!(
            offered,
            vec![0x0304],
            "client for {policy:?} must advertise only TLS 1.3 (0x0304)"
        );
    }
}

#[tokio::test]
async fn new_with_provider_supports_custom_provider_and_rejects_invalid_provider() {
    let server = InspectServer::start(crypto_provider(KeyExchangePolicy::Hybrid), false).await;

    let custom = Client::new_with_provider(
        &server.url,
        std::slice::from_ref(&server.root),
        None,
        crypto_provider(KeyExchangePolicy::Hybrid),
    )
    .expect("custom provider client");
    custom.get_lease("lease_01").await.expect("custom call");
    let negotiated = server.take_negotiated();
    assert_eq!(negotiated.len(), 1);
    assert_eq!(negotiated[0].kx_group, Some(NamedGroup::X25519MLKEM768));

    let mut empty_suites = (*crypto_provider(KeyExchangePolicy::Hybrid)).clone();
    empty_suites.cipher_suites.clear();
    let error = Client::new_with_provider(
        &server.url,
        std::slice::from_ref(&server.root),
        None,
        Arc::new(empty_suites),
    )
    .expect_err("provider without TLS 1.3 suites must fail");
    assert_eq!(error.kind(), ClientErrorKind::InvalidRequest);

    let mut empty_kx = (*crypto_provider(KeyExchangePolicy::Hybrid)).clone();
    empty_kx.kx_groups.clear();
    let error = Client::new_with_provider(
        &server.url,
        std::slice::from_ref(&server.root),
        None,
        Arc::new(empty_kx),
    )
    .expect_err("provider without kx groups must fail");
    assert_eq!(error.kind(), ClientErrorKind::InvalidRequest);
}
