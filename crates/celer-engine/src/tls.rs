use celer_core::{CelerError, TlsConfig, TlsVersion};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::sync::Arc;
use tokio_rustls::TlsConnector;
use url::Url;

/// Builds a `RootCertStore` seeded with `webpki_roots` plus any custom `--cacert` PEM bundle.
pub fn load_root_cert_store(tls_cfg: &TlsConfig) -> Result<RootCertStore, CelerError> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca_path) = &tls_cfg.cacert {
        let certs = CertificateDer::pem_file_iter(ca_path)
            .map_err(|e| {
                CelerError::InvalidConfig(format!(
                    "failed to read --cacert '{}': {e}",
                    ca_path.display()
                ))
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                CelerError::InvalidConfig(format!(
                    "failed to parse PEM certificate in '{}': {e}",
                    ca_path.display()
                ))
            })?;
        if certs.is_empty() {
            return Err(CelerError::InvalidConfig(format!(
                "no PEM certificates found in --cacert '{}'",
                ca_path.display()
            )));
        }
        let (added, _ignored) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(CelerError::InvalidConfig(format!(
                "no valid X.509 certificates could be added from --cacert '{}'",
                ca_path.display()
            )));
        }
    }
    Ok(roots)
}

/// Pre-built TLS connector and SNI `ServerName` backed by `rustls` + `aws-lc-rs`.
#[derive(Clone)]
pub struct TlsContext {
    pub connector: TlsConnector,
    pub server_name: ServerName<'static>,
}

impl TlsContext {
    /// Builds a `TlsContext` for `url` using `aws-lc-rs` hardware-accelerated crypto and optional ALPN.
    pub fn build(
        url: &Url,
        tls_cfg: &TlsConfig,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Self, CelerError> {
        let mut base_provider = rustls::crypto::aws_lc_rs::default_provider();
        // Prefer AES-128-GCM-SHA256 before AES-256-GCM-SHA384 for TLS 1.3 (10 vs 14 AES-NI rounds,
        // matching OpenSSL/browser defaults while preserving full AEAD security and fallback order).
        let mut suites = Vec::with_capacity(base_provider.cipher_suites.len());
        if let Some(aes128) = base_provider
            .cipher_suites
            .iter()
            .copied()
            .find(|s| s.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
        {
            suites.push(aes128);
            for s in base_provider.cipher_suites {
                if s.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 {
                    suites.push(s);
                }
            }
            base_provider.cipher_suites = suites;
        }
        // Prefer X25519 first for compact 32-byte TLS 1.3 ClientHello key shares (matching
        // OpenSSL/oha/wrk/h2load defaults while keeping post-quantum & NIST groups as fallback).
        if let Some(pos) = base_provider
            .kx_groups
            .iter()
            .position(|g| g.name() == rustls::NamedGroup::X25519)
            && pos > 0
        {
            let x25519 = base_provider.kx_groups.remove(pos);
            base_provider.kx_groups.insert(0, x25519);
        }
        let provider: Arc<CryptoProvider> = Arc::new(base_provider);

        let versions: Vec<&'static rustls::SupportedProtocolVersion> =
            match (tls_cfg.min_version, tls_cfg.max_version) {
                (Some(TlsVersion::Tls13), Some(TlsVersion::Tls12)) => {
                    return Err(CelerError::InvalidConfig(
                        "invalid TLS version bounds: min_version (TLS 1.3) exceeds max_version (TLS 1.2)"
                            .into(),
                    ));
                }
                (Some(TlsVersion::Tls13), _) => vec![&rustls::version::TLS13],
                (_, Some(TlsVersion::Tls12)) => vec![&rustls::version::TLS12],
                _ => vec![&rustls::version::TLS13, &rustls::version::TLS12],
            };

        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&versions)
            .map_err(|e| CelerError::InvalidConfig(format!("invalid TLS protocol config: {e}")))?;

        let mut config = if tls_cfg.insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
                .with_no_client_auth()
        } else {
            let roots = load_root_cert_store(tls_cfg)?;
            builder.with_root_certificates(roots).with_no_client_auth()
        };

        config.alpn_protocols = alpn_protocols;

        if tls_cfg.session_resumption {
            config.resumption = Resumption::in_memory_sessions(1024);
        } else {
            config.resumption = Resumption::disabled();
        }

        let host_str = tls_cfg
            .sni
            .as_deref()
            .or_else(|| url.host_str())
            .ok_or_else(|| CelerError::InvalidConfig(format!("URL '{url}' missing host for SNI")))?
            .trim_start_matches('[')
            .trim_end_matches(']');

        let server_name = ServerName::try_from(host_str.to_string()).map_err(|e| {
            CelerError::InvalidConfig(format!("invalid TLS SNI server name '{host_str}': {e}"))
        })?;

        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            server_name,
        })
    }
}

/// Custom certificate verifier used only when `--insecure` is explicitly requested.
#[derive(Debug)]
struct InsecureVerifier;

impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}
