//! Optional HTTP/3 (QUIC + UDP GSO/GRO) transport client (`--features http3`).

#[cfg(feature = "http3")]
pub mod quic {
    use crate::lean_http1::LeanResponse;
    use bytes::{Buf, Bytes};
    use celer_core::{CelerError, PhaseTimings, TlsConfig, TransportErrorKind};
    use http::{HeaderMap, Method, Request, Uri};
    use quanta::Clock;
    use quinn::crypto::rustls::QuicClientConfig;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    /// Builds a `quinn::ClientConfig` with ALPN `h3` and `aws-lc-rs` crypto.
    pub fn build_h3_client_config(tls_cfg: &TlsConfig) -> Result<quinn::ClientConfig, CelerError> {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let mut rustls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        rustls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        if tls_cfg.insecure {
            rustls_cfg
                .dangerous()
                .set_certificate_verifier(Arc::new(NoVerifyH3));
        }

        let quic_crypto = QuicClientConfig::try_from(rustls_cfg).map_err(|e| {
            CelerError::InvalidConfig(format!("failed to build QUIC TLS config: {e}"))
        })?;
        Ok(quinn::ClientConfig::new(Arc::new(quic_crypto)))
    }

    #[derive(Debug)]
    struct NoVerifyH3;

    impl rustls::client::danger::ServerCertVerifier for NoVerifyH3 {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls_pki_types::CertificateDer<'_>,
            _intermediates: &[rustls_pki_types::CertificateDer<'_>],
            _server_name: &rustls_pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls_pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls_pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Executes a single HTTP/3 request over QUIC (`quinn` + `h3` + `h3-quinn`).
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_h3_once(
        addr: SocketAddr,
        server_name: &str,
        client_cfg: quinn::ClientConfig,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        timeout: Duration,
        clock: &Clock,
    ) -> Result<LeanResponse, (TransportErrorKind, PhaseTimings, u64)> {
        let t0 = clock.raw();
        let mut phases = PhaseTimings::default();

        let fut = async {
            let bind_addr: SocketAddr = if addr.is_ipv4() {
                "0.0.0.0:0".parse().unwrap()
            } else {
                "[::]:0".parse().unwrap()
            };
            let mut endpoint = quinn::Endpoint::client(bind_addr)
                .map_err(|_| TransportErrorKind::LocalResourceError)?;
            endpoint.set_default_client_config(client_cfg);

            let t_tls = clock.raw();
            let conn = endpoint
                .connect(addr, server_name)
                .map_err(|_| TransportErrorKind::TlsError)?
                .await
                .map_err(|_| TransportErrorKind::TlsError)?;
            phases.tls_handshake_ns = clock.delta_as_nanos(t_tls, clock.raw());

            let quinn_conn = h3_quinn::Connection::new(conn);
            let (mut driver, mut send_request) = h3::client::new(quinn_conn)
                .await
                .map_err(|_| TransportErrorKind::ProtocolError)?;
            let driver_task = tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });

            let mut req_builder = Request::builder().method(method.clone()).uri(uri.clone());
            for (k, v) in headers {
                req_builder = req_builder.header(k, v);
            }
            let req = req_builder
                .body(())
                .map_err(|_| TransportErrorKind::ProtocolError)?;

            let t_write = clock.raw();
            let mut stream = send_request
                .send_request(req)
                .await
                .map_err(|_| TransportErrorKind::ProtocolError)?;
            if !body.is_empty() {
                stream
                    .send_data(body.clone())
                    .await
                    .map_err(|_| TransportErrorKind::TcpReset)?;
            }
            stream
                .finish()
                .await
                .map_err(|_| TransportErrorKind::TcpReset)?;
            phases.req_write_ns = clock.delta_as_nanos(t_write, clock.raw());

            let t_ttfb = clock.raw();
            let resp = stream
                .recv_response()
                .await
                .map_err(|_| TransportErrorKind::ProtocolError)?;
            phases.ttfb_ns = clock.delta_as_nanos(t_ttfb, clock.raw());
            let status_code = resp.status().as_u16();

            let t_body = clock.raw();
            let mut rx_bytes = 0u64;
            while let Some(chunk) = stream
                .recv_data()
                .await
                .map_err(|_| TransportErrorKind::TcpReset)?
            {
                rx_bytes += chunk.remaining() as u64;
            }
            phases.body_read_ns = clock.delta_as_nanos(t_body, clock.raw());
            driver_task.abort();

            let end_raw = clock.raw();
            let raw_latency_ns = clock.delta_as_nanos(t0, end_raw);
            Ok(LeanResponse {
                status_code,
                bytes_sent: body.len() as u64,
                bytes_received: rx_bytes,
                phases,
                raw_latency_ns,
                completed_raw: end_raw,
                keep_alive: true,
            })
        };

        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(kind)) => Err((kind, phases, clock.delta_as_nanos(t0, clock.raw()))),
            Err(_) => Err((
                TransportErrorKind::Timeout,
                phases,
                clock.delta_as_nanos(t0, clock.raw()),
            )),
        }
    }
}

/// Returns whether HTTP/3 (QUIC) support is compiled in (`--features http3`).
pub fn is_http3_compiled() -> bool {
    cfg!(feature = "http3")
}
