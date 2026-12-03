//! Optional HTTP/3 (QUIC + UDP GSO/GRO) transport client (`--features http3`).

#[cfg(feature = "http3")]
pub mod quic {
    use crate::dns::DnsCache;
    use crate::lean_http1::LeanResponse;
    use crate::tls::load_root_cert_store;
    use bytes::{Buf, Bytes};
    use celer_core::{CelerError, PhaseTimings, TlsConfig, TransportErrorKind};
    use http::{HeaderMap, Method, Request, Uri};
    use quanta::Clock;
    use quinn::crypto::rustls::QuicClientConfig;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    /// Builds a `quinn::ClientConfig` with ALPN `h3`, `aws-lc-rs` crypto, and optional `--cacert`.
    pub fn build_h3_client_config(tls_cfg: &TlsConfig) -> Result<quinn::ClientConfig, CelerError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| CelerError::InvalidConfig(format!("invalid QUIC TLS version config: {e}")))?;

        let mut rustls_cfg = if tls_cfg.insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifyH3))
                .with_no_client_auth()
        } else {
            let root_store = load_root_cert_store(tls_cfg)?;
            builder.with_root_certificates(root_store).with_no_client_auth()
        };
        rustls_cfg.alpn_protocols = vec![b"h3".to_vec()];

        let quic_crypto = QuicClientConfig::try_from(rustls_cfg).map_err(|e| {
            CelerError::InvalidConfig(format!("failed to build QUIC TLS config: {e}"))
        })?;
        Ok(quinn::ClientConfig::new(Arc::new(quic_crypto)))
    }

    /// Reusable per-VU HTTP/3 (QUIC) connection keeping one `quinn::Endpoint` and `h3` sender alive.
    pub struct H3Connection {
        dns: Arc<DnsCache>,
        server_name: String,
        client_cfg: quinn::ClientConfig,
        endpoint: Option<quinn::Endpoint>,
        sender: Option<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
        driver_task: Option<tokio::task::JoinHandle<()>>,
        keep_alive: bool,
    }

    impl H3Connection {
        pub fn new(
            dns: Arc<DnsCache>,
            server_name: String,
            client_cfg: quinn::ClientConfig,
            keep_alive: bool,
        ) -> Self {
            Self {
                dns,
                server_name,
                client_cfg,
                endpoint: None,
                sender: None,
                driver_task: None,
                keep_alive,
            }
        }

        fn reset(&mut self) {
            self.sender = None;
            if let Some(task) = self.driver_task.take() {
                task.abort();
            }
            if let Some(ep) = self.endpoint.take() {
                ep.close(0u32.into(), b"done");
            }
        }

        async fn ensure_connected(
            &mut self,
            phases: &mut PhaseTimings,
            clock: &Clock,
        ) -> Result<(), TransportErrorKind> {
            if self.sender.is_some() {
                phases.connection_reused = true;
                return Ok(());
            }

            let t_dns = clock.raw();
            let (addr, _dns_ns) = self
                .dns
                .resolve(clock)
                .await
                .map_err(|_| TransportErrorKind::DnsError)?;
            phases.dns_ns = clock.delta_as_nanos(t_dns, clock.raw());

            let bind_addr: SocketAddr = if addr.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 0))
            };
            let mut endpoint = quinn::Endpoint::client(bind_addr)
                .map_err(|_| TransportErrorKind::LocalResourceError)?;
            endpoint.set_default_client_config(self.client_cfg.clone());

            let t_tls = clock.raw();
            let conn = endpoint
                .connect(addr, &self.server_name)
                .map_err(|_| TransportErrorKind::TlsError)?
                .await
                .map_err(|_| TransportErrorKind::TlsError)?;
            phases.tls_handshake_ns = clock.delta_as_nanos(t_tls, clock.raw());

            let quinn_conn = h3_quinn::Connection::new(conn);
            let (mut driver, send_request) = h3::client::new(quinn_conn)
                .await
                .map_err(|_| TransportErrorKind::ProtocolError)?;
            let driver_task = tokio::task::spawn_local(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });

            self.endpoint = Some(endpoint);
            self.sender = Some(send_request);
            self.driver_task = Some(driver_task);
            phases.connection_reused = false;
            Ok(())
        }

        #[allow(clippy::too_many_arguments)]
        pub async fn execute(
            &mut self,
            method: &Method,
            uri: &Uri,
            headers: &HeaderMap,
            body: &Bytes,
            timeout: Duration,
            clock: &Clock,
        ) -> Result<LeanResponse, (TransportErrorKind, PhaseTimings, u64)> {
            let t0 = clock.raw();
            let mut phases = PhaseTimings::default();

            let res = tokio::time::timeout(timeout, async {
                self.ensure_connected(&mut phases, clock).await?;
                let sender = self
                    .sender
                    .as_mut()
                    .ok_or(TransportErrorKind::ProtocolError)?;

                let mut req_builder = Request::builder().method(method.clone()).uri(uri.clone());
                for (k, v) in headers {
                    req_builder = req_builder.header(k, v);
                }
                let req = req_builder
                    .body(())
                    .map_err(|_| TransportErrorKind::ProtocolError)?;

                let t_write = clock.raw();
                let mut stream = sender
                    .send_request(req)
                    .await
                    .map_err(|_| TransportErrorKind::TcpReset)?;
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

                let end_raw = clock.raw();
                let raw_latency_ns = clock.delta_as_nanos(t0, end_raw);
                Ok(LeanResponse {
                    status_code,
                    bytes_sent: body.len() as u64,
                    bytes_received: rx_bytes,
                    phases,
                    raw_latency_ns,
                    completed_raw: end_raw,
                    keep_alive: self.keep_alive,
                })
            })
            .await;

            match res {
                Ok(Ok(r)) => {
                    if !self.keep_alive {
                        self.reset();
                    }
                    Ok(r)
                }
                Ok(Err(kind)) => {
                    self.reset();
                    Err((kind, phases, clock.delta_as_nanos(t0, clock.raw())))
                }
                Err(_) => {
                    self.reset();
                    Err((
                        TransportErrorKind::Timeout,
                        phases,
                        clock.delta_as_nanos(t0, clock.raw()),
                    ))
                }
            }
        }
    }

    impl Drop for H3Connection {
        fn drop(&mut self) {
            self.reset();
        }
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
