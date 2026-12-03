#![forbid(unsafe_code)]

pub mod web_ui;
pub use web_ui::WebUiHub;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use bytes::Bytes;
use celer_core::CelerError;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use rand::Rng;
use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::future::Future;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Default maximum response size cap (16 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub max_response_bytes: usize,
    pub so_reuseport: bool,
    pub http2: bool,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub http3: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            so_reuseport: false,
            http2: true,
            tls_cert: None,
            tls_key: None,
            http3: false,
        }
    }
}

#[derive(Clone)]
struct AppState {
    /// Lazily allocated zero-copy static response slab for `?size=N` (saves 16 MiB RSS when unused).
    payload_slab: Arc<OnceLock<Bytes>>,
    max_response_bytes: usize,
    default_body: Bytes,
}

impl AppState {
    fn new(max_response_bytes: usize) -> Self {
        Self {
            payload_slab: Arc::new(OnceLock::new()),
            max_response_bytes: max_response_bytes.max(64),
            default_body: Bytes::from_static(b"ok\n"),
        }
    }

    #[inline]
    fn slab(&self) -> &Bytes {
        self.payload_slab
            .get_or_init(|| Bytes::from(vec![b'c'; self.max_response_bytes]))
    }
}

/// Zero-allocation `hyper::body::Body` over a single `Bytes` buffer (avoids `axum::body::Body` boxing).
struct FullBytesBody(Option<Bytes>);

impl hyper::body::Body for FullBytesBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    #[inline]
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.0.take().map(|b| Ok(hyper::body::Frame::data(b))))
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.0.as_ref().is_none_or(Bytes::is_empty)
    }

    #[inline]
    fn size_hint(&self) -> hyper::body::SizeHint {
        let len = self.0.as_ref().map_or(0, Bytes::len) as u64;
        hyper::body::SizeHint::with_exact(len)
    }
}

enum HyperRespFuture {
    Ready(Option<Result<hyper::Response<FullBytesBody>, std::convert::Infallible>>),
    Slow(
        Pin<
            Box<
                dyn Future<
                        Output = Result<hyper::Response<FullBytesBody>, std::convert::Infallible>,
                    > + Send,
            >,
        >,
    ),
}

impl Future for HyperRespFuture {
    type Output = Result<hyper::Response<FullBytesBody>, std::convert::Infallible>;

    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut *self {
            HyperRespFuture::Ready(res) => Poll::Ready(res.take().expect("polled after Ready")),
            HyperRespFuture::Slow(fut) => fut.as_mut().poll(cx),
        }
    }
}

#[derive(Serialize)]
struct EchoPayload {
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
    body_utf8: String,
    body_len: usize,
}

/// Builds the Axum router implementing `?size`, `?delay`, `?status`, `?echo`, and `?header`.
pub fn build_router(max_response_bytes: usize) -> Router {
    let state = Arc::new(AppState::new(max_response_bytes));

    Router::new()
        .route("/", any(handle_request))
        .route("/*path", any(handle_request))
        .with_state(state)
}

async fn handle_request(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let query_str = req.uri().query().unwrap_or("");

    let mut size_param: Option<usize> = None;
    let mut delay_spec: Option<(Duration, Duration)> = None;
    let mut status_rules: Vec<(u16, f64)> = Vec::new();
    let mut custom_headers: Vec<(String, String)> = Vec::new();
    let mut echo = false;

    for pair in query_str.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "size" => {
                if let Ok(n) = v.parse::<usize>() {
                    size_param = Some(n.min(state.max_response_bytes));
                }
            }
            "delay" => {
                delay_spec = parse_delay_spec(v);
            }
            "status" => {
                if let Some(rule) = parse_status_rule(v) {
                    status_rules.push(rule);
                }
            }
            "echo" => {
                echo = v == "1" || v.eq_ignore_ascii_case("true");
            }
            "header" => {
                if let Some((hk, hv)) = v.split_once(':') {
                    custom_headers.push((hk.trim().to_string(), hv.trim().to_string()));
                }
            }
            _ => {}
        }
    }

    if let Some((base_delay, jitter)) = delay_spec {
        let actual_delay = if jitter.is_zero() {
            base_delay
        } else {
            let jitter_ns = jitter.as_nanos() as i128;
            let offset_ns = rand::thread_rng().gen_range(-jitter_ns..=jitter_ns);
            let total_ns = (base_delay.as_nanos() as i128 + offset_ns).max(0) as u64;
            Duration::from_nanos(total_ns)
        };
        if !actual_delay.is_zero() {
            tokio::time::sleep(actual_delay).await;
        }
    }

    let mut status = StatusCode::OK;
    if !status_rules.is_empty() {
        let roll: f64 = rand::thread_rng().r#gen();
        let mut cumulative = 0.0;
        for (code, prob) in status_rules {
            cumulative += prob;
            if roll < cumulative {
                if let Ok(sc) = StatusCode::from_u16(code) {
                    status = sc;
                }
                break;
            }
        }
    }

    let mut resp_headers = HeaderMap::new();
    for (hk, hv) in custom_headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(hk.as_bytes()),
            HeaderValue::from_str(&hv),
        ) {
            resp_headers.append(name, val);
        }
    }

    if echo {
        let method = req.method().to_string();
        let path = req.uri().path().to_string();
        let query = req.uri().query().map(ToString::to_string);
        let headers: Vec<(String, String)> = req
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("<binary>").to_string()))
            .collect();
        let body_bytes = axum::body::to_bytes(req.into_body(), state.max_response_bytes)
            .await
            .unwrap_or_default();
        let payload = EchoPayload {
            method,
            path,
            query,
            headers,
            body_len: body_bytes.len(),
            body_utf8: String::from_utf8_lossy(&body_bytes).into_owned(),
        };
        let json_bytes = serde_json::to_vec(&payload).unwrap_or_default();
        resp_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        return (status, resp_headers, Bytes::from(json_bytes)).into_response();
    }

    let body = match size_param {
        Some(n) => state.slab().slice(0..n),
        None => state.default_body.clone(),
    };

    (status, resp_headers, body).into_response()
}

fn parse_delay_spec(raw: &str) -> Option<(Duration, Duration)> {
    if let Some((base_str, jitter_str)) = raw.split_once(':') {
        let base = humantime::parse_duration(base_str).ok()?;
        let jitter = humantime::parse_duration(jitter_str).ok()?;
        Some((base, jitter))
    } else {
        let base = humantime::parse_duration(raw).ok()?;
        Some((base, Duration::ZERO))
    }
}

fn parse_status_rule(raw: &str) -> Option<(u16, f64)> {
    if let Some((code_str, prob_str)) = raw.split_once(':') {
        let code = code_str.parse::<u16>().ok()?;
        let prob = prob_str.parse::<f64>().ok()?.clamp(0.0, 1.0);
        Some((code, prob))
    } else {
        let code = raw.parse::<u16>().ok()?;
        Some((code, 1.0))
    }
}

fn bind_listener(addr: SocketAddr, so_reuseport: bool) -> Result<TcpListener, CelerError> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    if so_reuseport {
        socket.set_reuse_port(true)?;
    }
    let _ = so_reuseport;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(4096)?;
    let std_listener: std::net::TcpListener = socket.into();
    Ok(TcpListener::from_std(std_listener)?)
}

fn build_rustls_server_config(
    cert_path: &Path,
    key_path: &Path,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<rustls::ServerConfig, CelerError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| CelerError::InvalidConfig(format!("failed to read --tls-cert: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CelerError::InvalidConfig(format!("invalid PEM in --tls-cert: {e}")))?;
    if certs.is_empty() {
        return Err(CelerError::InvalidConfig("no certificates found in --tls-cert".into()));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| CelerError::InvalidConfig(format!("failed to read --tls-key: {e}")))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CelerError::InvalidConfig(format!("invalid TLS protocol config: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| CelerError::InvalidConfig(format!("invalid TLS cert/key pair: {e}")))?;
    cfg.alpn_protocols = alpn_protocols;
    Ok(cfg)
}

#[cfg(feature = "http3")]
async fn serve_http3(
    listen: SocketAddr,
    cert_path: &Path,
    key_path: &Path,
    state: Arc<AppState>,
    cancel: CancellationToken,
) -> Result<(), CelerError> {
    let mut tls_cfg = build_rustls_server_config(cert_path, key_path, vec![b"h3".to_vec()])?;
    tls_cfg.max_early_data_size = u32::MAX;
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)
        .map_err(|e| CelerError::InvalidConfig(format!("QUIC server TLS config error: {e}")))?;
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let endpoint = quinn::Endpoint::server(server_cfg, listen)
        .map_err(|e| CelerError::RuntimeFailure(format!("failed to bind QUIC UDP {listen}: {e}")))?;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                endpoint.close(0u32.into(), b"shutdown");
                break;
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let st = state.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let Ok(mut h3_conn) = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3_conn.accept().await {
                        let st_req = st.clone();
                        tokio::spawn(async move {
                            let Ok((req, mut stream)) = resolver.resolve_request().await else {
                                return;
                            };
                            let query = req.uri().query().unwrap_or("");
                            let mut size_param: Option<usize> = None;
                            let mut custom_headers: Vec<(String, String)> = Vec::new();
                            for pair in query.split('&') {
                                if pair.is_empty() { continue; }
                                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                                if k == "size" && let Ok(n) = v.parse::<usize>() {
                                    size_param = Some(n.min(st_req.max_response_bytes));
                                } else if k == "header" && let Some((hk, hv)) = v.split_once(':') {
                                    custom_headers.push((hk.trim().to_string(), hv.trim().to_string()));
                                }
                            }
                            let body = match size_param {
                                Some(n) => st_req.slab().slice(0..n),
                                None => st_req.default_body.clone(),
                            };
                            let mut resp_builder = http::Response::builder().status(StatusCode::OK);
                            for (hk, hv) in custom_headers {
                                if let (Ok(name), Ok(val)) = (
                                    HeaderName::from_bytes(hk.as_bytes()),
                                    HeaderValue::from_str(&hv),
                                ) {
                                    resp_builder = resp_builder.header(name, val);
                                }
                            }
                            let Ok(resp) = resp_builder.body(()) else { return };
                            if stream.send_response(resp).await.is_ok() {
                                let _ = stream.send_data(body).await;
                                let _ = stream.finish().await;
                            }
                        });
                    }
                });
            }
        }
    }
    Ok(())
}

/// Runs the embedded Celer echo/delay/fault server until `cancel` is triggered.
pub async fn serve(config: ServerConfig, cancel: CancellationToken) -> Result<(), CelerError> {
    let listener = bind_listener(config.listen, config.so_reuseport)?;
    let tls_acceptor = match (&config.tls_cert, &config.tls_key) {
        (Some(cert), Some(key)) => {
            let alpn = if config.http2 {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            } else {
                vec![b"http/1.1".to_vec()]
            };
            let tls_cfg = build_rustls_server_config(cert, key, alpn)?;
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg)))
        }
        (None, None) => None,
        _ => {
            return Err(CelerError::InvalidConfig(
                "both --tls-cert and --tls-key must be provided together".into(),
            ));
        }
    };

    let state = Arc::new(AppState::new(config.max_response_bytes));
    let h3_handle: Option<JoinHandle<Result<(), CelerError>>> = if config.http3 {
        let (Some(cert), Some(key)) = (&config.tls_cert, &config.tls_key) else {
            return Err(CelerError::InvalidConfig(
                "--http3 on `celer server` requires --tls-cert and --tls-key".into(),
            ));
        };
        #[cfg(feature = "http3")]
        {
            let cert_c = cert.clone();
            let key_c = key.clone();
            let st_c = state.clone();
            let cancel_c = cancel.clone();
            let listen = config.listen;
            Some(tokio::spawn(async move {
                serve_http3(listen, &cert_c, &key_c, st_c, cancel_c).await
            }))
        }
        #[cfg(not(feature = "http3"))]
        {
            let _ = (cert, key);
            return Err(CelerError::InvalidConfig(
                "HTTP/3 server requires compiling with `--features http3`".into(),
            ));
        }
    } else {
        None
    };

    let tcp_res =
        serve_with_listener_inner(listener, state, config.http2, tls_acceptor, cancel).await;
    if let Some(h) = h3_handle {
        let _ = h.await;
    }
    tcp_res
}

/// Starts an in-process test server on `127.0.0.1:0` (ephemeral port) for deterministic integration tests.
pub async fn start_test_server(
    cancel: CancellationToken,
) -> Result<(SocketAddr, JoinHandle<()>), CelerError> {
    let listener = bind_listener(SocketAddr::from(([127, 0, 0, 1], 0)), false)?;
    let local_addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = serve_with_listener(listener, 1024 * 1024, true, cancel).await;
    });
    Ok((local_addr, handle))
}

/// Zero-overhead direct Hyper handler bypassing Axum Router cloning, Arc refcount churn,
/// and Body boxing on the fast path.
fn handle_hyper_request(
    state: &Arc<AppState>,
    req: hyper::Request<hyper::body::Incoming>,
) -> HyperRespFuture {
    let query_str = req.uri().query().unwrap_or("");

    // Ultra-fast zero-alloc synchronous path for empty query or single `?size=N` parameter.
    if query_str.is_empty() {
        return HyperRespFuture::Ready(Some(Ok(hyper::Response::new(FullBytesBody(Some(
            state.default_body.clone(),
        ))))));
    }
    if let Some(rest) = query_str.strip_prefix("size=")
        && !rest.contains('&')
        && let Ok(n) = rest.parse::<usize>()
    {
        let body = state.slab().slice(0..n.min(state.max_response_bytes));
        return HyperRespFuture::Ready(Some(Ok(hyper::Response::new(FullBytesBody(Some(body))))));
    }

    HyperRespFuture::Slow(Box::pin(handle_hyper_request_slow(Arc::clone(state), req)))
}

async fn handle_hyper_request_slow(
    state: Arc<AppState>,
    req: hyper::Request<hyper::body::Incoming>,
) -> Result<hyper::Response<FullBytesBody>, std::convert::Infallible> {
    let query_str = req.uri().query().unwrap_or("");

    // General path for delay/status/header/echo queries.
    let mut size_param: Option<usize> = None;
    let mut delay_spec: Option<(Duration, Duration)> = None;
    let mut status_rules: Vec<(u16, f64)> = Vec::new();
    let mut custom_headers: Vec<(String, String)> = Vec::new();
    let mut echo = false;

    for pair in query_str.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "size" => {
                if let Ok(n) = v.parse::<usize>() {
                    size_param = Some(n.min(state.max_response_bytes));
                }
            }
            "delay" => {
                delay_spec = parse_delay_spec(v);
            }
            "status" => {
                if let Some(rule) = parse_status_rule(v) {
                    status_rules.push(rule);
                }
            }
            "echo" => {
                echo = v == "1" || v.eq_ignore_ascii_case("true");
            }
            "header" => {
                if let Some((hk, hv)) = v.split_once(':') {
                    custom_headers.push((hk.trim().to_string(), hv.trim().to_string()));
                }
            }
            _ => {}
        }
    }

    if let Some((base_delay, jitter)) = delay_spec {
        let actual_delay = if jitter.is_zero() {
            base_delay
        } else {
            let jitter_ns = jitter.as_nanos() as i128;
            let offset_ns = rand::thread_rng().gen_range(-jitter_ns..=jitter_ns);
            let total_ns = (base_delay.as_nanos() as i128 + offset_ns).max(0) as u64;
            Duration::from_nanos(total_ns)
        };
        if !actual_delay.is_zero() {
            tokio::time::sleep(actual_delay).await;
        }
    }

    let mut status = StatusCode::OK;
    if !status_rules.is_empty() {
        let roll: f64 = rand::thread_rng().r#gen();
        let mut cumulative = 0.0;
        for (code, prob) in status_rules {
            cumulative += prob;
            if roll < cumulative {
                if let Ok(sc) = StatusCode::from_u16(code) {
                    status = sc;
                }
                break;
            }
        }
    }

    if echo {
        let method = req.method().to_string();
        let path = req.uri().path().to_string();
        let query = req.uri().query().map(ToString::to_string);
        let headers: Vec<(String, String)> = req
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("<binary>").to_string()))
            .collect();
        let body_bytes = axum::body::to_bytes(Body::new(req.into_body()), state.max_response_bytes)
            .await
            .unwrap_or_default();
        let payload = EchoPayload {
            method,
            path,
            query,
            headers,
            body_len: body_bytes.len(),
            body_utf8: String::from_utf8_lossy(&body_bytes).into_owned(),
        };
        let json_bytes = serde_json::to_vec(&payload).unwrap_or_default();
        let mut resp = hyper::Response::new(FullBytesBody(Some(Bytes::from(json_bytes))));
        *resp.status_mut() = status;
        resp.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        for (hk, hv) in custom_headers {
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(hk.as_bytes()),
                HeaderValue::from_str(&hv),
            ) {
                resp.headers_mut().append(name, val);
            }
        }
        return Ok(resp);
    }

    let body = match size_param {
        Some(n) => state.slab().slice(0..n),
        None => state.default_body.clone(),
    };
    let mut resp = hyper::Response::new(FullBytesBody(Some(body)));
    *resp.status_mut() = status;
    for (hk, hv) in custom_headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(hk.as_bytes()),
            HeaderValue::from_str(&hv),
        ) {
            resp.headers_mut().append(name, val);
        }
    }
    Ok(resp)
}

async fn serve_with_listener(
    listener: TcpListener,
    max_response_bytes: usize,
    http2: bool,
    cancel: CancellationToken,
) -> Result<(), CelerError> {
    let state = Arc::new(AppState::new(max_response_bytes));
    serve_with_listener_inner(listener, state, http2, None, cancel).await
}

async fn serve_with_listener_inner(
    listener: TcpListener,
    state: Arc<AppState>,
    http2: bool,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    cancel: CancellationToken,
) -> Result<(), CelerError> {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                break;
            }
            accept_res = listener.accept() => {
                let Ok((stream, _peer)) = accept_res else { continue };
                let _ = stream.set_nodelay(true);
                let st = state.clone();
                let acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        handle_hyper_request(&st, req)
                    });
                    if let Some(acc) = acceptor {
                        let Ok(Ok(tls_stream)) =
                            tokio::time::timeout(Duration::from_secs(10), acc.accept(stream)).await
                        else {
                            return;
                        };
                        let io = TokioIo::new(tls_stream);
                        if http2 {
                            let mut builder = AutoServerBuilder::new(TokioExecutor::new());
                            builder
                                .http1()
                                .pipeline_flush(true)
                                .timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(15));
                            let _ = builder.serve_connection(io, svc).await;
                        } else {
                            let _ = hyper::server::conn::http1::Builder::new()
                                .keep_alive(true)
                                .pipeline_flush(true)
                                .timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(15))
                                .serve_connection(io, svc)
                                .await;
                        }
                    } else {
                        let io = TokioIo::new(stream);
                        if http2 {
                            let mut builder = AutoServerBuilder::new(TokioExecutor::new());
                            builder
                                .http1()
                                .pipeline_flush(true)
                                .timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(15));
                            let _ = builder.serve_connection(io, svc).await;
                        } else {
                            let _ = hyper::server::conn::http1::Builder::new()
                                .keep_alive(true)
                                .pipeline_flush(true)
                                .timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(Duration::from_secs(15))
                                .serve_connection(io, svc)
                                .await;
                        }
                    }
                });
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_delay_and_status_helpers() {
        let (base, jitter) = parse_delay_spec("20ms:5ms").unwrap();
        assert_eq!(base, Duration::from_millis(20));
        assert_eq!(jitter, Duration::from_millis(5));
        assert_eq!(parse_status_rule("500:0.05"), Some((500, 0.05)));
        assert_eq!(parse_status_rule("429"), Some((429, 1.0)));
    }
}
