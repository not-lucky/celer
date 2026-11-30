#![forbid(unsafe_code)]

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
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tower::Service;

/// Default maximum response size cap (16 MiB per spec 06-observability-and-reporting.md).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub max_response_bytes: usize,
    pub so_reuseport: bool,
    pub http2: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            so_reuseport: false,
            http2: true,
        }
    }
}

#[derive(Clone)]
struct AppState {
    /// Pre-allocated zero-copy static response slab for `?size=N`.
    payload_slab: Bytes,
    default_body: Bytes,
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
    let slab_size = max_response_bytes.max(64);
    let slab = Bytes::from(vec![b'c'; slab_size]);
    let state = Arc::new(AppState {
        payload_slab: slab,
        default_body: Bytes::from_static(b"ok\n"),
    });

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
                    size_param = Some(n.min(state.payload_slab.len()));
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
        let body_bytes = axum::body::to_bytes(req.into_body(), state.payload_slab.len())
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
        Some(n) => state.payload_slab.slice(0..n),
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

/// Runs the embedded Celer echo/delay/fault server until `cancel` is triggered.
pub async fn serve(config: ServerConfig, cancel: CancellationToken) -> Result<(), CelerError> {
    let listener = bind_listener(config.listen, config.so_reuseport)?;
    serve_with_listener(listener, config.max_response_bytes, config.http2, cancel).await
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

async fn serve_with_listener(
    listener: TcpListener,
    max_response_bytes: usize,
    http2: bool,
    cancel: CancellationToken,
) -> Result<(), CelerError> {
    let router = build_router(max_response_bytes);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                break;
            }
            accept_res = listener.accept() => {
                let (stream, _peer) = match accept_res {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let router_clone = router.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let mut r = router_clone.clone();
                        async move {
                            let axum_req = req.map(Body::new);
                            r.call(axum_req).await
                        }
                    });
                    if http2 {
                        let builder = AutoServerBuilder::new(TokioExecutor::new());
                        let _ = builder.serve_connection(io, svc).await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(io, svc)
                            .await;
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
