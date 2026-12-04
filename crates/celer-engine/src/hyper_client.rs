use crate::dns::DnsCache;
use crate::lean_http1::{LeanResponse, dial_tuned_tcp};
use crate::timed_io::{IoPhaseTracker, TimedIo};
use crate::tls::TlsContext;
use crate::watchdog::WatchdogCounters;
use bytes::Bytes;
use celer_core::{PhaseTimings, ProtocolConfig, TransportErrorKind};
use http::{HeaderMap, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quanta::Clock;
use std::cell::{Cell, RefCell};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Default initial HTTP/2 per-stream flow-control window (2 MiB).
const DEFAULT_H2_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
/// Default initial HTTP/2 connection-level flow-control window (16 MiB).
const DEFAULT_H2_CONN_WINDOW: u32 = 16 * 1024 * 1024;
/// Default HTTP/2 maximum frame size (64 KiB).
const DEFAULT_H2_MAX_FRAME_SIZE: u32 = 64 * 1024;

fn build_h2_builder(protocol: &ProtocolConfig) -> http2::Builder<TokioExecutor> {
    let mut h2_builder = http2::Builder::new(TokioExecutor::new());
    let stream_win = protocol
        .h2_initial_stream_window
        .unwrap_or(DEFAULT_H2_STREAM_WINDOW);
    let conn_win = protocol
        .h2_initial_conn_window
        .unwrap_or(DEFAULT_H2_CONN_WINDOW);
    h2_builder
        .initial_stream_window_size(stream_win)
        .initial_connection_window_size(conn_win)
        .max_frame_size(DEFAULT_H2_MAX_FRAME_SIZE)
        .max_send_buf_size(1024 * 1024);
    if let Some(ka) = protocol.h2_keepalive_interval {
        h2_builder.keep_alive_interval(ka);
    }
    h2_builder
}

#[inline]
fn build_hyper_request(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &Bytes,
    send_conn_close: bool,
) -> Request<Full<Bytes>> {
    let mut req = Request::new(Full::new(body.clone()));
    *req.method_mut() = method.clone();
    *req.uri_mut() = uri.clone();
    if !headers.is_empty() {
        *req.headers_mut() = headers.clone();
    }
    if send_conn_close && !req.headers().contains_key(http::header::CONNECTION) {
        req.headers_mut()
            .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
    }
    req
}

enum HyperSender {
    Http1(http1::SendRequest<Full<Bytes>>),
    Http2(http2::SendRequest<Full<Bytes>>),
}

/// Full RFC `hyper` 1.x HTTP/1.1 & HTTP/2 (`h2c` + ALPN `h2`) connection with `TimedIo` instrumentation.
pub struct HyperConnection {
    sender: Option<HyperSender>,
    tracker: Arc<IoPhaseTracker>,
    dns: Arc<DnsCache>,
    tls: Option<TlsContext>,
    protocol: ProtocolConfig,
    local_addrs: Vec<IpAddr>,
    local_addr_idx: usize,
    watchdog_counters: Arc<WatchdogCounters>,
    record_phase_timings: bool,
    last_redirect_location: Option<String>,
}

impl HyperConnection {
    pub fn new(
        dns: Arc<DnsCache>,
        tls: Option<TlsContext>,
        protocol: ProtocolConfig,
        local_addrs: Vec<IpAddr>,
        watchdog_counters: Arc<WatchdogCounters>,
        record_phase_timings: bool,
    ) -> Self {
        Self {
            sender: None,
            tracker: Arc::new(IoPhaseTracker::default()),
            dns,
            tls,
            protocol,
            local_addrs,
            local_addr_idx: 0,
            watchdog_counters,
            record_phase_timings,
            last_redirect_location: None,
        }
    }

    pub fn close(&mut self) {
        self.sender = None;
    }

    pub fn take_redirect_location(&mut self) -> Option<String> {
        self.last_redirect_location.take()
    }

    /// Sends one HTTP/1.1 or HTTP/2 request over `hyper` 1.x and drains the response body.
    pub async fn execute(
        &mut self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        timeout: Duration,
        clock: &Clock,
    ) -> Result<LeanResponse, (TransportErrorKind, PhaseTimings, u64)> {
        let start_raw = clock.raw();
        let fut = self.execute_inner(method, uri, headers, body, clock, start_raw);
        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => {
                self.close();
                let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                Err((
                    TransportErrorKind::Timeout,
                    PhaseTimings::default(),
                    elapsed,
                ))
            }
        }
    }

    async fn ensure_connected(
        &mut self,
        clock: &Clock,
        phases: &mut PhaseTimings,
    ) -> Result<(), TransportErrorKind> {
        let ready = match &self.sender {
            Some(HyperSender::Http1(s)) => !s.is_closed(),
            Some(HyperSender::Http2(s)) => !s.is_closed(),
            None => false,
        };
        if ready {
            phases.connection_reused = true;
            return Ok(());
        }

        self.sender = None;
        phases.connection_reused = false;

        let (addr, dns_ns) = self
            .dns
            .resolve(clock)
            .await
            .map_err(|_| TransportErrorKind::DnsError)?;
        phases.dns_ns = dns_ns;

        let local_ip = if !self.local_addrs.is_empty() {
            let ip = self.local_addrs[self.local_addr_idx % self.local_addrs.len()];
            self.local_addr_idx = self.local_addr_idx.wrapping_add(1);
            Some(ip)
        } else {
            None
        };

        let t_tcp = if self.record_phase_timings {
            clock.raw()
        } else {
            0
        };
        let tcp = dial_tuned_tcp(addr, local_ip, &self.watchdog_counters).await?;
        if self.record_phase_timings {
            phases.tcp_connect_ns = clock.delta_as_nanos(t_tcp, clock.raw());
        }

        if let Some(tls_ctx) = &self.tls {
            let t_tls = if self.record_phase_timings {
                clock.raw()
            } else {
                0
            };
            let tls_stream = tls_ctx
                .connector
                .connect(tls_ctx.server_name.clone(), tcp)
                .await
                .map_err(|_| TransportErrorKind::TlsError)?;
            if self.record_phase_timings {
                phases.tls_handshake_ns = clock.delta_as_nanos(t_tls, clock.raw());
            }

            let negotiated_h2 = tls_stream
                .get_ref()
                .1
                .alpn_protocol()
                .is_some_and(|p| p == b"h2");

            let io = TokioIo::new(TimedIo::new(
                tls_stream,
                clock.clone(),
                self.tracker.clone(),
                self.record_phase_timings,
            ));

            if self.protocol.http2 || negotiated_h2 {
                let h2_builder = build_h2_builder(&self.protocol);
                let (sender, conn) = h2_builder
                    .handshake(io)
                    .await
                    .map_err(|_| TransportErrorKind::ProtocolError)?;
                tokio::task::spawn_local(async move {
                    let _ = conn.await;
                });
                self.sender = Some(HyperSender::Http2(sender));
            } else {
                let (sender, conn) = http1::handshake(io)
                    .await
                    .map_err(|_| TransportErrorKind::ProtocolError)?;
                tokio::task::spawn_local(async move {
                    let _ = conn.await;
                });
                self.sender = Some(HyperSender::Http1(sender));
            }
        } else {
            let io = TokioIo::new(TimedIo::new(
                tcp,
                clock.clone(),
                self.tracker.clone(),
                self.record_phase_timings,
            ));
            if self.protocol.http2 {
                // Prior-knowledge cleartext HTTP/2 (h2c).
                let h2_builder = build_h2_builder(&self.protocol);
                let (sender, conn) = h2_builder
                    .handshake(io)
                    .await
                    .map_err(|_| TransportErrorKind::ProtocolError)?;
                tokio::task::spawn_local(async move {
                    let _ = conn.await;
                });
                self.sender = Some(HyperSender::Http2(sender));
            } else {
                let (sender, conn) = http1::handshake(io)
                    .await
                    .map_err(|_| TransportErrorKind::ProtocolError)?;
                tokio::task::spawn_local(async move {
                    let _ = conn.await;
                });
                self.sender = Some(HyperSender::Http1(sender));
            }
        }

        Ok(())
    }

    async fn execute_inner(
        &mut self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        clock: &Clock,
        start_raw: u64,
    ) -> Result<LeanResponse, (TransportErrorKind, PhaseTimings, u64)> {
        let mut phases = PhaseTimings::default();
        if let Err(kind) = self.ensure_connected(clock, &mut phases).await {
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((kind, phases, elapsed));
        }

        self.tracker.reset();

        let is_h1 = matches!(self.sender, Some(HyperSender::Http1(_)));
        let req = build_hyper_request(
            method,
            uri,
            headers,
            body,
            is_h1 && !self.protocol.keep_alive,
        );

        let resp_res = match self.sender.as_mut().unwrap() {
            HyperSender::Http1(s) => s.send_request(req).await,
            HyperSender::Http2(s) => s.send_request(req).await,
        };

        let Ok(mut resp) = resp_res else {
            self.close();
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((TransportErrorKind::TcpReset, phases, elapsed));
        };

        let status_code = resp.status().as_u16();
        let redirect_location = if self.protocol.follow_redirects > 0
            && matches!(status_code, 301 | 302 | 303 | 307 | 308)
        {
            resp.headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned)
        } else {
            None
        };
        while let Some(frame_res) = resp.frame().await {
            if frame_res.is_err() {
                self.close();
                let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                return Err((TransportErrorKind::TcpReset, phases, elapsed));
            }
        }

        let (req_write_ns, ttfb_ns, body_read_ns, bytes_sent, bytes_received) =
            self.tracker.extract_phases(clock);
        phases.req_write_ns = req_write_ns;
        phases.ttfb_ns = ttfb_ns;
        phases.body_read_ns = body_read_ns;

        let end_raw = clock.raw();
        let raw_latency_ns = clock.delta_as_nanos(start_raw, end_raw);
        let reuse = self.protocol.keep_alive || self.protocol.http2;
        if !reuse {
            self.close();
        }

        self.last_redirect_location = redirect_location;
        Ok(LeanResponse {
            status_code,
            bytes_sent,
            bytes_received,
            phases,
            raw_latency_ns,
            completed_raw: end_raw,
            keep_alive: reuse,
        })
    }

    /// Sends one HTTP/1.1 or HTTP/2 request and returns `(LeanResponse, headers, body_bytes)`
    /// for scenario captures and assertions.
    pub async fn execute_with_body(
        &mut self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        timeout: Duration,
        clock: &Clock,
    ) -> Result<(LeanResponse, Vec<(String, String)>, Bytes), (TransportErrorKind, PhaseTimings, u64)>
    {
        let start_raw = clock.raw();
        let fut = self.execute_with_body_inner(method, uri, headers, body, clock, start_raw);
        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => {
                self.close();
                let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                Err((
                    TransportErrorKind::Timeout,
                    PhaseTimings::default(),
                    elapsed,
                ))
            }
        }
    }

    async fn execute_with_body_inner(
        &mut self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        clock: &Clock,
        start_raw: u64,
    ) -> Result<(LeanResponse, Vec<(String, String)>, Bytes), (TransportErrorKind, PhaseTimings, u64)>
    {
        let mut phases = PhaseTimings::default();
        if let Err(kind) = self.ensure_connected(clock, &mut phases).await {
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((kind, phases, elapsed));
        }

        self.tracker.reset();

        let is_h1 = matches!(self.sender, Some(HyperSender::Http1(_)));
        let req = build_hyper_request(
            method,
            uri,
            headers,
            body,
            is_h1 && !self.protocol.keep_alive,
        );

        let resp_res = match self.sender.as_mut().unwrap() {
            HyperSender::Http1(s) => s.send_request(req).await,
            HyperSender::Http2(s) => s.send_request(req).await,
        };

        let Ok(resp) = resp_res else {
            self.close();
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((TransportErrorKind::TcpReset, phases, elapsed));
        };

        let status_code = resp.status().as_u16();
        let resp_headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|vs| (k.as_str().to_string(), vs.to_string()))
            })
            .collect();

        let collected = match resp.into_body().collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                self.close();
                let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                return Err((TransportErrorKind::TcpReset, phases, elapsed));
            }
        };

        let (req_write_ns, ttfb_ns, body_read_ns, bytes_sent, bytes_received) =
            self.tracker.extract_phases(clock);
        phases.req_write_ns = req_write_ns;
        phases.ttfb_ns = ttfb_ns;
        phases.body_read_ns = body_read_ns;

        let end_raw = clock.raw();
        let raw_latency_ns = clock.delta_as_nanos(start_raw, end_raw);
        let reuse = self.protocol.keep_alive || self.protocol.http2;
        if !reuse {
            self.close();
        }

        Ok((
            LeanResponse {
                status_code,
                bytes_sent,
                bytes_received,
                phases,
                raw_latency_ns,
                completed_raw: end_raw,
                keep_alive: reuse,
            },
            resp_headers,
            collected,
        ))
    }
}

/// Multiplexed HTTP/2 (`h2c` / ALPN `h2`) connection shared across concurrent local stream tasks.
///
/// Exploits `http2::SendRequest::clone()` so up to `--h2-streams` concurrent streams execute
/// simultaneously over a single TCP/TLS connection with lock-free hot-path cloning on `LocalSet`.
pub struct SharedH2Connection {
    sender: RefCell<Option<http2::SendRequest<Full<Bytes>>>>,
    connect_lock: tokio::sync::Mutex<()>,
    dns: Arc<DnsCache>,
    tls: Option<TlsContext>,
    protocol: ProtocolConfig,
    local_addrs: Vec<IpAddr>,
    local_addr_idx: Cell<usize>,
    watchdog_counters: Arc<WatchdogCounters>,
    record_phase_timings: bool,
}

impl SharedH2Connection {
    pub fn new(
        dns: Arc<DnsCache>,
        tls: Option<TlsContext>,
        protocol: ProtocolConfig,
        local_addrs: Vec<IpAddr>,
        watchdog_counters: Arc<WatchdogCounters>,
        record_phase_timings: bool,
    ) -> Self {
        Self {
            sender: RefCell::new(None),
            connect_lock: tokio::sync::Mutex::new(()),
            dns,
            tls,
            protocol,
            local_addrs,
            local_addr_idx: Cell::new(0),
            watchdog_counters,
            record_phase_timings,
        }
    }

    fn invalidate_if_closed(&self) {
        let mut guard = self.sender.borrow_mut();
        if guard.as_ref().is_some_and(http2::SendRequest::is_closed) {
            *guard = None;
        }
    }

    async fn get_sender(
        &self,
        clock: &Clock,
        phases: &mut PhaseTimings,
    ) -> Result<http2::SendRequest<Full<Bytes>>, TransportErrorKind> {
        // Hot path: lock-free clone of existing healthy HTTP/2 SendRequest handle.
        if let Some(s) = self.sender.borrow().as_ref()
            && !s.is_closed()
        {
            phases.connection_reused = true;
            return Ok(s.clone());
        }

        // Cold path: serialize TCP/TLS + HTTP/2 handshake so concurrent stream tasks share 1 socket.
        let _lock = self.connect_lock.lock().await;
        if let Some(s) = self.sender.borrow().as_ref()
            && !s.is_closed()
        {
            phases.connection_reused = true;
            return Ok(s.clone());
        }

        *self.sender.borrow_mut() = None;
        phases.connection_reused = false;

        let (addr, dns_ns) = self
            .dns
            .resolve(clock)
            .await
            .map_err(|_| TransportErrorKind::DnsError)?;
        phases.dns_ns = dns_ns;

        let local_ip = if !self.local_addrs.is_empty() {
            let idx = self.local_addr_idx.get();
            let ip = self.local_addrs[idx % self.local_addrs.len()];
            self.local_addr_idx.set(idx.wrapping_add(1));
            Some(ip)
        } else {
            None
        };

        let t_tcp = if self.record_phase_timings {
            clock.raw()
        } else {
            0
        };
        let tcp = dial_tuned_tcp(addr, local_ip, &self.watchdog_counters).await?;
        if self.record_phase_timings {
            phases.tcp_connect_ns = clock.delta_as_nanos(t_tcp, clock.raw());
        }

        let h2_builder = build_h2_builder(&self.protocol);
        let sender = if let Some(tls_ctx) = &self.tls {
            let t_tls = if self.record_phase_timings {
                clock.raw()
            } else {
                0
            };
            let tls_stream = tls_ctx
                .connector
                .connect(tls_ctx.server_name.clone(), tcp)
                .await
                .map_err(|_| TransportErrorKind::TlsError)?;
            if self.record_phase_timings {
                phases.tls_handshake_ns = clock.delta_as_nanos(t_tls, clock.raw());
            }
            let io = TokioIo::new(tls_stream);
            let (sender, conn) = h2_builder
                .handshake(io)
                .await
                .map_err(|_| TransportErrorKind::ProtocolError)?;
            tokio::task::spawn_local(async move {
                let _ = conn.await;
            });
            sender
        } else {
            let io = TokioIo::new(tcp);
            let (sender, conn) = h2_builder
                .handshake(io)
                .await
                .map_err(|_| TransportErrorKind::ProtocolError)?;
            tokio::task::spawn_local(async move {
                let _ = conn.await;
            });
            sender
        };

        *self.sender.borrow_mut() = Some(sender.clone());
        Ok(sender)
    }

    /// Executes a single multiplexed HTTP/2 stream over this shared connection.
    pub async fn execute(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        timeout: Duration,
        clock: &Clock,
    ) -> Result<(LeanResponse, Option<String>), (TransportErrorKind, PhaseTimings, u64)> {
        let start_raw = clock.raw();
        let fut = self.execute_inner(method, uri, headers, body, clock, start_raw);
        match tokio::time::timeout(timeout, fut).await {
            Ok(res) => res,
            Err(_) => {
                self.invalidate_if_closed();
                let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                Err((
                    TransportErrorKind::Timeout,
                    PhaseTimings::default(),
                    elapsed,
                ))
            }
        }
    }

    async fn execute_inner(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        clock: &Clock,
        start_raw: u64,
    ) -> Result<(LeanResponse, Option<String>), (TransportErrorKind, PhaseTimings, u64)> {
        let mut phases = PhaseTimings::default();
        let mut sender = match self.get_sender(clock, &mut phases).await {
            Ok(s) => s,
            Err(kind) => {
                let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                return Err((kind, phases, elapsed));
            }
        };

        if sender.ready().await.is_err() {
            self.invalidate_if_closed();
            if phases.connection_reused {
                // Connection closed gracefully (e.g. GOAWAY) before stream dispatch; reconnect once.
                sender = match self.get_sender(clock, &mut phases).await {
                    Ok(s) => s,
                    Err(kind) => {
                        let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                        return Err((kind, phases, elapsed));
                    }
                };
                if sender.ready().await.is_err() {
                    self.invalidate_if_closed();
                    let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                    return Err((TransportErrorKind::TcpReset, phases, elapsed));
                }
            } else {
                let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                return Err((TransportErrorKind::TcpReset, phases, elapsed));
            }
        }

        let req = build_hyper_request(method, uri, headers, body, false);
        let t_send = if self.record_phase_timings {
            clock.raw()
        } else {
            0
        };
        let Ok(mut resp) = sender.send_request(req).await else {
            self.invalidate_if_closed();
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((TransportErrorKind::TcpReset, phases, elapsed));
        };

        let t_headers = if self.record_phase_timings {
            let now = clock.raw();
            phases.ttfb_ns = clock.delta_as_nanos(t_send, now);
            now
        } else {
            0
        };

        let status_code = resp.status().as_u16();
        let redirect_location = if self.protocol.follow_redirects > 0
            && matches!(status_code, 301 | 302 | 303 | 307 | 308)
        {
            resp.headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned)
        } else {
            None
        };

        let mut bytes_received = 0u64;
        while let Some(frame_res) = resp.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(data) = frame.data_ref() {
                        bytes_received += data.len() as u64;
                    }
                }
                Err(_) => {
                    self.invalidate_if_closed();
                    let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                    return Err((TransportErrorKind::TcpReset, phases, elapsed));
                }
            }
        }

        let end_raw = clock.raw();
        if self.record_phase_timings {
            phases.body_read_ns = clock.delta_as_nanos(t_headers, end_raw);
        }
        let raw_latency_ns = clock.delta_as_nanos(start_raw, end_raw);

        Ok((
            LeanResponse {
                status_code,
                bytes_sent: body.len() as u64,
                bytes_received,
                phases,
                raw_latency_ns,
                completed_raw: end_raw,
                keep_alive: true,
            },
            redirect_location,
        ))
    }
}
