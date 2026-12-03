use crate::dns::DnsCache;
use crate::lean_http1::{LazyTimeout, LeanResponse, dial_tuned_tcp};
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
    timer: LazyTimeout,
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
            timer: LazyTimeout::new(),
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
        let mut timer = std::mem::take(&mut self.timer);
        let outcome = timer
            .run(
                timeout,
                start_raw,
                clock,
                self.execute_inner(method, uri, headers, body, clock, start_raw),
            )
            .await;
        self.timer = timer;
        match outcome {
            Some(res) => res,
            None => {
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
                let (sender, conn) = http1::Builder::new()
                    .max_buf_size(64 * 1024)
                    .handshake(io)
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
                let (sender, conn) = http1::Builder::new()
                    .max_buf_size(64 * 1024)
                    .handshake(io)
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
        let mut timer = std::mem::take(&mut self.timer);
        let outcome = timer
            .run(
                timeout,
                start_raw,
                clock,
                self.execute_with_body_inner(method, uri, headers, body, clock, start_raw),
            )
            .await;
        self.timer = timer;
        match outcome {
            Some(res) => res,
            None => {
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

/// Cached per-stream-task handle to a shared `h2::client::SendRequest<Bytes>`.
pub type CachedH2Sender = (u64, h2::client::SendRequest<Bytes>);

fn build_raw_h2_builder(protocol: &ProtocolConfig) -> h2::client::Builder {
    let mut b = h2::client::Builder::new();
    let stream_win = protocol
        .h2_initial_stream_window
        .unwrap_or(DEFAULT_H2_STREAM_WINDOW);
    let conn_win = protocol
        .h2_initial_conn_window
        .unwrap_or(DEFAULT_H2_CONN_WINDOW);
    b.initial_window_size(stream_win)
        .initial_connection_window_size(conn_win)
        .max_frame_size(DEFAULT_H2_MAX_FRAME_SIZE)
        .max_send_buffer_size(2 * 1024 * 1024)
        .enable_push(false);
    b
}

#[inline]
fn build_h2_request(method: &Method, uri: &Uri, headers: &HeaderMap) -> Request<()> {
    let mut req = Request::new(());
    *req.method_mut() = method.clone();
    *req.uri_mut() = uri.clone();
    *req.version_mut() = http::Version::HTTP_2;
    if !headers.is_empty() {
        *req.headers_mut() = headers.clone();
    }
    req
}

/// Multiplexed HTTP/2 (`h2c` / ALPN `h2`) connection shared across concurrent local stream tasks.
///
/// Uses `h2::client` directly (bypassing `hyper`'s per-stream `oneshot`, `Full<Bytes>`, and
/// `Incoming` wrappers) and supports per-stream cached `SendRequest` handles with `LazyTimeout`
/// for zero per-request `RefCell` borrows, `Arc` clones, or Tokio timer-wheel mutations.
pub struct SharedH2Connection {
    sender: RefCell<Option<CachedH2Sender>>,
    generation: Cell<u64>,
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
            generation: Cell::new(0),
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

    fn invalidate_generation(&self, gen_id: u64) {
        let mut guard = self.sender.borrow_mut();
        if let Some((cur_gen, _)) = guard.as_ref()
            && *cur_gen == gen_id
        {
            *guard = None;
        }
    }

    async fn get_sender(
        &self,
        clock: &Clock,
        phases: &mut PhaseTimings,
    ) -> Result<CachedH2Sender, TransportErrorKind> {
        if let Some((gen_id, s)) = self.sender.borrow().as_ref() {
            phases.connection_reused = true;
            return Ok((*gen_id, s.clone()));
        }

        // Cold path: serialize TCP/TLS + HTTP/2 handshake so concurrent stream tasks share 1 socket.
        let _lock = self.connect_lock.lock().await;
        if let Some((gen_id, s)) = self.sender.borrow().as_ref() {
            phases.connection_reused = true;
            return Ok((*gen_id, s.clone()));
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

        let h2_builder = build_raw_h2_builder(&self.protocol);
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
            let (sender, conn) = h2_builder
                .handshake::<_, Bytes>(tls_stream)
                .await
                .map_err(|_| TransportErrorKind::ProtocolError)?;
            tokio::task::spawn_local(async move {
                let _ = conn.await;
            });
            sender
        } else {
            let (sender, conn) = h2_builder
                .handshake::<_, Bytes>(tcp)
                .await
                .map_err(|_| TransportErrorKind::ProtocolError)?;
            tokio::task::spawn_local(async move {
                let _ = conn.await;
            });
            sender
        };

        let next_gen = self.generation.get().wrapping_add(1);
        self.generation.set(next_gen);
        *self.sender.borrow_mut() = Some((next_gen, sender.clone()));
        Ok((next_gen, sender))
    }

    /// Executes a single multiplexed HTTP/2 stream using a per-task cached sender and `LazyTimeout`.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_cached(
        &self,
        cached: &mut Option<CachedH2Sender>,
        timer: &mut LazyTimeout,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        timeout: Duration,
        clock: &Clock,
    ) -> Result<(LeanResponse, Option<String>), (TransportErrorKind, PhaseTimings, u64)> {
        let start_raw = clock.raw();
        let outcome = timer
            .run(
                timeout,
                start_raw,
                clock,
                self.execute_inner(cached, method, uri, headers, body, clock, start_raw),
            )
            .await;
        match outcome {
            Some(res) => res,
            None => {
                if let Some((gen_id, _)) = cached.take() {
                    self.invalidate_generation(gen_id);
                }
                let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                Err((
                    TransportErrorKind::Timeout,
                    PhaseTimings::default(),
                    elapsed,
                ))
            }
        }
    }

    /// Convenience wrapper for callers that do not maintain per-task cached handles.
    pub async fn execute(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        timeout: Duration,
        clock: &Clock,
    ) -> Result<(LeanResponse, Option<String>), (TransportErrorKind, PhaseTimings, u64)> {
        let mut cached = None;
        let mut timer = LazyTimeout::new();
        self.execute_cached(
            &mut cached,
            &mut timer,
            method,
            uri,
            headers,
            body,
            timeout,
            clock,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_inner(
        &self,
        cached: &mut Option<CachedH2Sender>,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        clock: &Clock,
        start_raw: u64,
    ) -> Result<(LeanResponse, Option<String>), (TransportErrorKind, PhaseTimings, u64)> {
        let mut phases = PhaseTimings::default();
        let (mut gen_id, sender) = match cached.take() {
            Some(pair) => {
                phases.connection_reused = true;
                pair
            }
            None => match self.get_sender(clock, &mut phases).await {
                Ok(pair) => pair,
                Err(kind) => {
                    let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                    return Err((kind, phases, elapsed));
                }
            },
        };

        let mut ready = match sender.ready().await {
            Ok(s) => s,
            Err(_) => {
                self.invalidate_generation(gen_id);
                if phases.connection_reused {
                    // Connection closed gracefully (e.g. GOAWAY) before stream dispatch; reconnect once.
                    let (new_gen, fresh) = match self.get_sender(clock, &mut phases).await {
                        Ok(pair) => pair,
                        Err(kind) => {
                            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                            return Err((kind, phases, elapsed));
                        }
                    };
                    gen_id = new_gen;
                    match fresh.ready().await {
                        Ok(s) => s,
                        Err(_) => {
                            self.invalidate_generation(gen_id);
                            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                            return Err((TransportErrorKind::TcpReset, phases, elapsed));
                        }
                    }
                } else {
                    let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                    return Err((TransportErrorKind::TcpReset, phases, elapsed));
                }
            }
        };

        let req = build_h2_request(method, uri, headers);
        let t_send = if self.record_phase_timings {
            clock.raw()
        } else {
            0
        };
        let end_of_stream = body.is_empty();
        let Ok((resp_fut, mut send_stream)) = ready.send_request(req, end_of_stream) else {
            self.invalidate_generation(gen_id);
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((TransportErrorKind::TcpReset, phases, elapsed));
        };

        // Return healthy sender handle to the stream task's local cache immediately.
        *cached = Some((gen_id, ready));

        if !end_of_stream && send_stream.send_data(body.clone(), true).is_err() {
            let _ = cached.take();
            self.invalidate_generation(gen_id);
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((TransportErrorKind::TcpReset, phases, elapsed));
        }

        let Ok(resp) = resp_fut.await else {
            let _ = cached.take();
            self.invalidate_generation(gen_id);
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

        let mut recv_body = resp.into_body();
        let mut bytes_received = 0u64;
        if !recv_body.is_end_stream() {
            while let Some(chunk_res) = recv_body.data().await {
                match chunk_res {
                    Ok(chunk) => {
                        let len = chunk.len();
                        bytes_received += len as u64;
                        if len > 0 {
                            let _ = recv_body.flow_control().release_capacity(len);
                        }
                    }
                    Err(_) => {
                        let _ = cached.take();
                        self.invalidate_generation(gen_id);
                        let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                        return Err((TransportErrorKind::TcpReset, phases, elapsed));
                    }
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

/// Outcome of one completed stream in the single-task batched HTTP/2 multiplexer.
pub enum BatchedH2Event {
    Ok {
        req_id: u64,
        resp: LeanResponse,
        redirect_location: Option<String>,
    },
    Err {
        req_id: u64,
        kind: TransportErrorKind,
        phases: PhaseTimings,
        elapsed_ns: u64,
    },
}

enum StreamPhase {
    AwaitHeaders {
        resp_fut: h2::client::ResponseFuture,
    },
    DrainBody {
        status_code: u16,
        redirect_location: Option<String>,
        recv_body: h2::RecvStream,
        bytes_received: u64,
        t_headers: u64,
    },
}

struct InFlightH2Stream {
    req_id: u64,
    start_raw: u64,
    t_send: u64,
    phases: PhaseTimings,
    state: StreamPhase,
}

impl SharedH2Connection {
    /// Drives up to `max_streams` concurrent HTTP/2 streams on a single TCP/TLS connection inside
    /// **one** local task, batching completions and new `send_request` dispatches per reactor wakeup
    /// with lazy timeout sweeps and strided phase sampling.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_batched_closed_loop<F>(
        &self,
        max_streams: usize,
        quota: Option<u64>,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &Bytes,
        timeout: Duration,
        clock: &Clock,
        stop: &tokio_util::sync::CancellationToken,
        mut on_event: F,
    ) where
        F: FnMut(BatchedH2Event) -> bool,
    {
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::task::{Context, Poll, Wake, Waker};

        struct H2ReadySet {
            words: Vec<AtomicU64>,
            notified: AtomicBool,
            parent: std::sync::Mutex<Option<Waker>>,
        }

        impl H2ReadySet {
            fn new(num_slots: usize) -> Self {
                let n_words = num_slots.div_ceil(64).max(1);
                let mut words = Vec::with_capacity(n_words);
                for _ in 0..n_words {
                    words.push(AtomicU64::new(0));
                }
                Self {
                    words,
                    notified: AtomicBool::new(false),
                    parent: std::sync::Mutex::new(None),
                }
            }

            #[inline]
            fn mark_ready(&self, slot: usize) {
                let word = slot >> 6;
                let bit = 1u64 << (slot & 63);
                self.words[word].fetch_or(bit, Ordering::Release);
                if !self.notified.swap(true, Ordering::AcqRel)
                    && let Ok(guard) = self.parent.lock()
                    && let Some(w) = guard.as_ref()
                {
                    w.wake_by_ref();
                }
            }

            #[inline]
            fn register_parent(&self, waker: &Waker) {
                if let Ok(mut guard) = self.parent.lock()
                    && guard
                        .as_ref()
                        .is_none_or(|existing| !existing.will_wake(waker))
                {
                    *guard = Some(waker.clone());
                }
            }
        }

        struct SlotWaker {
            set: Arc<H2ReadySet>,
            slot: usize,
        }

        impl Wake for SlotWaker {
            #[inline]
            fn wake(self: Arc<Self>) {
                self.set.mark_ready(self.slot);
            }

            #[inline]
            fn wake_by_ref(self: &Arc<Self>) {
                self.set.mark_ready(self.slot);
            }
        }

        let max_streams = max_streams.max(1);
        let timeout_ns = timeout.as_nanos().min(u64::MAX as u128) as u64;
        let timeout_sweep_ns = (timeout_ns / 4).clamp(1_000_000, 5_000_000);
        let end_of_stream = body.is_empty();
        let bytes_sent = body.len() as u64;
        let follow_redirects = self.protocol.follow_redirects > 0;
        let record_phases = self.record_phase_timings;

        let ready_set = Arc::new(H2ReadySet::new(max_streams));
        let slot_wakers: Vec<Waker> = (0..max_streams)
            .map(|slot| {
                Waker::from(Arc::new(SlotWaker {
                    set: Arc::clone(&ready_set),
                    slot,
                }))
            })
            .collect();

        let mut sent_total = 0u64;
        let mut sender: Option<CachedH2Sender> = None;
        let mut slots: Vec<Option<InFlightH2Stream>> = (0..max_streams).map(|_| None).collect();
        let mut free_slots: Vec<usize> = (0..max_streams).rev().collect();
        let mut in_flight_count = 0usize;
        let mut newly_dispatched: Vec<usize> = Vec::with_capacity(max_streams);
        let mut abort_loop = false;

        while !abort_loop {
            if stop.is_cancelled() && in_flight_count == 0 {
                break;
            }
            if let Some(q) = quota
                && sent_total >= q
                && in_flight_count == 0
            {
                break;
            }

            let want_more = !stop.is_cancelled() && quota.is_none_or(|q| sent_total < q);
            if sender.is_none() && want_more {
                let mut conn_phases = PhaseTimings::default();
                let t0 = clock.raw();
                let sender_res = match tokio::time::timeout(
                    timeout,
                    self.get_sender(clock, &mut conn_phases),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => Err(TransportErrorKind::Timeout),
                };
                match sender_res {
                    Ok(pair) => {
                        sender = Some(pair);
                    }
                    Err(kind) => {
                        sent_total += 1;
                        let elapsed_ns = clock.delta_as_nanos(t0, clock.raw());
                        if !on_event(BatchedH2Event::Err {
                            req_id: sent_total,
                            kind,
                            phases: conn_phases,
                            elapsed_ns,
                        }) {
                            break;
                        }
                        tokio::task::yield_now().await;
                        continue;
                    }
                }
            }

            let mut needs_reconnect = false;
            let mut deadline_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
            let mut last_timeout_sweep_raw = clock.raw();
            let mut registered_waker: Option<Waker> = None;

            std::future::poll_fn(|cx| {
                if registered_waker
                    .as_ref()
                    .is_none_or(|w| !w.will_wake(cx.waker()))
                {
                    ready_set.register_parent(cx.waker());
                    registered_waker = Some(cx.waker().clone());
                }
                let mut poll_newly_only = false;
                loop {
                    let now_raw = clock.raw();
                    let check_timeouts = !poll_newly_only
                        && clock.delta_as_nanos(last_timeout_sweep_raw, now_raw)
                            >= timeout_sweep_ns;
                    if check_timeouts {
                        last_timeout_sweep_raw = now_raw;
                    }

                    let poll_slot = |slot: &mut Option<InFlightH2Stream>,
                                     waker: &Waker,
                                     check_to: bool|
                     -> Option<BatchedH2Event> {
                        let stream = slot.as_mut()?;
                        let mut slot_cx = Context::from_waker(waker);
                        let req_id = stream.req_id;
                        let start_raw = stream.start_raw;
                        let t_send = stream.t_send;
                        let sample_this = t_send != 0;
                        loop {
                            match &mut stream.state {
                                StreamPhase::AwaitHeaders { resp_fut } => {
                                    match Pin::new(resp_fut).poll(&mut slot_cx) {
                                        Poll::Ready(Ok(resp)) => {
                                            let status_code = resp.status().as_u16();
                                            let redirect_location = if follow_redirects
                                                && matches!(
                                                    status_code,
                                                    301 | 302 | 303 | 307 | 308
                                                ) {
                                                resp.headers()
                                                    .get(http::header::LOCATION)
                                                    .and_then(|v| v.to_str().ok())
                                                    .map(ToOwned::to_owned)
                                            } else {
                                                None
                                            };
                                            let t_headers = if sample_this {
                                                stream.phases.ttfb_ns =
                                                    clock.delta_as_nanos(t_send, now_raw);
                                                now_raw
                                            } else {
                                                0
                                            };
                                            let recv_body = resp.into_body();
                                            if recv_body.is_end_stream() {
                                                let end_raw = now_raw;
                                                let raw_latency_ns =
                                                    clock.delta_as_nanos(start_raw, end_raw);
                                                return Some(BatchedH2Event::Ok {
                                                    req_id,
                                                    resp: LeanResponse {
                                                        status_code,
                                                        bytes_sent,
                                                        bytes_received: 0,
                                                        phases: stream.phases,
                                                        raw_latency_ns,
                                                        completed_raw: end_raw,
                                                        keep_alive: true,
                                                    },
                                                    redirect_location,
                                                });
                                            }
                                            stream.state = StreamPhase::DrainBody {
                                                status_code,
                                                redirect_location,
                                                recv_body,
                                                bytes_received: 0,
                                                t_headers,
                                            };
                                            continue;
                                        }
                                        Poll::Ready(Err(_)) => {
                                            let elapsed_ns =
                                                clock.delta_as_nanos(start_raw, now_raw);
                                            return Some(BatchedH2Event::Err {
                                                req_id,
                                                kind: TransportErrorKind::TcpReset,
                                                phases: stream.phases,
                                                elapsed_ns,
                                            });
                                        }
                                        Poll::Pending => {
                                            if check_to
                                                && clock.delta_as_nanos(start_raw, now_raw)
                                                    >= timeout_ns
                                            {
                                                let elapsed_ns =
                                                    clock.delta_as_nanos(start_raw, now_raw);
                                                return Some(BatchedH2Event::Err {
                                                    req_id,
                                                    kind: TransportErrorKind::Timeout,
                                                    phases: stream.phases,
                                                    elapsed_ns,
                                                });
                                            }
                                            return None;
                                        }
                                    }
                                }
                                StreamPhase::DrainBody {
                                    status_code,
                                    redirect_location,
                                    recv_body,
                                    bytes_received,
                                    t_headers,
                                } => loop {
                                    match recv_body.poll_data(&mut slot_cx) {
                                        Poll::Ready(Some(Ok(chunk))) => {
                                            let len = chunk.len();
                                            *bytes_received += len as u64;
                                            if len > 0 {
                                                let _ =
                                                    recv_body.flow_control().release_capacity(len);
                                            }
                                            if recv_body.is_end_stream() {
                                                let end_raw = now_raw;
                                                if sample_this {
                                                    stream.phases.body_read_ns =
                                                        clock.delta_as_nanos(*t_headers, end_raw);
                                                }
                                                let raw_latency_ns =
                                                    clock.delta_as_nanos(start_raw, end_raw);
                                                return Some(BatchedH2Event::Ok {
                                                    req_id,
                                                    resp: LeanResponse {
                                                        status_code: *status_code,
                                                        bytes_sent,
                                                        bytes_received: *bytes_received,
                                                        phases: stream.phases,
                                                        raw_latency_ns,
                                                        completed_raw: end_raw,
                                                        keep_alive: true,
                                                    },
                                                    redirect_location: redirect_location.take(),
                                                });
                                            }
                                        }
                                        Poll::Ready(None) => {
                                            let end_raw = now_raw;
                                            if sample_this {
                                                stream.phases.body_read_ns =
                                                    clock.delta_as_nanos(*t_headers, end_raw);
                                            }
                                            let raw_latency_ns =
                                                clock.delta_as_nanos(start_raw, end_raw);
                                            return Some(BatchedH2Event::Ok {
                                                req_id,
                                                resp: LeanResponse {
                                                    status_code: *status_code,
                                                    bytes_sent,
                                                    bytes_received: *bytes_received,
                                                    phases: stream.phases,
                                                    raw_latency_ns,
                                                    completed_raw: end_raw,
                                                    keep_alive: true,
                                                },
                                                redirect_location: redirect_location.take(),
                                            });
                                        }
                                        Poll::Ready(Some(Err(_))) => {
                                            let elapsed_ns =
                                                clock.delta_as_nanos(start_raw, now_raw);
                                            return Some(BatchedH2Event::Err {
                                                req_id,
                                                kind: TransportErrorKind::TcpReset,
                                                phases: stream.phases,
                                                elapsed_ns,
                                            });
                                        }
                                        Poll::Pending => {
                                            if check_to
                                                && clock.delta_as_nanos(start_raw, now_raw)
                                                    >= timeout_ns
                                            {
                                                let elapsed_ns =
                                                    clock.delta_as_nanos(start_raw, now_raw);
                                                return Some(BatchedH2Event::Err {
                                                    req_id,
                                                    kind: TransportErrorKind::Timeout,
                                                    phases: stream.phases,
                                                    elapsed_ns,
                                                });
                                            }
                                            return None;
                                        }
                                    }
                                },
                            }
                        }
                    };

                    let mut phase_a_completed = false;
                    if poll_newly_only {
                        for idx in newly_dispatched.drain(..) {
                            if let Some(evt) = poll_slot(&mut slots[idx], &slot_wakers[idx], false)
                            {
                                phase_a_completed = true;
                                slots[idx] = None;
                                in_flight_count -= 1;
                                free_slots.push(idx);
                                if !on_event(evt) {
                                    abort_loop = true;
                                    return Poll::Ready(());
                                }
                            }
                        }
                    } else if check_timeouts {
                        ready_set.notified.store(false, Ordering::Release);
                        for w in &ready_set.words {
                            w.store(0, Ordering::Release);
                        }
                        for idx in 0..max_streams {
                            if slots[idx].is_some()
                                && let Some(evt) =
                                    poll_slot(&mut slots[idx], &slot_wakers[idx], true)
                            {
                                phase_a_completed = true;
                                slots[idx] = None;
                                in_flight_count -= 1;
                                free_slots.push(idx);
                                if !on_event(evt) {
                                    abort_loop = true;
                                    return Poll::Ready(());
                                }
                            }
                        }
                    } else {
                        ready_set.notified.store(false, Ordering::Release);
                        for (w_idx, word_atomic) in ready_set.words.iter().enumerate() {
                            let mut bits = word_atomic.swap(0, Ordering::AcqRel);
                            let base = w_idx << 6;
                            while bits != 0 {
                                let tz = bits.trailing_zeros() as usize;
                                bits &= bits - 1;
                                let idx = base + tz;
                                if idx < max_streams
                                    && let Some(evt) =
                                        poll_slot(&mut slots[idx], &slot_wakers[idx], false)
                                {
                                    phase_a_completed = true;
                                    slots[idx] = None;
                                    in_flight_count -= 1;
                                    free_slots.push(idx);
                                    if !on_event(evt) {
                                        abort_loop = true;
                                        return Poll::Ready(());
                                    }
                                }
                            }
                        }
                    }

                    newly_dispatched.clear();
                    let can_dispatch = !stop.is_cancelled() && quota.is_none_or(|q| sent_total < q);
                    if can_dispatch && in_flight_count < max_streams {
                        if let Some((gen_id, ref mut sr)) = sender {
                            let dispatch_raw = now_raw;
                            while in_flight_count < max_streams
                                && !stop.is_cancelled()
                                && quota.is_none_or(|q| sent_total < q)
                            {
                                match sr.poll_ready(cx) {
                                    Poll::Ready(Ok(())) => {
                                        let req = build_h2_request(method, uri, headers);
                                        let start_raw = dispatch_raw;
                                        let sample_this = record_phases
                                            && (sent_total < 64 || (sent_total & 15) == 0);
                                        let t_send = if sample_this { start_raw } else { 0 };
                                        match sr.send_request(req, end_of_stream) {
                                            Ok((resp_fut, mut send_stream)) => {
                                                sent_total += 1;
                                                if !end_of_stream
                                                    && send_stream
                                                        .send_data(body.clone(), true)
                                                        .is_err()
                                                {
                                                    self.invalidate_generation(gen_id);
                                                    sender = None;
                                                    needs_reconnect = true;
                                                    let elapsed_ns = clock
                                                        .delta_as_nanos(start_raw, clock.raw());
                                                    if !on_event(BatchedH2Event::Err {
                                                        req_id: sent_total,
                                                        kind: TransportErrorKind::TcpReset,
                                                        phases: PhaseTimings {
                                                            connection_reused: true,
                                                            ..Default::default()
                                                        },
                                                        elapsed_ns,
                                                    }) {
                                                        abort_loop = true;
                                                    }
                                                    return Poll::Ready(());
                                                }
                                                let slot_idx =
                                                    free_slots.pop().expect("free slot available");
                                                slots[slot_idx] = Some(InFlightH2Stream {
                                                    req_id: sent_total,
                                                    start_raw,
                                                    t_send,
                                                    phases: PhaseTimings {
                                                        connection_reused: true,
                                                        ..Default::default()
                                                    },
                                                    state: StreamPhase::AwaitHeaders { resp_fut },
                                                });
                                                in_flight_count += 1;
                                                newly_dispatched.push(slot_idx);
                                            }
                                            Err(_) => {
                                                self.invalidate_generation(gen_id);
                                                sender = None;
                                                needs_reconnect = true;
                                                return Poll::Ready(());
                                            }
                                        }
                                    }
                                    Poll::Ready(Err(_)) => {
                                        self.invalidate_generation(gen_id);
                                        sender = None;
                                        // Fail any orphaned in-flight streams on the dead connection.
                                        let err_raw = clock.raw();
                                        for slot in &mut slots {
                                            if let Some(st) = slot.take() {
                                                in_flight_count = in_flight_count.saturating_sub(1);
                                                let elapsed_ns =
                                                    clock.delta_as_nanos(st.start_raw, err_raw);
                                                if !on_event(BatchedH2Event::Err {
                                                    req_id: st.req_id,
                                                    kind: TransportErrorKind::TcpReset,
                                                    phases: st.phases,
                                                    elapsed_ns,
                                                }) {
                                                    abort_loop = true;
                                                    break;
                                                }
                                            }
                                        }
                                        needs_reconnect = true;
                                        return Poll::Ready(());
                                    }
                                    Poll::Pending => break,
                                }
                            }
                        } else {
                            needs_reconnect = true;
                            return Poll::Ready(());
                        }
                    }

                    if in_flight_count == 0
                        && (stop.is_cancelled() || quota.is_some_and(|q| sent_total >= q))
                    {
                        return Poll::Ready(());
                    }

                    if !newly_dispatched.is_empty() {
                        poll_newly_only = true;
                        continue;
                    }
                    if phase_a_completed && in_flight_count < max_streams && can_dispatch {
                        poll_newly_only = true;
                        continue;
                    }
                    if ready_set
                        .words
                        .iter()
                        .any(|w| w.load(Ordering::Acquire) != 0)
                    {
                        poll_newly_only = false;
                        continue;
                    }

                    if in_flight_count > 0 {
                        let sleep = deadline_sleep
                            .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                        if sleep.as_mut().poll(cx).is_ready() {
                            let wake_dur = timeout.min(Duration::from_millis(250));
                            sleep.as_mut().reset(tokio::time::Instant::now() + wake_dur);
                            let _ = sleep.as_mut().poll(cx);
                            poll_newly_only = false;
                            continue;
                        }
                    }
                    return Poll::Pending;
                }
            })
            .await;

            if needs_reconnect {
                continue;
            }
        }
    }
}
