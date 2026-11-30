use crate::dns::DnsCache;
use crate::lean_http1::{LeanResponse, dial_tuned_tcp};
use crate::timed_io::{IoPhaseTracker, TimedIo};
use crate::tls::TlsContext;
use crate::watchdog::WatchdogCounters;
use bytes::Bytes;
use celer_core::{PhaseTimings, ProtocolConfig, TransportErrorKind};
use http::{HeaderMap, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use quanta::Clock;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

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
        }
    }

    pub fn close(&mut self) {
        self.sender = None;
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

        let t_tcp = clock.raw();
        let tcp = dial_tuned_tcp(addr, local_ip, &self.watchdog_counters).await?;
        phases.tcp_connect_ns = clock.delta_as_nanos(t_tcp, clock.raw());

        if let Some(tls_ctx) = &self.tls {
            let t_tls = clock.raw();
            let tls_stream = tls_ctx
                .connector
                .connect(tls_ctx.server_name.clone(), tcp)
                .await
                .map_err(|_| TransportErrorKind::TlsError)?;
            phases.tls_handshake_ns = clock.delta_as_nanos(t_tls, clock.raw());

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
                let mut h2_builder = http2::Builder::new(TokioExecutor::new());
                if let Some(win) = self.protocol.h2_initial_stream_window {
                    h2_builder.initial_stream_window_size(win);
                } else {
                    h2_builder.adaptive_window(true);
                }
                if let Some(cwin) = self.protocol.h2_initial_conn_window {
                    h2_builder.initial_connection_window_size(cwin);
                }
                if let Some(ka) = self.protocol.h2_keepalive_interval {
                    h2_builder.keep_alive_interval(ka);
                }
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
                let mut h2_builder = http2::Builder::new(TokioExecutor::new());
                if let Some(win) = self.protocol.h2_initial_stream_window {
                    h2_builder.initial_stream_window_size(win);
                } else {
                    h2_builder.adaptive_window(true);
                }
                if let Some(cwin) = self.protocol.h2_initial_conn_window {
                    h2_builder.initial_connection_window_size(cwin);
                }
                if let Some(ka) = self.protocol.h2_keepalive_interval {
                    h2_builder.keep_alive_interval(ka);
                }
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

        let mut req_builder = Request::builder().method(method.clone()).uri(uri.clone());
        for (k, v) in headers {
            req_builder = req_builder.header(k, v);
        }
        let req = req_builder.body(Full::new(body.clone())).map_err(|_| {
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            (TransportErrorKind::ProtocolError, phases, elapsed)
        })?;

        let resp_res = match self.sender.as_mut().unwrap() {
            HyperSender::Http1(s) => s.send_request(req).await,
            HyperSender::Http2(s) => s.send_request(req).await,
        };

        let mut resp = match resp_res {
            Ok(r) => r,
            Err(_) => {
                self.close();
                let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                return Err((TransportErrorKind::TcpReset, phases, elapsed));
            }
        };

        let status_code = resp.status().as_u16();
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

        let raw_latency_ns = clock.delta_as_nanos(start_raw, clock.raw());
        let reuse = self.protocol.keep_alive || self.protocol.http2;
        if !reuse {
            self.close();
        }

        Ok(LeanResponse {
            status_code,
            bytes_sent,
            bytes_received,
            phases,
            raw_latency_ns,
            keep_alive: reuse,
        })
    }
}
