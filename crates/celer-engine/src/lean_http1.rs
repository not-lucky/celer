use crate::dns::DnsCache;
use crate::tls::TlsContext;
use crate::watchdog::WatchdogCounters;
use bytes::Bytes;
use celer_core::{PhaseTimings, TransportErrorKind};
use quanta::Clock;
use socket2::{Domain, Protocol, Socket, Type};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

/// Pre-allocated per-connection read buffer size (64 KB per spec 03-transport-engine.md).
pub const LEAN_READ_BUF_SIZE: usize = 64 * 1024;

/// Result of a single Lean HTTP/1.1 request/response exchange.
#[derive(Debug, Clone, Copy)]
pub struct LeanResponse {
    pub status_code: u16,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub phases: PhaseTimings,
    pub raw_latency_ns: u64,
    pub keep_alive: bool,
}

enum LeanStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl LeanStream {
    #[inline]
    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.write_all(buf).await,
            Self::Tls(s) => s.write_all(buf).await,
        }
    }

    #[inline]
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }
}

/// Persistent per-VU Lean SIMD HTTP/1.1 connection with a reusable 64 KB read slab.
///
/// Steady-state keep-alive requests perform **0 heap allocations**.
pub struct LeanConnection {
    stream: Option<LeanStream>,
    read_buf: Vec<u8>,
    filled: usize,
    consumed: usize,
    dns: Arc<DnsCache>,
    tls: Option<TlsContext>,
    local_addrs: Vec<IpAddr>,
    local_addr_idx: usize,
    watchdog_counters: Arc<WatchdogCounters>,
    keep_alive: bool,
    record_phase_timings: bool,
}

impl LeanConnection {
    pub fn new(
        dns: Arc<DnsCache>,
        tls: Option<TlsContext>,
        local_addrs: Vec<IpAddr>,
        watchdog_counters: Arc<WatchdogCounters>,
        keep_alive: bool,
        record_phase_timings: bool,
    ) -> Self {
        Self {
            stream: None,
            read_buf: vec![0u8; LEAN_READ_BUF_SIZE],
            filled: 0,
            consumed: 0,
            dns,
            tls,
            local_addrs,
            local_addr_idx: 0,
            watchdog_counters,
            keep_alive,
            record_phase_timings,
        }
    }

    /// Drops the underlying socket immediately.
    pub fn close(&mut self) {
        self.stream = None;
        self.filled = 0;
        self.consumed = 0;
    }

    /// Executes a single HTTP/1.1 request using pre-serialized wire bytes (`wire_req`).
    ///
    /// Performs zero heap allocations when reusing an existing keep-alive connection.
    pub async fn execute(
        &mut self,
        wire_req: &Bytes,
        timeout: Duration,
        clock: &Clock,
    ) -> Result<LeanResponse, (TransportErrorKind, PhaseTimings, u64)> {
        let start_raw = clock.raw();
        let fut = self.execute_inner(wire_req, clock, start_raw);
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

    /// Executes a pipelined batch of `pipeline_depth` identical pre-serialized requests in a single write.
    pub async fn execute_pipeline(
        &mut self,
        batched_wire: &Bytes,
        single_req_len: u64,
        pipeline_depth: usize,
        timeout: Duration,
        clock: &Clock,
        out_responses: &mut [Option<LeanResponse>],
    ) -> Result<usize, (TransportErrorKind, PhaseTimings, u64)> {
        let start_raw = clock.raw();
        let fut = self.execute_pipeline_inner(
            batched_wire,
            single_req_len,
            pipeline_depth,
            clock,
            start_raw,
            out_responses,
        );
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
        if self.stream.is_some() {
            phases.connection_reused = true;
            return Ok(());
        }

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
            self.stream = Some(LeanStream::Tls(Box::new(tls_stream)));
        } else {
            self.stream = Some(LeanStream::Plain(tcp));
        }
        self.filled = 0;
        self.consumed = 0;
        Ok(())
    }

    async fn execute_inner(
        &mut self,
        wire_req: &Bytes,
        clock: &Clock,
        start_raw: u64,
    ) -> Result<LeanResponse, (TransportErrorKind, PhaseTimings, u64)> {
        let mut phases = PhaseTimings::default();
        if let Err(kind) = self.ensure_connected(clock, &mut phases).await {
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((kind, phases, elapsed));
        }

        let t_write = if self.record_phase_timings {
            clock.raw()
        } else {
            0
        };
        let write_res = self.stream.as_mut().unwrap().write_all(wire_req).await;
        if let Err(e) = write_res {
            let kind = classify_io_error(&e, &self.watchdog_counters);
            self.close();
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((kind, phases, elapsed));
        }
        let t_after_write = if self.record_phase_timings {
            let now = clock.raw();
            phases.req_write_ns = clock.delta_as_nanos(t_write, now);
            now
        } else {
            0
        };

        match self
            .read_single_response(clock, t_after_write, &mut phases)
            .await
        {
            Ok((status_code, bytes_received, server_keep_alive)) => {
                let raw_latency_ns = clock.delta_as_nanos(start_raw, clock.raw());
                let reuse = self.keep_alive && server_keep_alive;
                if !reuse {
                    self.close();
                }
                Ok(LeanResponse {
                    status_code,
                    bytes_sent: wire_req.len() as u64,
                    bytes_received,
                    phases,
                    raw_latency_ns,
                    keep_alive: reuse,
                })
            }
            Err(kind) => {
                self.close();
                let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                Err((kind, phases, elapsed))
            }
        }
    }

    async fn execute_pipeline_inner(
        &mut self,
        batched_wire: &Bytes,
        single_req_len: u64,
        pipeline_depth: usize,
        clock: &Clock,
        start_raw: u64,
        out_responses: &mut [Option<LeanResponse>],
    ) -> Result<usize, (TransportErrorKind, PhaseTimings, u64)> {
        let mut phases = PhaseTimings::default();
        if let Err(kind) = self.ensure_connected(clock, &mut phases).await {
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((kind, phases, elapsed));
        }

        let t_write = if self.record_phase_timings {
            clock.raw()
        } else {
            0
        };
        if let Err(e) = self.stream.as_mut().unwrap().write_all(batched_wire).await {
            let kind = classify_io_error(&e, &self.watchdog_counters);
            self.close();
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((kind, phases, elapsed));
        }
        let t_after_write = if self.record_phase_timings {
            let now = clock.raw();
            phases.req_write_ns = clock.delta_as_nanos(t_write, now);
            now
        } else {
            0
        };

        let mut completed = 0usize;
        let depth = pipeline_depth.min(out_responses.len());
        for slot in out_responses.iter_mut().take(depth) {
            let mut item_phases = if completed == 0 {
                phases
            } else {
                PhaseTimings {
                    connection_reused: true,
                    ..Default::default()
                }
            };
            match self
                .read_single_response(clock, t_after_write, &mut item_phases)
                .await
            {
                Ok((status_code, bytes_received, server_keep_alive)) => {
                    let raw_latency_ns = clock.delta_as_nanos(start_raw, clock.raw());
                    let reuse = self.keep_alive && server_keep_alive;
                    *slot = Some(LeanResponse {
                        status_code,
                        bytes_sent: single_req_len,
                        bytes_received,
                        phases: item_phases,
                        raw_latency_ns,
                        keep_alive: reuse,
                    });
                    completed += 1;
                    if !reuse {
                        self.close();
                        break;
                    }
                }
                Err(kind) => {
                    self.close();
                    if completed == 0 {
                        let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
                        return Err((kind, item_phases, elapsed));
                    }
                    break;
                }
            }
        }
        Ok(completed)
    }

    /// Reads and parses a single HTTP/1.1 response from the reusable 64 KB buffer using SIMD `httparse`.
    async fn read_single_response(
        &mut self,
        clock: &Clock,
        t_after_write: u64,
        phases: &mut PhaseTimings,
    ) -> Result<(u16, u64, bool), TransportErrorKind> {
        let mut first_byte_raw: Option<u64> = None;

        // Compact unconsumed bytes to the front of the reusable buffer if needed.
        if self.consumed > 0 {
            if self.consumed < self.filled {
                self.read_buf.copy_within(self.consumed..self.filled, 0);
                self.filled -= self.consumed;
            } else {
                self.filled = 0;
            }
            self.consumed = 0;
        }

        // Phase 1: Read until complete HTTP/1.1 response headers are parsed.
        let (status_code, header_len, framing, server_keep_alive) = loop {
            if self.filled > 0 {
                let mut headers = [httparse::EMPTY_HEADER; 64];
                let mut resp = httparse::Response::new(&mut headers);
                match resp.parse(&self.read_buf[..self.filled]) {
                    Ok(httparse::Status::Complete(header_len)) => {
                        let code = resp.code.ok_or(TransportErrorKind::ProtocolError)?;
                        let version = resp.version.unwrap_or(1);
                        let mut content_length: Option<usize> = None;
                        let mut chunked = false;
                        let mut conn_close = false;
                        let mut conn_keep_alive = false;

                        for h in resp.headers.iter() {
                            if h.name.eq_ignore_ascii_case("content-length") {
                                if let Ok(s) = std::str::from_utf8(h.value)
                                    && let Ok(len) = s.trim().parse::<usize>()
                                {
                                    content_length = Some(len);
                                }
                            } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                                if let Ok(s) = std::str::from_utf8(h.value)
                                    && s.to_ascii_lowercase().contains("chunked")
                                {
                                    chunked = true;
                                }
                            } else if h.name.eq_ignore_ascii_case("connection")
                                && let Ok(s) = std::str::from_utf8(h.value)
                            {
                                if s.eq_ignore_ascii_case("close") {
                                    conn_close = true;
                                } else if s.eq_ignore_ascii_case("keep-alive") {
                                    conn_keep_alive = true;
                                }
                            }
                        }

                        let keep_alive = if conn_close {
                            false
                        } else if version == 1 {
                            true
                        } else {
                            conn_keep_alive
                        };

                        let framing = if code == 204 || code == 304 || (100..200).contains(&code) {
                            BodyFraming::ContentLength(0)
                        } else if chunked {
                            BodyFraming::Chunked
                        } else if let Some(len) = content_length {
                            BodyFraming::ContentLength(len)
                        } else if !keep_alive {
                            BodyFraming::UntilEof
                        } else {
                            BodyFraming::ContentLength(0)
                        };

                        break (code, header_len, framing, keep_alive);
                    }
                    Ok(httparse::Status::Partial) => {
                        if self.filled == self.read_buf.len() {
                            return Err(TransportErrorKind::ProtocolError);
                        }
                    }
                    Err(_) => return Err(TransportErrorKind::ProtocolError),
                }
            }

            let n = self
                .stream
                .as_mut()
                .unwrap()
                .read(&mut self.read_buf[self.filled..])
                .await
                .map_err(|e| classify_io_error(&e, &self.watchdog_counters))?;
            if n == 0 {
                return Err(TransportErrorKind::TcpReset);
            }
            if first_byte_raw.is_none() && self.record_phase_timings {
                let now = clock.raw();
                first_byte_raw = Some(now);
                phases.ttfb_ns = clock.delta_as_nanos(t_after_write, now);
            }
            self.filled += n;
        };

        // Phase 2: Drain the response body cleanly with zero allocations.
        self.consumed = header_len;
        let body_bytes: u64 = match framing {
            BodyFraming::ContentLength(mut remaining) => {
                let mut total = 0u64;
                let avail = self.filled - self.consumed;
                let take = avail.min(remaining);
                self.consumed += take;
                remaining -= take;
                total += take as u64;

                while remaining > 0 {
                    // Buffer is fully consumed; read directly into index 0.
                    self.filled = 0;
                    self.consumed = 0;
                    let n = self
                        .stream
                        .as_mut()
                        .unwrap()
                        .read(&mut self.read_buf)
                        .await
                        .map_err(|e| classify_io_error(&e, &self.watchdog_counters))?;
                    if n == 0 {
                        return Err(TransportErrorKind::TcpReset);
                    }
                    self.filled = n;
                    let take = n.min(remaining);
                    self.consumed = take;
                    remaining -= take;
                    total += take as u64;
                }
                total
            }
            BodyFraming::Chunked => self.drain_chunked_body().await?,
            BodyFraming::UntilEof => {
                let mut total = (self.filled - self.consumed) as u64;
                self.filled = 0;
                self.consumed = 0;
                loop {
                    let n = self
                        .stream
                        .as_mut()
                        .unwrap()
                        .read(&mut self.read_buf)
                        .await
                        .map_err(|e| classify_io_error(&e, &self.watchdog_counters))?;
                    if n == 0 {
                        break;
                    }
                    total += n as u64;
                }
                total
            }
        };

        if let Some(fb) = first_byte_raw {
            phases.body_read_ns = clock.delta_as_nanos(fb, clock.raw());
        }

        Ok((
            status_code,
            header_len as u64 + body_bytes,
            server_keep_alive,
        ))
    }

    async fn drain_chunked_body(&mut self) -> Result<u64, TransportErrorKind> {
        let mut total = 0u64;
        loop {
            // Ensure we have a chunk-size line ending in \r\n.
            let line_end = loop {
                if let Some(pos) = find_crlf(&self.read_buf[self.consumed..self.filled]) {
                    break self.consumed + pos;
                }
                self.compact_and_read().await?;
            };

            let size_slice = &self.read_buf[self.consumed..line_end];
            let size_str = std::str::from_utf8(size_slice)
                .map_err(|_| TransportErrorKind::ProtocolError)?
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let chunk_size = usize::from_str_radix(size_str, 16)
                .map_err(|_| TransportErrorKind::ProtocolError)?;

            // Advance past chunk-size + \r\n.
            let line_bytes = (line_end - self.consumed) + 2;
            self.consumed = line_end + 2;
            total += line_bytes as u64;

            if chunk_size == 0 {
                // Consume trailing \r\n (or trailers ending in \r\n\r\n).
                loop {
                    let rem = &self.read_buf[self.consumed..self.filled];
                    if rem.starts_with(b"\r\n") {
                        self.consumed += 2;
                        total += 2;
                        return Ok(total);
                    }
                    if let Some(pos) = find_double_crlf(rem) {
                        let advance = pos + 4;
                        self.consumed += advance;
                        total += advance as u64;
                        return Ok(total);
                    }
                    self.compact_and_read().await?;
                }
            }

            // Drain chunk_size bytes + trailing \r\n.
            let mut need = chunk_size + 2;
            while need > 0 {
                let avail = self.filled - self.consumed;
                if avail == 0 {
                    self.filled = 0;
                    self.consumed = 0;
                    let n = self
                        .stream
                        .as_mut()
                        .unwrap()
                        .read(&mut self.read_buf)
                        .await
                        .map_err(|e| classify_io_error(&e, &self.watchdog_counters))?;
                    if n == 0 {
                        return Err(TransportErrorKind::TcpReset);
                    }
                    self.filled = n;
                    continue;
                }
                let take = avail.min(need);
                self.consumed += take;
                need -= take;
                total += take as u64;
            }
        }
    }

    async fn compact_and_read(&mut self) -> Result<(), TransportErrorKind> {
        if self.consumed > 0 {
            if self.consumed < self.filled {
                self.read_buf.copy_within(self.consumed..self.filled, 0);
                self.filled -= self.consumed;
            } else {
                self.filled = 0;
            }
            self.consumed = 0;
        }
        if self.filled == self.read_buf.len() {
            return Err(TransportErrorKind::ProtocolError);
        }
        let n = self
            .stream
            .as_mut()
            .unwrap()
            .read(&mut self.read_buf[self.filled..])
            .await
            .map_err(|e| classify_io_error(&e, &self.watchdog_counters))?;
        if n == 0 {
            return Err(TransportErrorKind::TcpReset);
        }
        self.filled += n;
        Ok(())
    }
}

enum BodyFraming {
    ContentLength(usize),
    Chunked,
    UntilEof,
}

#[inline]
fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

#[inline]
fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Opens a low-level tuned TCP socket via `socket2` (`TCP_NODELAY`, `TCP_QUICKACK` on Linux,
/// `SO_REUSEADDR`, and optional `--local-addr` binding).
pub async fn dial_tuned_tcp(
    addr: SocketAddr,
    local_ip: Option<IpAddr>,
    counters: &WatchdogCounters,
) -> Result<TcpStream, TransportErrorKind> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| classify_io_error(&e, counters))?;
    let _ = socket.set_nodelay(true);
    let _ = socket.set_reuse_address(true);
    socket
        .set_nonblocking(true)
        .map_err(|e| classify_io_error(&e, counters))?;

    if let Some(ip) = local_ip {
        let local_addr = SocketAddr::new(ip, 0);
        socket
            .bind(&local_addr.into())
            .map_err(|e| classify_io_error(&e, counters))?;
    }

    match socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::WouldBlock || is_in_progress(&e) => {}
        Err(e) => return Err(classify_io_error(&e, counters)),
    }

    let std_stream: std::net::TcpStream = socket.into();
    let tcp = TcpStream::from_std(std_stream).map_err(|e| classify_io_error(&e, counters))?;
    tcp.writable()
        .await
        .map_err(|e| classify_io_error(&e, counters))?;

    if let Some(err) = tcp
        .take_error()
        .map_err(|e| classify_io_error(&e, counters))?
    {
        return Err(classify_io_error(&err, counters));
    }

    let _ = tcp.set_nodelay(true);

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = tcp.as_raw_fd();
        let one: libc::c_int = 1;
        // SAFETY: `fd` is a valid open TCP socket descriptor and `one` is a valid c_int.
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                (&raw const one).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    Ok(tcp)
}

fn is_in_progress(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(e.raw_os_error(), Some(libc::EINPROGRESS))
    }
    #[cfg(not(unix))]
    {
        let _ = e;
        false
    }
}

/// Maps `std::io::Error` into mutually exclusive `TransportErrorKind` and updates watchdog counters.
pub fn classify_io_error(e: &std::io::Error, counters: &WatchdogCounters) -> TransportErrorKind {
    #[cfg(unix)]
    if let Some(code) = e.raw_os_error() {
        if code == libc::EMFILE || code == libc::ENFILE {
            counters.fd_exhaustion.fetch_add(1, Ordering::Relaxed);
            return TransportErrorKind::LocalResourceError;
        }
        if code == libc::EADDRNOTAVAIL {
            counters.port_exhaustion.fetch_add(1, Ordering::Relaxed);
            return TransportErrorKind::LocalResourceError;
        }
    }
    let _ = counters;

    match e.kind() {
        ErrorKind::ConnectionRefused => TransportErrorKind::TcpRefused,
        ErrorKind::ConnectionReset
        | ErrorKind::BrokenPipe
        | ErrorKind::UnexpectedEof
        | ErrorKind::ConnectionAborted => TransportErrorKind::TcpReset,
        ErrorKind::TimedOut => TransportErrorKind::Timeout,
        ErrorKind::AddrNotAvailable => TransportErrorKind::LocalResourceError,
        _ => TransportErrorKind::ProtocolError,
    }
}
