use crate::dns::DnsCache;
use crate::tls::TlsContext;
use crate::watchdog::WatchdogCounters;
use bytes::Bytes;
use celer_core::{PhaseTimings, TransportErrorKind};
use flate2::write::GzDecoder;
use quanta::Clock;
use socket2::{Domain, Protocol, Socket, Type};
use std::future::Future;
use std::io::ErrorKind;
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

/// Per-connection header/small-body read buffer size (4 KB = 1 OS page, L3-cache friendly at c=512..2048).
pub const LEAN_READ_BUF_SIZE: usize = 4 * 1024;
/// Maximum header buffer size before rejecting oversized headers (64 KB).
const MAX_HEADER_BUF_SIZE: usize = 64 * 1024;
/// Thread-local large-body drain buffer size (128 KB) shared across all VUs on a `LocalSet` core.
const DRAIN_BUF_SIZE: usize = 128 * 1024;

thread_local! {
    static DRAIN_SCRATCH: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0u8; DRAIN_BUF_SIZE]);
    /// Shared per-core 128 KiB read buffer used synchronously between `readable().await` calls
    /// (zero per-connection read buffer allocation in steady-state plaintext HTTP/1.1).
    static SHARED_READ_BUF: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0u8; DRAIN_BUF_SIZE]);
}

struct DrainScratchGuard(Vec<u8>);

impl DrainScratchGuard {
    #[inline]
    fn acquire() -> Self {
        let mut buf = DRAIN_SCRATCH.with(|cell| std::mem::take(&mut *cell.borrow_mut()));
        if buf.len() < DRAIN_BUF_SIZE {
            buf.resize(DRAIN_BUF_SIZE, 0);
        }
        Self(buf)
    }
}

impl std::ops::Deref for DrainScratchGuard {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::DerefMut for DrainScratchGuard {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for DrainScratchGuard {
    #[inline]
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.0);
        if buf.capacity() >= DRAIN_BUF_SIZE {
            let _ = DRAIN_SCRATCH.try_with(|cell| {
                let mut slot = cell.borrow_mut();
                if slot.capacity() < buf.capacity() {
                    *slot = buf;
                }
            });
        }
    }
}

/// Reusable per-connection/per-stream timeout guard that avoids Tokio timer-wheel
/// insertion/removal on every steady-state request while enforcing exact nanosecond deadlines.
pub struct LazyTimeout {
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    armed_timeout: Duration,
    armed_start_raw: u64,
    armed_waker: Option<std::task::Waker>,
}

impl Default for LazyTimeout {
    fn default() -> Self {
        Self::new()
    }
}

impl LazyTimeout {
    #[inline]
    pub fn new() -> Self {
        Self {
            sleep: None,
            armed_timeout: Duration::MAX,
            armed_start_raw: 0,
            armed_waker: None,
        }
    }

    /// Drives `fut` to completion, returning `None` if `elapsed >= timeout`.
    #[inline]
    pub async fn run<F, T>(
        &mut self,
        timeout: Duration,
        start_raw: u64,
        clock: &Clock,
        fut: F,
    ) -> Option<T>
    where
        F: Future<Output = T>,
    {
        let timeout_ns = timeout.as_nanos().min(u64::MAX as u128) as u64;
        if timeout < self.armed_timeout {
            self.sleep = None;
            self.armed_waker = None;
        }
        let mut fut = std::pin::pin!(fut);
        let mut polled_once = false;
        std::future::poll_fn(|cx| {
            if let Poll::Ready(val) = fut.as_mut().poll(cx) {
                return Poll::Ready(Some(val));
            }
            // Fast path: on the first Pending of a request, if our reusable Sleep is already
            // registered on this exact task waker and has >50% of its window remaining, skip
            // re-polling Tokio's timer wheel. If the timer ever fires, the task wakes with
            // `polled_once == true` and runs the exact deadline check below.
            if !polled_once {
                polled_once = true;
                if self.sleep.is_some()
                    && self
                        .armed_waker
                        .as_ref()
                        .is_some_and(|w| w.will_wake(cx.waker()))
                {
                    if clock.delta_as_nanos(self.armed_start_raw, start_raw) < (timeout_ns >> 1) {
                        return Poll::Pending;
                    }
                    // Proactively slide the timer window forward so long sustained runs stay on
                    // the O(1) fast path instead of re-polling Tokio's timer wheel on every request.
                    if let Some(sleep) = self.sleep.as_mut() {
                        self.armed_timeout = timeout;
                        self.armed_start_raw = start_raw;
                        sleep.as_mut().reset(tokio::time::Instant::now() + timeout);
                    }
                }
            }
            let sleep = self.sleep.get_or_insert_with(|| {
                self.armed_timeout = timeout;
                self.armed_start_raw = start_raw;
                Box::pin(tokio::time::sleep(timeout))
            });
            loop {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => {
                        if !self
                            .armed_waker
                            .as_ref()
                            .is_some_and(|w| w.will_wake(cx.waker()))
                        {
                            self.armed_waker = Some(cx.waker().clone());
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(()) => {
                        let now_raw = clock.raw();
                        let elapsed_ns = clock.delta_as_nanos(start_raw, now_raw);
                        if elapsed_ns >= timeout_ns {
                            self.sleep = None;
                            self.armed_timeout = Duration::MAX;
                            self.armed_waker = None;
                            return Poll::Ready(None);
                        }
                        let remaining_ns = timeout_ns - elapsed_ns;
                        self.armed_timeout = Duration::from_nanos(remaining_ns);
                        self.armed_start_raw = now_raw;
                        sleep.as_mut().reset(
                            tokio::time::Instant::now() + Duration::from_nanos(remaining_ns),
                        );
                    }
                }
            }
        })
        .await
    }
}

/// Result of a single Lean HTTP/1.1 request/response exchange.
#[derive(Debug, Clone, Copy)]
pub struct LeanResponse {
    pub status_code: u16,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub phases: PhaseTimings,
    pub raw_latency_ns: u64,
    pub completed_raw: u64,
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
            Self::Plain(s) => {
                // Fast path: non-blocking try_write succeeds in 1 syscall on steady-state keep-alive.
                match s.try_write(buf) {
                    Ok(n) if n == buf.len() => Ok(()),
                    Ok(n) => s.write_all(&buf[n..]).await,
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => s.write_all(buf).await,
                    Err(e) => Err(e),
                }
            }
            Self::Tls(s) => {
                s.write_all(buf).await?;
                if s.get_ref().1.wants_write() {
                    s.flush().await?;
                }
                Ok(())
            }
        }
    }

    /// Initial read right after writing a request: goes directly to `AsyncReadExt::read`
    /// to avoid a wasted EAGAIN `try_read` syscall before the server has responded.
    #[inline]
    async fn read_initial(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf).await,
            Self::Tls(s) => s.read(buf).await,
        }
    }

    /// Follow-up read while draining multi-packet bodies/chunks: tries non-blocking `try_read`
    /// first since additional bytes are frequently already buffered in the kernel socket.
    #[inline]
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => match s.try_read(buf) {
                Ok(n) => Ok(n),
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => s.read(buf).await,
                Err(e) => Err(e),
            },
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
    capture_redirect: bool,
    last_redirect_location: String,
    has_redirect_location: bool,
    decompress: bool,
    request_count: u64,
    timer: LazyTimeout,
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
            read_buf: Vec::new(),
            filled: 0,
            consumed: 0,
            dns,
            tls,
            local_addrs,
            local_addr_idx: 0,
            watchdog_counters,
            keep_alive,
            record_phase_timings,
            capture_redirect: false,
            last_redirect_location: String::new(),
            has_redirect_location: false,
            decompress: false,
            request_count: 0,
            timer: LazyTimeout::new(),
        }
    }

    /// Enables extracting `Location` headers on 3xx responses (for `--follow-redirects`).
    pub fn set_capture_redirect(&mut self, enable: bool) {
        self.capture_redirect = enable;
    }

    /// Enables gzip body decompression when responses include `Content-Encoding: gzip`.
    pub fn set_decompress(&mut self, enable: bool) {
        self.decompress = enable;
    }

    /// Adaptive strided sampling for steady-state per-request I/O phases (`req_write`, `ttfb`, `body_read`).
    /// Always records 100% of the first 64 requests per connection (exact on short runs/tests) and
    /// 1-in-16 thereafter; connection-setup phases (`dns`/`tcp`/`tls`) and `latency_raw` are always 100% exact.
    #[inline]
    fn should_sample_io_phases(&self) -> bool {
        self.record_phase_timings && (self.request_count < 64 || (self.request_count & 15) == 0)
    }

    /// Borrows the `Location` header from the most recent 3xx redirect response without allocating.
    #[inline]
    pub fn redirect_location(&self) -> Option<&str> {
        if self.has_redirect_location {
            Some(self.last_redirect_location.as_str())
        } else {
            None
        }
    }

    /// Clears the cached redirect location after consuming it.
    #[inline]
    pub fn clear_redirect_location(&mut self) {
        self.has_redirect_location = false;
    }

    /// Takes the `Location` header from the most recent 3xx redirect response, if any.
    pub fn take_redirect_location(&mut self) -> Option<String> {
        if self.has_redirect_location {
            self.has_redirect_location = false;
            Some(self.last_redirect_location.clone())
        } else {
            None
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
        let mut timer = std::mem::take(&mut self.timer);
        let outcome = timer
            .run(
                timeout,
                start_raw,
                clock,
                self.execute_inner(wire_req, clock, start_raw),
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

    /// Executes a single HTTP/1.1 request from an arbitrary byte slice, optionally capturing
    /// response headers and/or body into reusable caller-owned buffers (for stateful scenarios).
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_with_body(
        &mut self,
        wire_req: &[u8],
        timeout: Duration,
        clock: &Clock,
        capture_headers: bool,
        capture_body: bool,
        out_headers: &mut Vec<(String, String)>,
        out_body: &mut Vec<u8>,
    ) -> Result<LeanResponse, (TransportErrorKind, PhaseTimings, u64)> {
        let start_raw = clock.raw();
        let mut timer = std::mem::take(&mut self.timer);
        let outcome = timer
            .run(
                timeout,
                start_raw,
                clock,
                self.execute_with_body_inner(
                    wire_req,
                    clock,
                    start_raw,
                    capture_headers,
                    capture_body,
                    out_headers,
                    out_body,
                ),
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

    #[allow(clippy::too_many_arguments)]
    async fn execute_with_body_inner(
        &mut self,
        wire_req: &[u8],
        clock: &Clock,
        start_raw: u64,
        capture_headers: bool,
        capture_body: bool,
        out_headers: &mut Vec<(String, String)>,
        out_body: &mut Vec<u8>,
    ) -> Result<LeanResponse, (TransportErrorKind, PhaseTimings, u64)> {
        let mut phases = PhaseTimings::default();
        if let Err(kind) = self.ensure_connected(clock, &mut phases).await {
            let elapsed = clock.delta_as_nanos(start_raw, clock.raw());
            return Err((kind, phases, elapsed));
        }

        let t_write = if self.record_phase_timings {
            if phases.connection_reused {
                start_raw
            } else {
                clock.raw()
            }
        } else {
            0
        };
        if let Err(e) = self.stream.as_mut().unwrap().write_all(wire_req).await {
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

        out_headers.clear();
        out_body.clear();
        match self
            .read_single_response_capturing(
                clock,
                t_after_write,
                &mut phases,
                capture_headers,
                capture_body,
                out_headers,
                out_body,
            )
            .await
        {
            Ok((status_code, bytes_received, server_keep_alive, end_raw)) => {
                let raw_latency_ns = clock.delta_as_nanos(start_raw, end_raw);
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
                    completed_raw: end_raw,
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

    #[allow(clippy::too_many_arguments)]
    async fn read_single_response_capturing(
        &mut self,
        clock: &Clock,
        t_after_write: u64,
        phases: &mut PhaseTimings,
        capture_headers: bool,
        capture_body: bool,
        out_headers: &mut Vec<(String, String)>,
        out_body: &mut Vec<u8>,
    ) -> Result<(u16, u64, bool, u64), TransportErrorKind> {
        if !capture_headers && !capture_body {
            let sp = self.record_phase_timings;
            return self
                .read_single_response(clock, t_after_write, phases, sp)
                .await;
        }
        if self.read_buf.is_empty() {
            self.read_buf.resize(LEAN_READ_BUF_SIZE, 0);
        }
        let mut first_byte_raw: Option<u64> = None;
        if self.consumed > 0 {
            if self.consumed < self.filled {
                self.read_buf.copy_within(self.consumed..self.filled, 0);
                self.filled -= self.consumed;
            } else {
                self.filled = 0;
            }
            self.consumed = 0;
        }

        let (status_code, header_len, framing, server_keep_alive, is_gzip) = loop {
            if self.filled > 0 {
                match parse_response_headers(&self.read_buf[..self.filled])? {
                    Some(parsed) => break parsed,
                    None => {
                        if self.filled == self.read_buf.len() {
                            if self.read_buf.len() < MAX_HEADER_BUF_SIZE {
                                let new_len = (self.read_buf.len() * 2).min(MAX_HEADER_BUF_SIZE);
                                self.read_buf.resize(new_len, 0);
                            } else {
                                return Err(TransportErrorKind::ProtocolError);
                            }
                        }
                    }
                }
            }
            let n = if self.filled == 0 {
                self.stream
                    .as_mut()
                    .unwrap()
                    .read_initial(&mut self.read_buf[..])
                    .await
            } else {
                self.stream
                    .as_mut()
                    .unwrap()
                    .read(&mut self.read_buf[self.filled..])
                    .await
            }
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

        if capture_headers {
            parse_headers_into(&self.read_buf[..header_len], out_headers);
        }

        self.consumed = header_len;
        let mut did_extra_read = false;
        let body_bytes: u64 = match framing {
            BodyFraming::ContentLength(mut remaining) => {
                let mut total = 0u64;
                let avail = self.filled - self.consumed;
                let take = avail.min(remaining);
                if capture_body && take > 0 {
                    out_body.extend_from_slice(&self.read_buf[self.consumed..self.consumed + take]);
                }
                self.consumed += take;
                remaining -= take;
                total += take as u64;
                while remaining > 0 {
                    did_extra_read = true;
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
                    if capture_body {
                        out_body.extend_from_slice(&self.read_buf[..take]);
                    }
                    self.consumed = take;
                    remaining -= take;
                    total += take as u64;
                }
                total
            }
            BodyFraming::Chunked => {
                let mut total = 0u64;
                loop {
                    let line_end = loop {
                        if let Some(pos) = find_crlf(&self.read_buf[self.consumed..self.filled]) {
                            break self.consumed + pos;
                        }
                        did_extra_read = true;
                        self.compact_and_read().await?;
                    };
                    let chunk_size = parse_hex_chunk_size(&self.read_buf[self.consumed..line_end])
                        .ok_or(TransportErrorKind::ProtocolError)?;
                    total += ((line_end - self.consumed) + 2) as u64;
                    self.consumed = line_end + 2;
                    if chunk_size == 0 {
                        loop {
                            let rem = &self.read_buf[self.consumed..self.filled];
                            if rem.starts_with(b"\r\n") {
                                self.consumed += 2;
                                total += 2;
                                break;
                            }
                            if let Some(pos) = find_double_crlf(rem) {
                                let advance = pos + 4;
                                self.consumed += advance;
                                total += advance as u64;
                                break;
                            }
                            did_extra_read = true;
                            self.compact_and_read().await?;
                        }
                        break;
                    }
                    let mut data_rem = chunk_size;
                    let mut crlf_rem = 2usize;
                    while data_rem + crlf_rem > 0 {
                        let avail = self.filled - self.consumed;
                        if avail == 0 {
                            did_extra_read = true;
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
                        if data_rem > 0 {
                            let take = avail.min(data_rem);
                            if capture_body {
                                out_body.extend_from_slice(
                                    &self.read_buf[self.consumed..self.consumed + take],
                                );
                            }
                            self.consumed += take;
                            data_rem -= take;
                            total += take as u64;
                        } else {
                            let take = avail.min(crlf_rem);
                            self.consumed += take;
                            crlf_rem -= take;
                            total += take as u64;
                        }
                    }
                }
                total
            }
            BodyFraming::UntilEof => {
                did_extra_read = true;
                if capture_body && self.consumed < self.filled {
                    out_body.extend_from_slice(&self.read_buf[self.consumed..self.filled]);
                }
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
                    if capture_body {
                        out_body.extend_from_slice(&self.read_buf[..n]);
                    }
                    total += n as u64;
                }
                total
            }
        };

        if self.decompress && is_gzip && capture_body && !out_body.is_empty() {
            let mut decoded = Vec::with_capacity(out_body.len() * 2);
            let mut dec = GzDecoder::new(&mut decoded);
            dec.write_all(out_body)
                .map_err(|_| TransportErrorKind::ProtocolError)?;
            dec.finish()
                .map_err(|_| TransportErrorKind::ProtocolError)?;
            *out_body = decoded;
        }

        if self.consumed == self.filled {
            self.filled = 0;
            self.consumed = 0;
        }
        let end_raw = if !did_extra_read && let Some(fb) = first_byte_raw {
            fb
        } else {
            let now = clock.raw();
            if let Some(fb) = first_byte_raw {
                phases.body_read_ns = clock.delta_as_nanos(fb, now);
            }
            now
        };
        Ok((
            status_code,
            header_len as u64 + body_bytes,
            server_keep_alive,
            end_raw,
        ))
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
        let mut timer = std::mem::take(&mut self.timer);
        let outcome = timer
            .run(
                timeout,
                start_raw,
                clock,
                self.execute_pipeline_inner(
                    batched_wire,
                    single_req_len,
                    pipeline_depth,
                    clock,
                    start_raw,
                    out_responses,
                ),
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

        let sample_phases = self.should_sample_io_phases();
        self.request_count = self.request_count.wrapping_add(1);
        let t_write = if sample_phases {
            if phases.connection_reused {
                start_raw
            } else {
                clock.raw()
            }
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
        let t_after_write = if sample_phases {
            let now = clock.raw();
            phases.req_write_ns = clock.delta_as_nanos(t_write, now);
            now
        } else {
            0
        };

        match self
            .read_single_response(clock, t_after_write, &mut phases, sample_phases)
            .await
        {
            Ok((status_code, bytes_received, server_keep_alive, end_raw)) => {
                let raw_latency_ns = clock.delta_as_nanos(start_raw, end_raw);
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
                    completed_raw: end_raw,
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
            if phases.connection_reused {
                start_raw
            } else {
                clock.raw()
            }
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
            let sp = self.should_sample_io_phases();
            self.request_count = self.request_count.wrapping_add(1);
            match self
                .read_single_response(clock, t_after_write, &mut item_phases, sp)
                .await
            {
                Ok((status_code, bytes_received, server_keep_alive, end_raw)) => {
                    let raw_latency_ns = clock.delta_as_nanos(start_raw, end_raw);
                    let reuse = self.keep_alive && server_keep_alive;
                    *slot = Some(LeanResponse {
                        status_code,
                        bytes_sent: single_req_len,
                        bytes_received,
                        phases: item_phases,
                        raw_latency_ns,
                        completed_raw: end_raw,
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

    /// Fast plaintext path using the per-core 128 KiB `SHARED_READ_BUF` between `readable().await` calls.
    /// Returns `Ok(Some(...))` when the entire response completed cleanly, or `Ok(None)` if partial
    /// headers/chunks were spilled into `self.read_buf` for the general multi-read fallback.
    async fn read_single_response_plain_shared(
        &mut self,
        clock: &Clock,
        t_after_write: u64,
        phases: &mut PhaseTimings,
        sample_phases: bool,
    ) -> Result<Option<(u16, u64, bool, u64)>, TransportErrorKind> {
        enum SharedOutcome {
            WouldBlock,
            Complete {
                status_code: u16,
                total_bytes: u64,
                keep_alive: bool,
                first_byte_raw: Option<u64>,
            },
            DrainContentLength {
                status_code: u16,
                header_len: u64,
                already_taken: u64,
                remaining: usize,
                keep_alive: bool,
                first_byte_raw: Option<u64>,
            },
            DrainUntilEof {
                status_code: u16,
                header_len: u64,
                already_taken: u64,
                keep_alive: bool,
                first_byte_raw: Option<u64>,
            },
            SpilledToFallback,
        }

        loop {
            let Some(LeanStream::Plain(tcp)) = self.stream.as_mut() else {
                return Ok(None);
            };
            tcp.readable()
                .await
                .map_err(|e| classify_io_error(&e, &self.watchdog_counters))?;

            let outcome =
                SHARED_READ_BUF.with(|cell| -> Result<SharedOutcome, TransportErrorKind> {
                    let mut shared = cell.borrow_mut();
                    let n = match tcp.try_read(&mut shared[..]) {
                        Ok(0) => return Err(TransportErrorKind::TcpReset),
                        Ok(n) => n,
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                            return Ok(SharedOutcome::WouldBlock);
                        }
                        Err(e) => return Err(classify_io_error(&e, &self.watchdog_counters)),
                    };

                    let first_byte_raw = if sample_phases {
                        let now = clock.raw();
                        phases.ttfb_ns = clock.delta_as_nanos(t_after_write, now);
                        Some(now)
                    } else {
                        None
                    };

                    let Some((status_code, header_len, framing, server_keep_alive, is_gzip)) =
                        parse_response_headers(&shared[..n])?
                    else {
                        // Partial headers: spill into per-connection buffer and let fallback finish.
                        let need_cap = n.max(LEAN_READ_BUF_SIZE);
                        if self.read_buf.len() < need_cap {
                            self.read_buf.resize(need_cap, 0);
                        }
                        self.read_buf[..n].copy_from_slice(&shared[..n]);
                        self.filled = n;
                        self.consumed = 0;
                        return Ok(SharedOutcome::SpilledToFallback);
                    };

                    if self.capture_redirect {
                        self.has_redirect_location = matches!(status_code, 301..=303 | 307 | 308)
                            && extract_location_header_into(
                                &shared[..header_len],
                                &mut self.last_redirect_location,
                            );
                    }

                    let decompress_body = self.decompress && is_gzip;
                    match framing {
                        BodyFraming::ContentLength(len) => {
                            let avail = n - header_len;
                            let take = avail.min(len);
                            let consumed = header_len + take;
                            let mut remaining = len - take;
                            if remaining == 0 {
                                if decompress_body && len > 0 {
                                    decompress_gzip_slice(&shared[header_len..consumed])?;
                                }
                                if consumed < n {
                                    // Pipelined/extra bytes: spill only the unconsumed tail.
                                    let tail = n - consumed;
                                    let need_cap = tail.max(LEAN_READ_BUF_SIZE);
                                    if self.read_buf.len() < need_cap {
                                        self.read_buf.resize(need_cap, 0);
                                    }
                                    self.read_buf[..tail].copy_from_slice(&shared[consumed..n]);
                                    self.filled = tail;
                                    self.consumed = 0;
                                }
                                Ok(SharedOutcome::Complete {
                                    status_code,
                                    total_bytes: header_len as u64 + len as u64,
                                    keep_alive: server_keep_alive,
                                    first_byte_raw,
                                })
                            } else if decompress_body {
                                // Multi-read gzip response: spill into fallback where streaming GzDecoder runs.
                                let need_cap = n.max(LEAN_READ_BUF_SIZE);
                                if self.read_buf.len() < need_cap {
                                    self.read_buf.resize(need_cap, 0);
                                }
                                self.read_buf[..n].copy_from_slice(&shared[..n]);
                                self.filled = n;
                                self.consumed = 0;
                                Ok(SharedOutcome::SpilledToFallback)
                            } else {
                                // Tightly drain any additional bytes already buffered in the kernel socket
                                // before releasing the SHARED_READ_BUF borrow.
                                let mut taken = take as u64;
                                while remaining > 0 {
                                    let max_read = remaining.min(shared.len());
                                    match tcp.try_read(&mut shared[..max_read]) {
                                        Ok(0) => return Err(TransportErrorKind::TcpReset),
                                        Ok(m) => {
                                            remaining -= m;
                                            taken += m as u64;
                                        }
                                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                                        Err(e) => {
                                            return Err(classify_io_error(
                                                &e,
                                                &self.watchdog_counters,
                                            ));
                                        }
                                    }
                                }
                                if remaining == 0 {
                                    Ok(SharedOutcome::Complete {
                                        status_code,
                                        total_bytes: header_len as u64 + taken,
                                        keep_alive: server_keep_alive,
                                        first_byte_raw,
                                    })
                                } else {
                                    Ok(SharedOutcome::DrainContentLength {
                                        status_code,
                                        header_len: header_len as u64,
                                        already_taken: taken,
                                        remaining,
                                        keep_alive: server_keep_alive,
                                        first_byte_raw,
                                    })
                                }
                            }
                        }
                        BodyFraming::Chunked => {
                            if !decompress_body
                                && let Some((chunk_bytes, end_off)) =
                                    try_drain_chunked_in_slice(&shared[header_len..n])?
                            {
                                let consumed = header_len + end_off;
                                if consumed < n {
                                    let tail = n - consumed;
                                    let need_cap = tail.max(LEAN_READ_BUF_SIZE);
                                    if self.read_buf.len() < need_cap {
                                        self.read_buf.resize(need_cap, 0);
                                    }
                                    self.read_buf[..tail].copy_from_slice(&shared[consumed..n]);
                                    self.filled = tail;
                                    self.consumed = 0;
                                }
                                Ok(SharedOutcome::Complete {
                                    status_code,
                                    total_bytes: header_len as u64 + chunk_bytes,
                                    keep_alive: server_keep_alive,
                                    first_byte_raw,
                                })
                            } else {
                                // Multi-read chunked response: spill into per-connection buffer.
                                let need_cap = n.max(LEAN_READ_BUF_SIZE);
                                if self.read_buf.len() < need_cap {
                                    self.read_buf.resize(need_cap, 0);
                                }
                                self.read_buf[..n].copy_from_slice(&shared[..n]);
                                self.filled = n;
                                self.consumed = 0;
                                Ok(SharedOutcome::SpilledToFallback)
                            }
                        }
                        BodyFraming::UntilEof => Ok(SharedOutcome::DrainUntilEof {
                            status_code,
                            header_len: header_len as u64,
                            already_taken: (n - header_len) as u64,
                            keep_alive: server_keep_alive,
                            first_byte_raw,
                        }),
                    }
                })?;

            match outcome {
                SharedOutcome::WouldBlock => continue,
                SharedOutcome::SpilledToFallback => return Ok(None),
                SharedOutcome::Complete {
                    status_code,
                    total_bytes,
                    keep_alive,
                    first_byte_raw,
                } => {
                    let end_raw = first_byte_raw.unwrap_or_else(|| clock.raw());
                    return Ok(Some((status_code, total_bytes, keep_alive, end_raw)));
                }
                SharedOutcome::DrainContentLength {
                    status_code,
                    header_len,
                    mut already_taken,
                    mut remaining,
                    keep_alive,
                    first_byte_raw,
                } => {
                    let Some(LeanStream::Plain(tcp)) = self.stream.as_mut() else {
                        return Err(TransportErrorKind::TcpReset);
                    };
                    while remaining > 0 {
                        tcp.readable()
                            .await
                            .map_err(|e| classify_io_error(&e, &self.watchdog_counters))?;
                        let drained =
                            SHARED_READ_BUF.with(|cell| -> Result<bool, TransportErrorKind> {
                                let mut shared = cell.borrow_mut();
                                while remaining > 0 {
                                    let max_read = remaining.min(shared.len());
                                    match tcp.try_read(&mut shared[..max_read]) {
                                        Ok(0) => return Err(TransportErrorKind::TcpReset),
                                        Ok(n) => {
                                            remaining -= n;
                                            already_taken += n as u64;
                                        }
                                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                                            return Ok(false);
                                        }
                                        Err(e) => {
                                            return Err(classify_io_error(
                                                &e,
                                                &self.watchdog_counters,
                                            ));
                                        }
                                    }
                                }
                                Ok(true)
                            })?;
                        if drained {
                            break;
                        }
                    }
                    let end_raw = clock.raw();
                    if let Some(fb) = first_byte_raw {
                        phases.body_read_ns = clock.delta_as_nanos(fb, end_raw);
                    }
                    return Ok(Some((
                        status_code,
                        header_len + already_taken,
                        keep_alive,
                        end_raw,
                    )));
                }
                SharedOutcome::DrainUntilEof {
                    status_code,
                    header_len,
                    mut already_taken,
                    keep_alive,
                    first_byte_raw,
                } => {
                    let Some(LeanStream::Plain(tcp)) = self.stream.as_mut() else {
                        return Err(TransportErrorKind::TcpReset);
                    };
                    loop {
                        let read_res = SHARED_READ_BUF.with(|cell| {
                            let mut shared = cell.borrow_mut();
                            tcp.try_read(&mut shared[..])
                        });
                        match read_res {
                            Ok(0) => break,
                            Ok(n) => already_taken += n as u64,
                            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                                tcp.readable()
                                    .await
                                    .map_err(|e| classify_io_error(&e, &self.watchdog_counters))?;
                            }
                            Err(e) => return Err(classify_io_error(&e, &self.watchdog_counters)),
                        }
                    }
                    let end_raw = clock.raw();
                    if let Some(fb) = first_byte_raw {
                        phases.body_read_ns = clock.delta_as_nanos(fb, end_raw);
                    }
                    return Ok(Some((
                        status_code,
                        header_len + already_taken,
                        keep_alive,
                        end_raw,
                    )));
                }
            }
        }
    }

    /// Reads and parses a single HTTP/1.1 response.
    ///
    /// For plaintext keep-alive sockets with no buffered leftover bytes, reads synchronously
    /// into the 128 KiB per-core `SHARED_READ_BUF` after `TcpStream::readable().await` —
    /// holding **0 bytes** of per-connection read buffer across `.await` points and reading
    /// responses up to 128 KiB in a single syscall.
    async fn read_single_response(
        &mut self,
        clock: &Clock,
        t_after_write: u64,
        phases: &mut PhaseTimings,
        sample_phases: bool,
    ) -> Result<(u16, u64, bool, u64), TransportErrorKind> {
        if self.consumed == self.filled {
            self.filled = 0;
            self.consumed = 0;
        }
        if self.filled == 0 && matches!(self.stream, Some(LeanStream::Plain(_))) {
            if let Some(res) = self
                .read_single_response_plain_shared(clock, t_after_write, phases, sample_phases)
                .await?
            {
                return Ok(res);
            }
        }
        if self.read_buf.is_empty() {
            self.read_buf.resize(LEAN_READ_BUF_SIZE, 0);
        }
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
        let (status_code, header_len, framing, server_keep_alive, is_gzip) = loop {
            if self.filled > 0 {
                match parse_response_headers(&self.read_buf[..self.filled])? {
                    Some(parsed) => break parsed,
                    None => {
                        if self.filled == self.read_buf.len() {
                            if self.read_buf.len() < MAX_HEADER_BUF_SIZE {
                                let new_len = (self.read_buf.len() * 2).min(MAX_HEADER_BUF_SIZE);
                                self.read_buf.resize(new_len, 0);
                            } else {
                                return Err(TransportErrorKind::ProtocolError);
                            }
                        }
                    }
                }
            }

            let n = if self.filled == 0 {
                self.stream
                    .as_mut()
                    .unwrap()
                    .read_initial(&mut self.read_buf[..])
                    .await
            } else {
                self.stream
                    .as_mut()
                    .unwrap()
                    .read(&mut self.read_buf[self.filled..])
                    .await
            }
            .map_err(|e| classify_io_error(&e, &self.watchdog_counters))?;
            if n == 0 {
                return Err(TransportErrorKind::TcpReset);
            }
            if first_byte_raw.is_none() && sample_phases {
                let now = clock.raw();
                first_byte_raw = Some(now);
                phases.ttfb_ns = clock.delta_as_nanos(t_after_write, now);
            }
            self.filled += n;
        };

        if self.capture_redirect {
            self.has_redirect_location = matches!(status_code, 301..=303 | 307 | 308)
                && extract_location_header_into(
                    &self.read_buf[..header_len],
                    &mut self.last_redirect_location,
                );
        }

        // Phase 2: Drain the response body cleanly (streaming through GzDecoder when --decompress + gzip).
        self.consumed = header_len;
        let mut did_extra_read = false;
        let decompress_body = self.decompress && is_gzip;
        let body_bytes: u64 = match framing {
            BodyFraming::ContentLength(mut remaining) => {
                let mut total = 0u64;
                let mut gz = if decompress_body && remaining > 0 {
                    Some(GzDecoder::new(CountingSink(0)))
                } else {
                    None
                };
                let avail = self.filled - self.consumed;
                let take = avail.min(remaining);
                if let Some(dec) = gz.as_mut()
                    && take > 0
                {
                    dec.write_all(&self.read_buf[self.consumed..self.consumed + take])
                        .map_err(|_| TransportErrorKind::ProtocolError)?;
                }
                self.consumed += take;
                remaining -= take;
                total += take as u64;

                if remaining > self.read_buf.len() {
                    did_extra_read = true;
                    let mut scratch = DrainScratchGuard::acquire();
                    while remaining > 0 {
                        self.filled = 0;
                        self.consumed = 0;
                        let max_read = remaining.min(scratch.len());
                        let n = self
                            .stream
                            .as_mut()
                            .unwrap()
                            .read(&mut scratch[..max_read])
                            .await
                            .map_err(|e| classify_io_error(&e, &self.watchdog_counters))?;
                        if n == 0 {
                            return Err(TransportErrorKind::TcpReset);
                        }
                        if let Some(dec) = gz.as_mut() {
                            dec.write_all(&scratch[..n])
                                .map_err(|_| TransportErrorKind::ProtocolError)?;
                        }
                        remaining -= n;
                        total += n as u64;
                    }
                } else {
                    while remaining > 0 {
                        did_extra_read = true;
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
                        if let Some(dec) = gz.as_mut() {
                            dec.write_all(&self.read_buf[..take])
                                .map_err(|_| TransportErrorKind::ProtocolError)?;
                        }
                        self.consumed = take;
                        remaining -= take;
                        total += take as u64;
                    }
                }
                if let Some(dec) = gz {
                    dec.finish()
                        .map_err(|_| TransportErrorKind::ProtocolError)?;
                }
                total
            }
            BodyFraming::Chunked => {
                let (bytes, extra) = self.drain_chunked_body(decompress_body).await?;
                if extra {
                    did_extra_read = true;
                }
                bytes
            }
            BodyFraming::UntilEof => {
                did_extra_read = true;
                let mut gz = if decompress_body {
                    Some(GzDecoder::new(CountingSink(0)))
                } else {
                    None
                };
                if let Some(dec) = gz.as_mut()
                    && self.consumed < self.filled
                {
                    dec.write_all(&self.read_buf[self.consumed..self.filled])
                        .map_err(|_| TransportErrorKind::ProtocolError)?;
                }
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
                    if let Some(dec) = gz.as_mut() {
                        dec.write_all(&self.read_buf[..n])
                            .map_err(|_| TransportErrorKind::ProtocolError)?;
                    }
                    total += n as u64;
                }
                if let Some(dec) = gz
                    && total > 0
                {
                    dec.finish()
                        .map_err(|_| TransportErrorKind::ProtocolError)?;
                }
                total
            }
        };

        if self.consumed == self.filled {
            self.filled = 0;
            self.consumed = 0;
        }
        let end_raw = if !did_extra_read && let Some(fb) = first_byte_raw {
            fb
        } else {
            let now = clock.raw();
            if let Some(fb) = first_byte_raw {
                phases.body_read_ns = clock.delta_as_nanos(fb, now);
            }
            now
        };

        Ok((
            status_code,
            header_len as u64 + body_bytes,
            server_keep_alive,
            end_raw,
        ))
    }

    async fn drain_chunked_body(
        &mut self,
        decompress_gzip: bool,
    ) -> Result<(u64, bool), TransportErrorKind> {
        let mut total = 0u64;
        let mut did_read = false;
        let mut gz = if decompress_gzip {
            Some(GzDecoder::new(CountingSink(0)))
        } else {
            None
        };
        let mut saw_payload = false;
        loop {
            // Ensure we have a chunk-size line ending in \r\n.
            let line_end = loop {
                if let Some(pos) = find_crlf(&self.read_buf[self.consumed..self.filled]) {
                    break self.consumed + pos;
                }
                did_read = true;
                self.compact_and_read().await?;
            };

            let chunk_size = parse_hex_chunk_size(&self.read_buf[self.consumed..line_end])
                .ok_or(TransportErrorKind::ProtocolError)?;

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
                        if let Some(dec) = gz
                            && saw_payload
                        {
                            dec.finish()
                                .map_err(|_| TransportErrorKind::ProtocolError)?;
                        }
                        return Ok((total, did_read));
                    }
                    if let Some(pos) = find_double_crlf(rem) {
                        let advance = pos + 4;
                        self.consumed += advance;
                        total += advance as u64;
                        if let Some(dec) = gz
                            && saw_payload
                        {
                            dec.finish()
                                .map_err(|_| TransportErrorKind::ProtocolError)?;
                        }
                        return Ok((total, did_read));
                    }
                    did_read = true;
                    self.compact_and_read().await?;
                }
            }

            // Drain chunk_size data bytes + trailing \r\n.
            let mut data_rem = chunk_size;
            let mut crlf_rem = 2usize;
            while data_rem + crlf_rem > 0 {
                let avail = self.filled - self.consumed;
                if avail == 0 {
                    did_read = true;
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
                if data_rem > 0 {
                    let take = avail.min(data_rem);
                    if let Some(dec) = gz.as_mut() {
                        saw_payload = true;
                        dec.write_all(&self.read_buf[self.consumed..self.consumed + take])
                            .map_err(|_| TransportErrorKind::ProtocolError)?;
                    }
                    self.consumed += take;
                    data_rem -= take;
                    total += take as u64;
                } else {
                    let take = avail.min(crlf_rem);
                    self.consumed += take;
                    crlf_rem -= take;
                    total += take as u64;
                }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyFraming {
    ContentLength(usize),
    Chunked,
    UntilEof,
}

pub(crate) struct CountingSink(pub(crate) u64);

impl std::io::Write for CountingSink {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len() as u64;
        Ok(buf.len())
    }
    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[inline]
pub(crate) fn decompress_gzip_slice(raw: &[u8]) -> Result<u64, TransportErrorKind> {
    let mut dec = GzDecoder::new(CountingSink(0));
    dec.write_all(raw)
        .map_err(|_| TransportErrorKind::ProtocolError)?;
    let sink = dec
        .finish()
        .map_err(|_| TransportErrorKind::ProtocolError)?;
    Ok(sink.0)
}

pub(crate) type ParsedResponseHead = (u16, usize, BodyFraming, bool, bool);

/// Fast zero-init HTTP/1.1 response header parser using SIMD `memchr`, with `httparse` fallback.
#[inline]
pub(crate) fn parse_response_headers(
    buf: &[u8],
) -> Result<Option<ParsedResponseHead>, TransportErrorKind> {
    if buf.len() >= 16 && &buf[..7] == b"HTTP/1." {
        let ver_byte = buf[7];
        if (ver_byte == b'1' || ver_byte == b'0') && buf[8] == b' ' {
            let d0 = buf[9].wrapping_sub(b'0');
            let d1 = buf[10].wrapping_sub(b'0');
            let d2 = buf[11].wrapping_sub(b'0');
            if d0 <= 9 && d1 <= 9 && d2 <= 9 && (buf[12] == b' ' || buf[12] == b'\r') {
                let code = (d0 as u16) * 100 + (d1 as u16) * 10 + (d2 as u16);
                let version = ver_byte - b'0';
                let mut pos = if buf.len() >= 17 && &buf[12..17] == b" OK\r\n" {
                    17
                } else {
                    let Some(first_nl) = memchr::memchr(b'\n', &buf[12..]) else {
                        return Ok(None);
                    };
                    12 + first_nl + 1
                };
                let mut content_length: Option<usize> = None;
                let mut chunked = false;
                let mut conn_close = false;
                let mut conn_keep_alive = false;
                let mut is_gzip = false;

                while pos < buf.len() {
                    let b0 = buf[pos];
                    if b0 == b'\r' {
                        if pos + 1 < buf.len() {
                            if buf[pos + 1] == b'\n' {
                                let header_len = pos + 2;
                                return Ok(Some(finalize_parsed_response(
                                    code,
                                    version,
                                    header_len,
                                    content_length,
                                    chunked,
                                    conn_close,
                                    conn_keep_alive,
                                    is_gzip,
                                )));
                            }
                            return Err(TransportErrorKind::ProtocolError);
                        }
                        return Ok(None);
                    }
                    if b0 == b'\n' {
                        let header_len = pos + 1;
                        return Ok(Some(finalize_parsed_response(
                            code,
                            version,
                            header_len,
                            content_length,
                            chunked,
                            conn_close,
                            conn_keep_alive,
                            is_gzip,
                        )));
                    }

                    let Some(nl_rel) = memchr::memchr(b'\n', &buf[pos..]) else {
                        return Ok(None);
                    };
                    let line_end = if nl_rel > 0 && buf[pos + nl_rel - 1] == b'\r' {
                        pos + nl_rel - 1
                    } else {
                        pos + nl_rel
                    };
                    let line = &buf[pos..line_end];
                    match b0 | 0x20 {
                        b'c' => {
                            if line.len() > 15
                                && line[14] == b':'
                                && line[..14].eq_ignore_ascii_case(b"content-length")
                            {
                                if let Some(len) = parse_ascii_usize(&line[15..]) {
                                    content_length = Some(len);
                                }
                            } else if line.len() > 11
                                && line[10] == b':'
                                && line[..10].eq_ignore_ascii_case(b"connection")
                            {
                                parse_connection_tokens(
                                    &line[11..],
                                    &mut conn_close,
                                    &mut conn_keep_alive,
                                );
                            } else if line.len() > 17
                                && line[16] == b':'
                                && line[..16].eq_ignore_ascii_case(b"content-encoding")
                                && contains_ascii_ignore_case(&line[17..], b"gzip")
                            {
                                is_gzip = true;
                            }
                        }
                        b't' if line.len() > 18
                            && line[17] == b':'
                            && line[..17].eq_ignore_ascii_case(b"transfer-encoding")
                            && contains_ascii_ignore_case(&line[18..], b"chunked") =>
                        {
                            chunked = true;
                        }
                        _ => {}
                    }
                    pos += nl_rel + 1;
                }
                return Ok(None);
            }
        }
    }
    parse_response_headers_httparse(buf)
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn finalize_parsed_response(
    code: u16,
    version: u8,
    header_len: usize,
    content_length: Option<usize>,
    chunked: bool,
    conn_close: bool,
    conn_keep_alive: bool,
    is_gzip: bool,
) -> ParsedResponseHead {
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

    (code, header_len, framing, keep_alive, is_gzip)
}

#[cold]
fn parse_response_headers_httparse(
    buf: &[u8],
) -> Result<Option<ParsedResponseHead>, TransportErrorKind> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(buf) {
        Ok(httparse::Status::Complete(header_len)) => {
            extract_parsed_response(&resp, header_len).map(Some)
        }
        Ok(httparse::Status::Partial) => Ok(None),
        Err(httparse::Error::TooManyHeaders) => parse_response_headers_large(buf),
        Err(_) => Err(TransportErrorKind::ProtocolError),
    }
}

#[cold]
fn parse_response_headers_large(
    buf: &[u8],
) -> Result<Option<ParsedResponseHead>, TransportErrorKind> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(buf) {
        Ok(httparse::Status::Complete(header_len)) => {
            extract_parsed_response(&resp, header_len).map(Some)
        }
        Ok(httparse::Status::Partial) => Ok(None),
        Err(_) => Err(TransportErrorKind::ProtocolError),
    }
}

#[inline]
fn extract_parsed_response(
    resp: &httparse::Response<'_, '_>,
    header_len: usize,
) -> Result<ParsedResponseHead, TransportErrorKind> {
    let code = resp.code.ok_or(TransportErrorKind::ProtocolError)?;
    let version = resp.version.unwrap_or(1);
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut is_gzip = false;

    for h in resp.headers.iter() {
        match h.name.len() {
            14 if h.name.eq_ignore_ascii_case("content-length") => {
                if let Some(len) = parse_ascii_usize(h.value) {
                    content_length = Some(len);
                }
            }
            17 if h.name.eq_ignore_ascii_case("transfer-encoding") => {
                if contains_ascii_ignore_case(h.value, b"chunked") {
                    chunked = true;
                }
            }
            10 if h.name.eq_ignore_ascii_case("connection") => {
                parse_connection_tokens(h.value, &mut conn_close, &mut conn_keep_alive);
            }
            16 if h.name.eq_ignore_ascii_case("content-encoding")
                && contains_ascii_ignore_case(h.value, b"gzip") =>
            {
                is_gzip = true;
            }
            _ => {}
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

    Ok((code, header_len, framing, keep_alive, is_gzip))
}

#[inline]
fn parse_connection_tokens(val: &[u8], conn_close: &mut bool, conn_keep_alive: &mut bool) {
    let trimmed = trim_ascii_bytes(val);
    if trimmed.eq_ignore_ascii_case(b"close") {
        *conn_close = true;
    } else if trimmed.eq_ignore_ascii_case(b"keep-alive") {
        *conn_keep_alive = true;
    } else if memchr::memchr(b',', trimmed).is_some() {
        for tok in trimmed.split(|&b| b == b',') {
            let t = trim_ascii_bytes(tok);
            if t.eq_ignore_ascii_case(b"close") {
                *conn_close = true;
            } else if t.eq_ignore_ascii_case(b"keep-alive") {
                *conn_keep_alive = true;
            }
        }
    }
}

#[inline]
fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = bytes.split_first() {
        if b.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = bytes.split_last() {
        if b.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[inline]
fn parse_ascii_usize(bytes: &[u8]) -> Option<usize> {
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let slice = &bytes[start..end];
    if slice.is_empty() {
        return None;
    }
    let mut val = 0usize;
    if slice.len() <= 18 {
        for &b in slice {
            let d = b.wrapping_sub(b'0');
            if d > 9 {
                return None;
            }
            val = val * 10 + d as usize;
        }
    } else {
        for &b in slice {
            let d = b.wrapping_sub(b'0');
            if d > 9 {
                return None;
            }
            val = val.checked_mul(10)?.checked_add(d as usize)?;
        }
    }
    Some(val)
}

#[inline]
fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

#[inline]
pub(crate) fn parse_hex_chunk_size(bytes: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    let mut val = 0usize;
    let mut saw_digit = false;
    while i < bytes.len() {
        let b = bytes[i];
        let d = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            b';' | b' ' | b'\t' => break,
            _ => return None,
        };
        saw_digit = true;
        val = val.checked_mul(16)?.checked_add(d)?;
        i += 1;
    }
    if saw_digit { Some(val) } else { None }
}

/// Attempts to parse and drain a complete HTTP/1.1 chunked body synchronously from `buf`.
/// Returns `Ok(Some((wire_bytes, end_offset)))` if complete, `Ok(None)` if more bytes are needed.
#[inline]
pub(crate) fn try_drain_chunked_in_slice(
    buf: &[u8],
) -> Result<Option<(u64, usize)>, TransportErrorKind> {
    let mut pos = 0usize;
    loop {
        let Some(rel_end) = find_crlf(&buf[pos..]) else {
            return Ok(None);
        };
        let line_end = pos + rel_end;
        let chunk_size =
            parse_hex_chunk_size(&buf[pos..line_end]).ok_or(TransportErrorKind::ProtocolError)?;
        pos = line_end + 2;
        if chunk_size == 0 {
            let rem = &buf[pos..];
            if rem.starts_with(b"\r\n") {
                pos += 2;
                return Ok(Some((pos as u64, pos)));
            }
            if let Some(t_end) = find_double_crlf(rem) {
                pos += t_end + 4;
                return Ok(Some((pos as u64, pos)));
            }
            return Ok(None);
        }
        let Some(next_pos) = pos.checked_add(chunk_size).and_then(|v| v.checked_add(2)) else {
            return Err(TransportErrorKind::ProtocolError);
        };
        if next_pos > buf.len() {
            return Ok(None);
        }
        pos = next_pos;
    }
}

fn extract_location_header_into(head: &[u8], out: &mut String) -> bool {
    let Some(first_nl) = memchr::memchr(b'\n', head) else {
        return false;
    };
    let mut pos = first_nl + 1;
    while pos < head.len() {
        let Some(nl_rel) = memchr::memchr(b'\n', &head[pos..]) else {
            break;
        };
        let line_end = if nl_rel > 0 && head[pos + nl_rel - 1] == b'\r' {
            pos + nl_rel - 1
        } else {
            pos + nl_rel
        };
        let line = &head[pos..line_end];
        if line.is_empty() {
            break;
        }
        if line.len() > 9 && line[8] == b':' && line[..8].eq_ignore_ascii_case(b"location") {
            let val = trim_ascii_bytes(&line[9..]);
            if let Ok(s) = std::str::from_utf8(val) {
                out.clear();
                out.push_str(s);
                return true;
            }
            return false;
        }
        pos += nl_rel + 1;
    }
    false
}

fn parse_headers_into(head: &[u8], out: &mut Vec<(String, String)>) {
    let Some(first_nl) = memchr::memchr(b'\n', head) else {
        return;
    };
    let mut pos = first_nl + 1;
    while pos < head.len() {
        let Some(nl_rel) = memchr::memchr(b'\n', &head[pos..]) else {
            break;
        };
        let line_end = if nl_rel > 0 && head[pos + nl_rel - 1] == b'\r' {
            pos + nl_rel - 1
        } else {
            pos + nl_rel
        };
        let line = &head[pos..line_end];
        if line.is_empty() {
            break;
        }
        if let Some(colon) = memchr::memchr(b':', line) {
            let name = String::from_utf8_lossy(trim_ascii_bytes(&line[..colon])).into_owned();
            let val = String::from_utf8_lossy(trim_ascii_bytes(&line[colon + 1..])).into_owned();
            out.push((name, val));
        }
        pos += nl_rel + 1;
    }
}

#[inline]
pub(crate) fn find_crlf(buf: &[u8]) -> Option<usize> {
    let mut offset = 0;
    while let Some(pos) = memchr::memchr(b'\r', &buf[offset..]) {
        let abs = offset + pos;
        if abs + 1 < buf.len() && buf[abs + 1] == b'\n' {
            return Some(abs);
        }
        offset = abs + 1;
    }
    None
}

#[inline]
pub(crate) fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    let mut offset = 0;
    while let Some(pos) = memchr::memchr(b'\r', &buf[offset..]) {
        let abs = offset + pos;
        if abs + 3 < buf.len() && &buf[abs..abs + 4] == b"\r\n\r\n" {
            return Some(abs);
        }
        offset = abs + 1;
    }
    None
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

    let connected_immediately = match socket.connect(&addr.into()) {
        Ok(()) => true,
        Err(e) if e.kind() == ErrorKind::WouldBlock || is_in_progress(&e) => false,
        Err(e) => return Err(classify_io_error(&e, counters)),
    };

    let std_stream: std::net::TcpStream = socket.into();
    let tcp = TcpStream::from_std(std_stream).map_err(|e| classify_io_error(&e, counters))?;
    if !connected_immediately {
        tcp.writable()
            .await
            .map_err(|e| classify_io_error(&e, counters))?;

        if let Some(err) = tcp
            .take_error()
            .map_err(|e| classify_io_error(&e, counters))?
        {
            return Err(classify_io_error(&err, counters));
        }
    }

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
                size_of::<libc::c_int>() as libc::socklen_t,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_parsing_helpers_zero_alloc() {
        assert_eq!(parse_ascii_usize(b" 12345 	"), Some(12345));
        assert_eq!(parse_ascii_usize(b"0"), Some(0));
        assert_eq!(parse_ascii_usize(b""), None);
        assert_eq!(parse_ascii_usize(b"12a"), None);

        assert!(contains_ascii_ignore_case(b"gzip, CHUNKED", b"chunked"));
        assert!(contains_ascii_ignore_case(b"chunked", b"chunked"));
        assert!(!contains_ascii_ignore_case(b"gzip, deflate", b"chunked"));
    }

    #[test]
    fn parse_response_headers_fast_and_64_fallback() {
        let small = b"HTTP/1.1 200 OK\r\nContent-Length: 42\r\nConnection: keep-alive\r\n\r\n";
        let (code, _, framing, ka, _) = parse_response_headers(small).unwrap().unwrap();
        assert_eq!(code, 200);
        assert_eq!(framing, BodyFraming::ContentLength(42));
        assert!(ka);

        let mut large = String::from("HTTP/1.1 200 OK\r\n");
        for i in 0..40 {
            large.push_str(&format!("X-Custom-{i}: val-{i}\r\n"));
        }
        large.push_str("Transfer-Encoding: gzip, Chunked\r\n\r\n");
        let (code, _, framing, ka, _) = parse_response_headers(large.as_bytes()).unwrap().unwrap();
        assert_eq!(code, 200);
        assert_eq!(framing, BodyFraming::Chunked);
        assert!(ka);
    }

    #[test]
    fn parse_hex_chunk_size_handles_extensions_and_whitespace() {
        assert_eq!(parse_hex_chunk_size(b"200"), Some(0x200));
        assert_eq!(parse_hex_chunk_size(b" 1aF ;ext=1"), Some(0x1af));
        assert_eq!(parse_hex_chunk_size(b"0"), Some(0));
        assert_eq!(parse_hex_chunk_size(b""), None);
        assert_eq!(parse_hex_chunk_size(b"xyz"), None);
    }

    #[test]
    fn parse_response_headers_detects_gzip_content_encoding() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 20\r\n\r\n";
        let (code, hlen, framing, ka, is_gzip) = parse_response_headers(raw).unwrap().unwrap();
        assert_eq!(code, 200);
        assert_eq!(hlen, raw.len());
        assert_eq!(framing, BodyFraming::ContentLength(20));
        assert!(ka);
        assert!(is_gzip);
    }

    #[test]
    fn decompress_gzip_slice_validates_and_counts_bytes() {
        use flate2::{Compression, write::GzEncoder};
        let payload = br#"{"status":"ok","items":[1,2,3,4,5]}"#;
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(payload).unwrap();
        let gz = enc.finish().unwrap();

        let n = decompress_gzip_slice(&gz).unwrap();
        assert_eq!(n, payload.len() as u64);

        // Corrupt gzip payload must be rejected as ProtocolError.
        assert_eq!(
            decompress_gzip_slice(b"not-valid-gzip-bytes"),
            Err(TransportErrorKind::ProtocolError)
        );
    }
}
