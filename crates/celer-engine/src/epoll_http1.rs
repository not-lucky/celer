//! High-throughput Linux `epoll` single-thread-per-core batched HTTP/1.1 reactor.
//!
//! Drives all virtual users on a worker core inside one tight `epoll_wait` loop without
//! per-connection Tokio tasks, wakers, `LocalSet` queues, `LazyTimeout` timer-wheel entries,
//! or `RefCell` borrows. Eliminates speculative `EAGAIN` `read(2)` syscalls by reading only
//! on `EPOLLIN` readiness and pipelining the next `write(2)` immediately upon response completion.

#![cfg(target_os = "linux")]

use crate::lean_http1::{
    BodyFraming, CountingSink, classify_io_error, decompress_gzip_slice, find_crlf,
    find_double_crlf, parse_hex_chunk_size, parse_response_headers, try_drain_chunked_in_slice,
};
use crate::watchdog::WatchdogCounters;
use bytes::Bytes;
use celer_core::{PhaseTimings, TransportErrorKind};
use celer_metrics::{SnapshotProducer, WorkerMetrics};
use flate2::write::GzDecoder;
use quanta::Clock;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::IntoRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const SHARED_READ_BUF_SIZE: usize = 128 * 1024;
const MAX_HEADER_BUF_SIZE: usize = 64 * 1024;
const EPOLL_BATCH_SIZE: usize = 2048;
const TIMEOUT_SWEEP_INTERVAL_NS: u64 = 5_000_000; // 5 ms
const SNAPSHOT_INTERVAL_NS: u64 = 250_000_000; // 250 ms

/// Configuration for a single-core raw `epoll` HTTP/1.1 worker.
pub struct EpollHttp1Config {
    pub worker_idx: usize,
    pub local_vus: usize,
    pub worker_quota: Option<u64>,
    pub addrs: Vec<SocketAddr>,
    pub local_addrs: Vec<IpAddr>,
    /// One or more pre-serialized HTTP/1.1 wire requests (cycled round-robin for `--urls`).
    pub wire_reqs: Vec<Bytes>,
    /// Pre-concatenated `pipeline_depth` copies of `wire_reqs[0]` when `pipeline_depth > 1`.
    pub pipelined_wire: Bytes,
    pub pipeline_depth: usize,
    pub keep_alive: bool,
    pub decompress: bool,
    pub record_phase_timings: bool,
    pub timeout: Duration,
    pub warmup: Duration,
    pub duration: Option<Duration>,
    pub drain_timeout: Duration,
}

const REUSED_ZERO_PHASES: PhaseTimings = PhaseTimings {
    dns_ns: 0,
    tcp_connect_ns: 0,
    tls_handshake_ns: 0,
    req_write_ns: 0,
    ttfb_ns: 0,
    body_read_ns: 0,
    connection_reused: true,
};

/// Reusable continuation state for multi-read Content-Length / UntilEof / Spilled bodies.
/// Stored inline in `ColdSlot` so even partial multi-packet reads incur zero heap allocations.
struct BodyContinuation {
    status_code: u16,
    header_len: u64,
    already_taken: u64,
    remaining: usize,
    keep_alive: bool,
    first_byte_raw: Option<u64>,
    gzip: Option<Box<GzDecoder<CountingSink>>>,
}

impl BodyContinuation {
    fn empty() -> Self {
        Self {
            status_code: 0,
            header_len: 0,
            already_taken: 0,
            remaining: 0,
            keep_alive: false,
            first_byte_raw: None,
            gzip: None,
        }
    }
}

#[derive(Clone, Copy)]
enum ReadBodyState {
    Headers,
    ContentLength,
    UntilEof,
    /// Active when a response's headers or chunked body spanned multiple reads and spilled into `spill_buf`.
    Spilled,
}

#[derive(Clone, Copy)]
enum ConnState {
    Idle,
    Connecting {
        fd: i32,
        start_raw: u64,
        req_idx: u32,
        in_flight: u16,
        sample_phases: bool,
    },
    Writing {
        fd: i32,
        req_idx: u32,
        written: usize,
        in_flight: u16,
        start_raw: u64,
        sample_phases: bool,
    },
    Reading {
        fd: i32,
        req_idx: u32,
        in_flight: u16,
        total_batch: u16,
        start_raw: u64,
        sample_phases: bool,
        body: ReadBodyState,
    },
}

/// Cold per-connection state kept out of `ConnSlot` so the hot `slots` array stays compact (~48 B/slot).
struct ColdSlot {
    phase_ts_raw: u64,
    phases: PhaseTimings,
    body_cont: BodyContinuation,
    spill_buf: Vec<u8>,
    spill_filled: usize,
    spill_consumed: usize,
}

impl ColdSlot {
    fn new() -> Self {
        Self {
            phase_ts_raw: 0,
            phases: PhaseTimings::default(),
            body_cont: BodyContinuation::empty(),
            spill_buf: Vec::new(),
            spill_filled: 0,
            spill_consumed: 0,
        }
    }

    #[inline]
    fn clear_spill(&mut self) {
        self.spill_filled = 0;
        self.spill_consumed = 0;
    }

    #[inline]
    fn spill_append(&mut self, data: &[u8]) {
        if self.spill_consumed > 0 {
            if self.spill_consumed < self.spill_filled {
                self.spill_buf
                    .copy_within(self.spill_consumed..self.spill_filled, 0);
                self.spill_filled -= self.spill_consumed;
            } else {
                self.spill_filled = 0;
            }
            self.spill_consumed = 0;
        }
        let needed = self.spill_filled + data.len();
        if self.spill_buf.len() < needed {
            let new_len = needed.next_power_of_two().max(4096);
            self.spill_buf.resize(new_len, 0);
        }
        self.spill_buf[self.spill_filled..self.spill_filled + data.len()].copy_from_slice(data);
        self.spill_filled += data.len();
    }
}

struct ConnSlot {
    state: ConnState,
    request_count: u64,
    next_req_idx: u32,
    has_spill: bool,
    /// True only on the first request after TCP connect (when `phases.connection_reused == false`).
    first_req_on_conn: bool,
}

const _: () = assert!(size_of::<ConnSlot>() <= 48);

impl ConnSlot {
    fn new(start_req_idx: usize) -> Self {
        Self {
            state: ConnState::Idle,
            request_count: 0,
            next_req_idx: start_req_idx as u32,
            has_spill: false,
            first_req_on_conn: false,
        }
    }

    #[inline]
    fn should_sample_phases(&self, record_phase_timings: bool) -> bool {
        record_phase_timings && (self.request_count < 64 || (self.request_count & 15) == 0)
    }

    #[inline]
    fn fd(&self) -> Option<i32> {
        match self.state {
            ConnState::Idle => None,
            ConnState::Connecting { fd, .. }
            | ConnState::Writing { fd, .. }
            | ConnState::Reading { fd, .. } => Some(fd),
        }
    }

    #[inline]
    fn close_fd(&mut self, cold: &mut ColdSlot) {
        if let Some(fd) = self.fd() {
            // SAFETY: `fd` is owned exclusively by this `ConnSlot` and has not been closed yet.
            unsafe {
                libc::close(fd);
            }
        }
        self.state = ConnState::Idle;
        self.has_spill = false;
        self.first_req_on_conn = false;
        cold.body_cont.gzip = None;
        cold.clear_spill();
    }

    #[inline]
    fn clear_spill(&mut self, cold: &mut ColdSlot) {
        self.has_spill = false;
        cold.clear_spill();
    }

    #[inline]
    fn spill_append(&mut self, cold: &mut ColdSlot, data: &[u8]) {
        cold.spill_append(data);
        self.has_spill = cold.spill_filled > cold.spill_consumed;
    }
}

/// Runs a complete closed-loop plaintext HTTP/1.1 worker directly on Linux `epoll`.
pub fn run_epoll_http1_worker(
    cfg: EpollHttp1Config,
    watchdog_counters: Arc<WatchdogCounters>,
    external_cancel: CancellationToken,
    mut snap_tx: Option<SnapshotProducer>,
) -> WorkerMetrics {
    let clock = Clock::new();
    let expected_secs = cfg.duration.map_or(60, |d| d.as_secs() as usize);
    let mut metrics = WorkerMetrics::new(cfg.worker_idx, false, expected_secs);

    // SAFETY: `epoll_create1(EPOLL_CLOEXEC)` is a standard Linux syscall with no pointer args.
    let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if epfd < 0 {
        return metrics;
    }

    let init_buf_size = if cfg.worker_quota.is_some_and(|q| q <= 16) {
        16 * 1024
    } else {
        SHARED_READ_BUF_SIZE
    };
    let mut shared_buf = vec![0u8; init_buf_size];
    let event_cap = cfg.local_vus.clamp(16, EPOLL_BATCH_SIZE);
    let mut events = vec![libc::epoll_event { events: 0, u64: 0 }; event_cap];

    let num_reqs = cfg.wire_reqs.len().max(1);
    let mut slots: Vec<ConnSlot> = (0..cfg.local_vus)
        .map(|i| ConnSlot::new(i % num_reqs))
        .collect();
    let mut cold_slots: Vec<ColdSlot> = (0..cfg.local_vus).map(|_| ColdSlot::new()).collect();

    let timeout_ns = cfg.timeout.as_nanos().min(u64::MAX as u128) as u64;
    let sweep_interval_ns = (timeout_ns / 10).clamp(TIMEOUT_SWEEP_INTERVAL_NS, 100_000_000);
    let warmup_ns = cfg.warmup.as_nanos().min(u64::MAX as u128) as u64;
    let total_dur_ns = cfg
        .duration
        .filter(|d| !d.is_zero())
        .map(|d| (cfg.warmup + d).as_nanos().min(u64::MAX as u128) as u64);
    let drain_timeout_ns = cfg.drain_timeout.as_nanos().min(u64::MAX as u128) as u64;

    let run_start_raw = clock.raw();
    let mut warmup_active = warmup_ns > 0;
    let mut measure_start_raw = run_start_raw;
    let mut elapsed_s = 0usize;
    let mut last_sweep_raw = run_start_raw;
    let mut last_snap_raw = run_start_raw;

    let mut dispatched_total = 0u64;
    let mut active_in_flight = 0usize;
    let mut stopping = false;
    let mut drain_deadline_raw: Option<u64> = None;

    let mut addr_rr = cfg.worker_idx;
    let mut local_addr_rr = cfg.worker_idx;

    let can_dispatch_more = |stopping: bool, dispatched: u64| -> bool {
        if stopping {
            return false;
        }
        match cfg.worker_quota {
            Some(q) => dispatched < q,
            None => true,
        }
    };

    let next_batch_size = |dispatched: u64| -> usize {
        if cfg.pipeline_depth <= 1 {
            return 1;
        }
        match cfg.worker_quota {
            Some(q) => {
                let rem = q.saturating_sub(dispatched);
                if rem >= cfg.pipeline_depth as u64 {
                    cfg.pipeline_depth
                } else {
                    1
                }
            }
            None => cfg.pipeline_depth,
        }
    };

    for (slot_idx, slot) in slots.iter_mut().enumerate() {
        if !can_dispatch_more(stopping, dispatched_total) {
            break;
        }
        let batch = next_batch_size(dispatched_total);
        dispatched_total += batch as u64;
        active_in_flight += 1;
        let addr = cfg.addrs[addr_rr % cfg.addrs.len()];
        addr_rr = addr_rr.wrapping_add(1);
        let local_ip = if !cfg.local_addrs.is_empty() {
            let ip = cfg.local_addrs[local_addr_rr % cfg.local_addrs.len()];
            local_addr_rr = local_addr_rr.wrapping_add(1);
            Some(ip)
        } else {
            None
        };
        if !start_connect_slot(
            epfd,
            slot_idx,
            slot,
            &mut cold_slots[slot_idx],
            batch,
            addr,
            local_ip,
            &cfg,
            &clock,
            &watchdog_counters,
            warmup_active,
            &mut metrics,
            &mut dispatched_total,
        ) {
            active_in_flight -= 1;
        }
    }

    loop {
        let now_raw = clock.raw();

        if warmup_active && clock.delta_as_nanos(run_start_raw, now_raw) >= warmup_ns {
            metrics.reset();
            measure_start_raw = now_raw;
            elapsed_s = 0;
            warmup_active = false;
        }

        if !stopping {
            let dur_expired =
                total_dur_ns.is_some_and(|d| clock.delta_as_nanos(run_start_raw, now_raw) >= d);
            if dur_expired || external_cancel.is_cancelled() {
                stopping = true;
                drain_deadline_raw = Some(now_raw);
            }
        }

        if !can_dispatch_more(stopping, dispatched_total) && active_in_flight == 0 {
            break;
        }

        if let Some(d_start) = drain_deadline_raw
            && clock.delta_as_nanos(d_start, now_raw) >= drain_timeout_ns
        {
            let mut aborted = 0u64;
            for (slot, cold) in slots.iter_mut().zip(cold_slots.iter_mut()) {
                if !matches!(slot.state, ConnState::Idle) {
                    slot.close_fd(cold);
                    aborted += 1;
                }
            }
            if aborted > 0 && !warmup_active {
                let phases = PhaseTimings::default();
                for i in 0..aborted {
                    metrics.record_error(i, TransportErrorKind::CancelledOnDrain, 0, &phases);
                }
            }
            break;
        }

        if clock.delta_as_nanos(last_sweep_raw, now_raw) >= sweep_interval_ns {
            last_sweep_raw = now_raw;
            if !warmup_active {
                elapsed_s =
                    (clock.delta_as_nanos(measure_start_raw, now_raw) / 1_000_000_000) as usize;
            }
            for (slot_idx, slot) in slots.iter_mut().enumerate() {
                let timed_out = match slot.state {
                    ConnState::Connecting { start_raw, .. }
                    | ConnState::Writing { start_raw, .. }
                    | ConnState::Reading { start_raw, .. } => {
                        clock.delta_as_nanos(start_raw, now_raw) >= timeout_ns
                    }
                    ConnState::Idle => false,
                };
                if timed_out {
                    let elapsed = match slot.state {
                        ConnState::Connecting { start_raw, .. }
                        | ConnState::Writing { start_raw, .. }
                        | ConnState::Reading { start_raw, .. } => {
                            clock.delta_as_nanos(start_raw, now_raw)
                        }
                        ConnState::Idle => 0,
                    };
                    slot.close_fd(&mut cold_slots[slot_idx]);
                    active_in_flight = active_in_flight.saturating_sub(1);
                    if !warmup_active {
                        metrics.record_error(
                            dispatched_total,
                            TransportErrorKind::Timeout,
                            elapsed,
                            &PhaseTimings::default(),
                        );
                    }
                    if can_dispatch_more(stopping, dispatched_total) {
                        let batch = next_batch_size(dispatched_total);
                        dispatched_total += batch as u64;
                        active_in_flight += 1;
                        let addr = cfg.addrs[addr_rr % cfg.addrs.len()];
                        addr_rr = addr_rr.wrapping_add(1);
                        let local_ip = if !cfg.local_addrs.is_empty() {
                            let ip = cfg.local_addrs[local_addr_rr % cfg.local_addrs.len()];
                            local_addr_rr = local_addr_rr.wrapping_add(1);
                            Some(ip)
                        } else {
                            None
                        };
                        if !start_connect_slot(
                            epfd,
                            slot_idx,
                            slot,
                            &mut cold_slots[slot_idx],
                            batch,
                            addr,
                            local_ip,
                            &cfg,
                            &clock,
                            &watchdog_counters,
                            warmup_active,
                            &mut metrics,
                            &mut dispatched_total,
                        ) {
                            active_in_flight -= 1;
                        }
                    }
                }
            }
        }

        if clock.delta_as_nanos(last_snap_raw, now_raw) >= SNAPSHOT_INTERVAL_NS {
            last_snap_raw = now_raw;
            let elapsed_ns = clock.delta_as_nanos(measure_start_raw, now_raw);
            if !warmup_active {
                elapsed_s = (elapsed_ns / 1_000_000_000) as usize;
            }
            if let Some(ref mut prod) = snap_tx {
                metrics.publish_snapshot(prod, elapsed_ns, active_in_flight);
            }
        }

        let wait_ms: i32 = if stopping { 1 } else { 2 };
        // SAFETY: `epfd` is valid and `events` has `events.len()` elements.
        let n_events =
            unsafe { libc::epoll_wait(epfd, events.as_mut_ptr(), events.len() as i32, wait_ms) };
        if n_events < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        for &ev in events.iter().take(n_events as usize) {
            let slot_idx = ev.u64 as usize;
            if slot_idx >= slots.len() {
                continue;
            }
            let mask = ev.events;

            let state_kind = match slots[slot_idx].state {
                ConnState::Idle => 0,
                ConnState::Connecting { .. } => 1,
                ConnState::Writing { .. } => 2,
                ConnState::Reading { .. } => 3,
            };

            match state_kind {
                1 => {
                    let ok = handle_connecting(
                        epfd,
                        slot_idx,
                        &mut slots[slot_idx],
                        &mut cold_slots[slot_idx],
                        mask,
                        &cfg,
                        &clock,
                        &watchdog_counters,
                        warmup_active,
                        &mut metrics,
                        dispatched_total,
                    );
                    if !ok {
                        active_in_flight = active_in_flight.saturating_sub(1);
                        if can_dispatch_more(stopping, dispatched_total) {
                            let batch = next_batch_size(dispatched_total);
                            dispatched_total += batch as u64;
                            active_in_flight += 1;
                            let addr = cfg.addrs[addr_rr % cfg.addrs.len()];
                            addr_rr = addr_rr.wrapping_add(1);
                            let local_ip = if !cfg.local_addrs.is_empty() {
                                let ip = cfg.local_addrs[local_addr_rr % cfg.local_addrs.len()];
                                local_addr_rr = local_addr_rr.wrapping_add(1);
                                Some(ip)
                            } else {
                                None
                            };
                            if !start_connect_slot(
                                epfd,
                                slot_idx,
                                &mut slots[slot_idx],
                                &mut cold_slots[slot_idx],
                                batch,
                                addr,
                                local_ip,
                                &cfg,
                                &clock,
                                &watchdog_counters,
                                warmup_active,
                                &mut metrics,
                                &mut dispatched_total,
                            ) {
                                active_in_flight -= 1;
                            }
                        }
                    }
                }
                2 => {
                    let ok = handle_writing(
                        epfd,
                        slot_idx,
                        &mut slots[slot_idx],
                        &mut cold_slots[slot_idx],
                        mask,
                        &cfg,
                        &clock,
                        &watchdog_counters,
                        warmup_active,
                        &mut metrics,
                        dispatched_total,
                    );
                    if !ok {
                        active_in_flight = active_in_flight.saturating_sub(1);
                        if can_dispatch_more(stopping, dispatched_total) {
                            let batch = next_batch_size(dispatched_total);
                            dispatched_total += batch as u64;
                            active_in_flight += 1;
                            let addr = cfg.addrs[addr_rr % cfg.addrs.len()];
                            addr_rr = addr_rr.wrapping_add(1);
                            let local_ip = if !cfg.local_addrs.is_empty() {
                                let ip = cfg.local_addrs[local_addr_rr % cfg.local_addrs.len()];
                                local_addr_rr = local_addr_rr.wrapping_add(1);
                                Some(ip)
                            } else {
                                None
                            };
                            if !start_connect_slot(
                                epfd,
                                slot_idx,
                                &mut slots[slot_idx],
                                &mut cold_slots[slot_idx],
                                batch,
                                addr,
                                local_ip,
                                &cfg,
                                &clock,
                                &watchdog_counters,
                                warmup_active,
                                &mut metrics,
                                &mut dispatched_total,
                            ) {
                                active_in_flight -= 1;
                            }
                        }
                    }
                }
                3 => {
                    let outcome = handle_reading(
                        epfd,
                        slot_idx,
                        &mut slots[slot_idx],
                        &mut cold_slots[slot_idx],
                        mask,
                        &mut shared_buf,
                        &cfg,
                        &clock,
                        &watchdog_counters,
                        warmup_active,
                        elapsed_s,
                        &mut metrics,
                        dispatched_total,
                    );
                    match outcome {
                        ReadStep::StillReading => {}
                        ReadStep::BatchCompleteKeepAlive { fd, end_raw } => {
                            if can_dispatch_more(stopping, dispatched_total) {
                                let batch = next_batch_size(dispatched_total);
                                dispatched_total += batch as u64;
                                let ok = write_next_on_keepalive(
                                    epfd,
                                    slot_idx,
                                    &mut slots[slot_idx],
                                    &mut cold_slots[slot_idx],
                                    fd,
                                    batch,
                                    end_raw,
                                    &cfg,
                                    &clock,
                                    &watchdog_counters,
                                    warmup_active,
                                    &mut metrics,
                                    dispatched_total,
                                );
                                if !ok {
                                    active_in_flight = active_in_flight.saturating_sub(1);
                                    if can_dispatch_more(stopping, dispatched_total) {
                                        let batch2 = next_batch_size(dispatched_total);
                                        dispatched_total += batch2 as u64;
                                        active_in_flight += 1;
                                        let addr = cfg.addrs[addr_rr % cfg.addrs.len()];
                                        addr_rr = addr_rr.wrapping_add(1);
                                        let local_ip = if !cfg.local_addrs.is_empty() {
                                            let ip = cfg.local_addrs
                                                [local_addr_rr % cfg.local_addrs.len()];
                                            local_addr_rr = local_addr_rr.wrapping_add(1);
                                            Some(ip)
                                        } else {
                                            None
                                        };
                                        if !start_connect_slot(
                                            epfd,
                                            slot_idx,
                                            &mut slots[slot_idx],
                                            &mut cold_slots[slot_idx],
                                            batch2,
                                            addr,
                                            local_ip,
                                            &cfg,
                                            &clock,
                                            &watchdog_counters,
                                            warmup_active,
                                            &mut metrics,
                                            &mut dispatched_total,
                                        ) {
                                            active_in_flight -= 1;
                                        }
                                    }
                                }
                            } else {
                                // SAFETY: `fd` is owned exclusively by this slot.
                                unsafe {
                                    libc::close(fd);
                                }
                                slots[slot_idx].state = ConnState::Idle;
                                slots[slot_idx].clear_spill(&mut cold_slots[slot_idx]);
                                active_in_flight = active_in_flight.saturating_sub(1);
                            }
                        }
                        ReadStep::ClosedOrFailed => {
                            active_in_flight = active_in_flight.saturating_sub(1);
                            if can_dispatch_more(stopping, dispatched_total) {
                                let batch = next_batch_size(dispatched_total);
                                dispatched_total += batch as u64;
                                active_in_flight += 1;
                                let addr = cfg.addrs[addr_rr % cfg.addrs.len()];
                                addr_rr = addr_rr.wrapping_add(1);
                                let local_ip = if !cfg.local_addrs.is_empty() {
                                    let ip = cfg.local_addrs[local_addr_rr % cfg.local_addrs.len()];
                                    local_addr_rr = local_addr_rr.wrapping_add(1);
                                    Some(ip)
                                } else {
                                    None
                                };
                                if !start_connect_slot(
                                    epfd,
                                    slot_idx,
                                    &mut slots[slot_idx],
                                    &mut cold_slots[slot_idx],
                                    batch,
                                    addr,
                                    local_ip,
                                    &cfg,
                                    &clock,
                                    &watchdog_counters,
                                    warmup_active,
                                    &mut metrics,
                                    &mut dispatched_total,
                                ) {
                                    active_in_flight -= 1;
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for (slot, cold) in slots.iter_mut().zip(cold_slots.iter_mut()) {
        slot.close_fd(cold);
    }
    // SAFETY: `epfd` is a valid epoll file descriptor owned by this function.
    unsafe {
        libc::close(epfd);
    }

    metrics
}

#[inline]
fn epoll_add(epfd: i32, fd: i32, slot_idx: usize, events: u32) -> bool {
    let mut ev = libc::epoll_event {
        events,
        u64: slot_idx as u64,
    };
    // SAFETY: `epfd` and `fd` are valid descriptors and `ev` is stack-allocated.
    unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, fd, &mut ev) == 0 }
}

#[inline]
fn epoll_mod(epfd: i32, fd: i32, slot_idx: usize, events: u32) -> bool {
    let mut ev = libc::epoll_event {
        events,
        u64: slot_idx as u64,
    };
    // SAFETY: `epfd` and `fd` are valid descriptors and `ev` is stack-allocated.
    unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_MOD, fd, &mut ev) == 0 }
}

#[inline]
fn set_tcp_quickack(fd: i32) {
    let one: libc::c_int = 1;
    // SAFETY: `fd` is a valid TCP socket descriptor and `one` is a valid `c_int`.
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

#[inline]
fn req_wire_slice(cfg: &EpollHttp1Config, req_idx: usize, in_flight: usize) -> &[u8] {
    if in_flight > 1 {
        &cfg.pipelined_wire
    } else {
        &cfg.wire_reqs[req_idx]
    }
}

#[allow(clippy::too_many_arguments)]
fn start_connect_slot(
    epfd: i32,
    slot_idx: usize,
    slot: &mut ConnSlot,
    cold: &mut ColdSlot,
    batch: usize,
    addr: SocketAddr,
    local_ip: Option<IpAddr>,
    cfg: &EpollHttp1Config,
    clock: &Clock,
    counters: &WatchdogCounters,
    warmup_active: bool,
    metrics: &mut WorkerMetrics,
    req_id: &mut u64,
) -> bool {
    let start_raw = clock.raw();
    let sample_phases = slot.should_sample_phases(cfg.record_phase_timings);
    slot.request_count = slot.request_count.wrapping_add(1);

    let req_idx = slot.next_req_idx as usize;
    if cfg.wire_reqs.len() > 1 {
        slot.next_req_idx = ((req_idx + 1) % cfg.wire_reqs.len()) as u32;
    }

    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = match Socket::new(domain, Type::STREAM.nonblocking(), Some(Protocol::TCP)) {
        Ok(s) => s,
        Err(e) => {
            if !warmup_active {
                let kind = classify_io_error(&e, counters);
                metrics.record_error(
                    *req_id,
                    kind,
                    clock.delta_as_nanos(start_raw, clock.raw()),
                    &PhaseTimings::default(),
                );
            }
            return false;
        }
    };
    let _ = sock.set_nodelay(true);
    if let Some(ip) = local_ip {
        let _ = sock.set_reuse_address(true);
        let local_addr = SocketAddr::new(ip, 0);
        if let Err(e) = sock.bind(&SockAddr::from(local_addr)) {
            if !warmup_active {
                let kind = classify_io_error(&e, counters);
                metrics.record_error(
                    *req_id,
                    kind,
                    clock.delta_as_nanos(start_raw, clock.raw()),
                    &PhaseTimings::default(),
                );
            }
            return false;
        }
    }

    let tcp_start_raw = if cfg.record_phase_timings {
        start_raw
    } else {
        0
    };
    let connected_now = match sock.connect(&SockAddr::from(addr)) {
        Ok(()) => true,
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || matches!(e.raw_os_error(), Some(libc::EINPROGRESS)) =>
        {
            false
        }
        Err(e) => {
            if !warmup_active {
                let kind = classify_io_error(&e, counters);
                metrics.record_error(
                    *req_id,
                    kind,
                    clock.delta_as_nanos(start_raw, clock.raw()),
                    &PhaseTimings::default(),
                );
            }
            return false;
        }
    };

    let fd = sock.into_raw_fd();
    if connected_now {
        set_tcp_quickack(fd);
        cold.phases = PhaseTimings::default();
        slot.first_req_on_conn = true;
        if cfg.record_phase_timings {
            cold.phases.tcp_connect_ns = clock.delta_as_nanos(tcp_start_raw, clock.raw());
        }
        let wire = req_wire_slice(cfg, req_idx, batch);
        let write_start_raw = if sample_phases { clock.raw() } else { 0 };
        // SAFETY: `fd` is a valid non-blocking socket and `wire` is a valid byte slice.
        let w = unsafe { libc::write(fd, wire.as_ptr().cast::<libc::c_void>(), wire.len()) };
        if w == wire.len() as isize {
            let t_after_write = if sample_phases {
                let now = clock.raw();
                cold.phases.req_write_ns = clock.delta_as_nanos(write_start_raw, now);
                now
            } else {
                0
            };
            if !epoll_add(
                epfd,
                fd,
                slot_idx,
                (libc::EPOLLIN | libc::EPOLLRDHUP) as u32,
            ) {
                // SAFETY: `fd` is owned by us and not yet stored in `slot`.
                unsafe {
                    libc::close(fd);
                }
                return false;
            }
            cold.phase_ts_raw = t_after_write;
            slot.state = ConnState::Reading {
                fd,
                req_idx: req_idx as u32,
                in_flight: batch as u16,
                total_batch: batch as u16,
                start_raw,
                sample_phases,
                body: ReadBodyState::Headers,
            };
            return true;
        } else if w >= 0 {
            if !epoll_add(
                epfd,
                fd,
                slot_idx,
                (libc::EPOLLOUT | libc::EPOLLRDHUP) as u32,
            ) {
                // SAFETY: `fd` is owned by us.
                unsafe {
                    libc::close(fd);
                }
                return false;
            }
            cold.phase_ts_raw = write_start_raw;
            slot.state = ConnState::Writing {
                fd,
                req_idx: req_idx as u32,
                written: w as usize,
                in_flight: batch as u16,
                start_raw,
                sample_phases,
            };
            return true;
        } else {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                if !epoll_add(
                    epfd,
                    fd,
                    slot_idx,
                    (libc::EPOLLOUT | libc::EPOLLRDHUP) as u32,
                ) {
                    // SAFETY: `fd` is owned by us.
                    unsafe {
                        libc::close(fd);
                    }
                    return false;
                }
                cold.phase_ts_raw = write_start_raw;
                slot.state = ConnState::Writing {
                    fd,
                    req_idx: req_idx as u32,
                    written: 0,
                    in_flight: batch as u16,
                    start_raw,
                    sample_phases,
                };
                return true;
            }
            // SAFETY: `fd` is owned by us.
            unsafe {
                libc::close(fd);
            }
            if !warmup_active {
                let kind = classify_io_error(&err, counters);
                metrics.record_error(
                    *req_id,
                    kind,
                    clock.delta_as_nanos(start_raw, clock.raw()),
                    &cold.phases,
                );
            }
            return false;
        }
    }

    if !epoll_add(
        epfd,
        fd,
        slot_idx,
        (libc::EPOLLOUT | libc::EPOLLRDHUP) as u32,
    ) {
        // SAFETY: `fd` is owned by us.
        unsafe {
            libc::close(fd);
        }
        return false;
    }
    cold.phase_ts_raw = tcp_start_raw;
    slot.state = ConnState::Connecting {
        fd,
        start_raw,
        req_idx: req_idx as u32,
        in_flight: batch as u16,
        sample_phases,
    };
    true
}

#[allow(clippy::too_many_arguments)]
fn handle_connecting(
    epfd: i32,
    slot_idx: usize,
    slot: &mut ConnSlot,
    cold: &mut ColdSlot,
    mask: u32,
    cfg: &EpollHttp1Config,
    clock: &Clock,
    counters: &WatchdogCounters,
    warmup_active: bool,
    metrics: &mut WorkerMetrics,
    req_id: u64,
) -> bool {
    let ConnState::Connecting {
        fd,
        start_raw,
        req_idx,
        in_flight,
        sample_phases,
    } = slot.state
    else {
        return true;
    };

    let mut so_err: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is valid and `so_err`/`len` are valid stack pointers.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&raw mut so_err).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 || so_err != 0 || (mask & (libc::EPOLLERR as u32)) != 0 {
        let err = if so_err != 0 {
            std::io::Error::from_raw_os_error(so_err)
        } else {
            std::io::Error::from(std::io::ErrorKind::ConnectionRefused)
        };
        slot.close_fd(cold);
        if !warmup_active {
            let kind = classify_io_error(&err, counters);
            metrics.record_error(
                req_id,
                kind,
                clock.delta_as_nanos(start_raw, clock.raw()),
                &PhaseTimings::default(),
            );
        }
        return false;
    }

    set_tcp_quickack(fd);
    cold.phases = PhaseTimings::default();
    slot.first_req_on_conn = true;
    let now = if cfg.record_phase_timings {
        let t = clock.raw();
        cold.phases.tcp_connect_ns = clock.delta_as_nanos(cold.phase_ts_raw, t);
        t
    } else {
        0
    };

    let wire = req_wire_slice(cfg, req_idx as usize, in_flight as usize);
    let write_start_raw = if sample_phases { now } else { 0 };
    if !warmup_active {
        metrics.write_attempts += 1;
    }
    // SAFETY: `fd` is valid and `wire` is a valid byte slice.
    let w = unsafe { libc::write(fd, wire.as_ptr().cast::<libc::c_void>(), wire.len()) };
    if w == wire.len() as isize {
        let t_after_write = if sample_phases {
            let t = clock.raw();
            cold.phases.req_write_ns = clock.delta_as_nanos(write_start_raw, t);
            t
        } else {
            0
        };
        epoll_mod(
            epfd,
            fd,
            slot_idx,
            (libc::EPOLLIN | libc::EPOLLRDHUP) as u32,
        );
        cold.phase_ts_raw = t_after_write;
        slot.state = ConnState::Reading {
            fd,
            req_idx,
            in_flight,
            total_batch: in_flight,
            start_raw,
            sample_phases,
            body: ReadBodyState::Headers,
        };
        true
    } else if w >= 0 {
        cold.phase_ts_raw = write_start_raw;
        slot.state = ConnState::Writing {
            fd,
            req_idx,
            written: w as usize,
            in_flight,
            start_raw,
            sample_phases,
        };
        true
    } else {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            cold.phase_ts_raw = write_start_raw;
            slot.state = ConnState::Writing {
                fd,
                req_idx,
                written: 0,
                in_flight,
                start_raw,
                sample_phases,
            };
            return true;
        }
        slot.close_fd(cold);
        if !warmup_active {
            let kind = classify_io_error(&err, counters);
            metrics.record_error(
                req_id,
                kind,
                clock.delta_as_nanos(start_raw, clock.raw()),
                &cold.phases,
            );
        }
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_writing(
    epfd: i32,
    slot_idx: usize,
    slot: &mut ConnSlot,
    cold: &mut ColdSlot,
    mask: u32,
    cfg: &EpollHttp1Config,
    clock: &Clock,
    counters: &WatchdogCounters,
    warmup_active: bool,
    metrics: &mut WorkerMetrics,
    req_id: u64,
) -> bool {
    let ConnState::Writing {
        fd,
        req_idx,
        mut written,
        in_flight,
        start_raw,
        sample_phases,
    } = slot.state
    else {
        return true;
    };

    if (mask & (libc::EPOLLERR as u32 | libc::EPOLLHUP as u32)) != 0 {
        slot.close_fd(cold);
        if !warmup_active {
            metrics.record_error(
                req_id,
                TransportErrorKind::TcpReset,
                clock.delta_as_nanos(start_raw, clock.raw()),
                &cold.phases,
            );
        }
        return false;
    }

    let wire = req_wire_slice(cfg, req_idx as usize, in_flight as usize);
    while written < wire.len() {
        let rem = &wire[written..];
        // SAFETY: `fd` is valid and `rem` is a valid byte slice.
        let w = unsafe { libc::write(fd, rem.as_ptr().cast::<libc::c_void>(), rem.len()) };
        if w > 0 {
            written += w as usize;
        } else if w < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                if let ConnState::Writing {
                    written: ref mut w_slot,
                    ..
                } = slot.state
                {
                    *w_slot = written;
                }
                return true;
            }
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            slot.close_fd(cold);
            if !warmup_active {
                let kind = classify_io_error(&err, counters);
                metrics.record_error(
                    req_id,
                    kind,
                    clock.delta_as_nanos(start_raw, clock.raw()),
                    if sample_phases || slot.first_req_on_conn {
                        &cold.phases
                    } else {
                        &REUSED_ZERO_PHASES
                    },
                );
            }
            return false;
        } else {
            slot.close_fd(cold);
            if !warmup_active {
                metrics.record_error(
                    req_id,
                    TransportErrorKind::TcpReset,
                    clock.delta_as_nanos(start_raw, clock.raw()),
                    if sample_phases || slot.first_req_on_conn {
                        &cold.phases
                    } else {
                        &REUSED_ZERO_PHASES
                    },
                );
            }
            return false;
        }
    }

    let t_after_write = if sample_phases {
        let t = clock.raw();
        cold.phases.req_write_ns = clock.delta_as_nanos(cold.phase_ts_raw, t);
        t
    } else {
        0
    };
    epoll_mod(
        epfd,
        fd,
        slot_idx,
        (libc::EPOLLIN | libc::EPOLLRDHUP) as u32,
    );
    cold.phase_ts_raw = t_after_write;
    slot.state = ConnState::Reading {
        fd,
        req_idx,
        in_flight,
        total_batch: in_flight,
        start_raw,
        sample_phases,
        body: ReadBodyState::Headers,
    };
    true
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn write_next_on_keepalive(
    epfd: i32,
    slot_idx: usize,
    slot: &mut ConnSlot,
    cold: &mut ColdSlot,
    fd: i32,
    batch: usize,
    start_raw: u64,
    cfg: &EpollHttp1Config,
    clock: &Clock,
    counters: &WatchdogCounters,
    warmup_active: bool,
    metrics: &mut WorkerMetrics,
    req_id: u64,
) -> bool {
    let sample_phases = slot.should_sample_phases(cfg.record_phase_timings);
    slot.request_count = slot.request_count.wrapping_add(1);

    let req_idx = slot.next_req_idx as usize;
    if cfg.wire_reqs.len() > 1 {
        slot.next_req_idx = ((req_idx + 1) % cfg.wire_reqs.len()) as u32;
    }

    let wire = req_wire_slice(cfg, req_idx, batch);
    slot.first_req_on_conn = false;

    // SAFETY: `fd` is a valid non-blocking socket and `wire` is a valid byte slice.
    let w = unsafe { libc::write(fd, wire.as_ptr().cast::<libc::c_void>(), wire.len()) };
    if w == wire.len() as isize {
        let t_after_write = if sample_phases {
            let t = clock.raw();
            cold.phases = REUSED_ZERO_PHASES;
            cold.phases.req_write_ns = clock.delta_as_nanos(start_raw, t);
            t
        } else {
            0
        };
        cold.phase_ts_raw = t_after_write;
        slot.state = ConnState::Reading {
            fd,
            req_idx: req_idx as u32,
            in_flight: batch as u16,
            total_batch: batch as u16,
            start_raw,
            sample_phases,
            body: ReadBodyState::Headers,
        };
        true
    } else if w >= 0 {
        if sample_phases {
            cold.phases = REUSED_ZERO_PHASES;
        }
        epoll_mod(
            epfd,
            fd,
            slot_idx,
            (libc::EPOLLOUT | libc::EPOLLRDHUP) as u32,
        );
        cold.phase_ts_raw = start_raw;
        slot.state = ConnState::Writing {
            fd,
            req_idx: req_idx as u32,
            written: w as usize,
            in_flight: batch as u16,
            start_raw,
            sample_phases,
        };
        true
    } else {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock {
            if sample_phases {
                cold.phases = REUSED_ZERO_PHASES;
            }
            epoll_mod(
                epfd,
                fd,
                slot_idx,
                (libc::EPOLLOUT | libc::EPOLLRDHUP) as u32,
            );
            cold.phase_ts_raw = start_raw;
            slot.state = ConnState::Writing {
                fd,
                req_idx: req_idx as u32,
                written: 0,
                in_flight: batch as u16,
                start_raw,
                sample_phases,
            };
            return true;
        }
        // SAFETY: `fd` is owned by this slot.
        unsafe {
            libc::close(fd);
        }
        slot.state = ConnState::Idle;
        slot.clear_spill(cold);
        if !warmup_active {
            let kind = classify_io_error(&err, counters);
            metrics.record_error(
                req_id,
                kind,
                clock.delta_as_nanos(start_raw, clock.raw()),
                &REUSED_ZERO_PHASES,
            );
        }
        false
    }
}

enum ReadStep {
    StillReading,
    BatchCompleteKeepAlive { fd: i32, end_raw: u64 },
    ClosedOrFailed,
}

#[allow(clippy::too_many_arguments)]
fn handle_reading(
    _epfd: i32,
    _slot_idx: usize,
    slot: &mut ConnSlot,
    cold: &mut ColdSlot,
    mask: u32,
    shared_buf: &mut [u8],
    cfg: &EpollHttp1Config,
    clock: &Clock,
    counters: &WatchdogCounters,
    warmup_active: bool,
    elapsed_s: usize,
    metrics: &mut WorkerMetrics,
    req_id: u64,
) -> ReadStep {
    let state = slot.state;
    let ConnState::Reading {
        fd,
        req_idx,
        mut in_flight,
        total_batch,
        start_raw,
        sample_phases,
        body,
    } = state
    else {
        slot.state = state;
        return ReadStep::StillReading;
    };

    let single_req_bytes = cfg.wire_reqs[req_idx as usize].len() as u64;

    if (mask & (libc::EPOLLERR as u32)) != 0 {
        // SAFETY: `fd` is owned by this slot.
        unsafe {
            libc::close(fd);
        }
        slot.clear_spill(cold);
        if !warmup_active {
            metrics.record_error(
                req_id,
                TransportErrorKind::TcpReset,
                clock.delta_as_nanos(start_raw, clock.raw()),
                if sample_phases || slot.first_req_on_conn {
                    &cold.phases
                } else {
                    &REUSED_ZERO_PHASES
                },
            );
        }
        slot.state = ConnState::Idle;
        return ReadStep::ClosedOrFailed;
    }

    match body {
        ReadBodyState::Headers if !slot.has_spill => {
            // SAFETY: `fd` is valid and `shared_buf` is valid writable memory.
            let n_raw = unsafe {
                libc::read(
                    fd,
                    shared_buf.as_mut_ptr().cast::<libc::c_void>(),
                    shared_buf.len(),
                )
            };
            if n_raw < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::Interrupted
                {
                    slot.state = ConnState::Reading {
                        fd,
                        req_idx,
                        in_flight,
                        total_batch,
                        start_raw,
                        sample_phases,
                        body: ReadBodyState::Headers,
                    };
                    return ReadStep::StillReading;
                }
                // SAFETY: `fd` is owned by this slot.
                unsafe {
                    libc::close(fd);
                }
                if !warmup_active {
                    metrics.record_error(
                        req_id,
                        classify_io_error(&err, counters),
                        clock.delta_as_nanos(start_raw, clock.raw()),
                        if sample_phases || slot.first_req_on_conn {
                            &cold.phases
                        } else {
                            &REUSED_ZERO_PHASES
                        },
                    );
                }
                slot.state = ConnState::Idle;
                return ReadStep::ClosedOrFailed;
            }
            if n_raw == 0 {
                // SAFETY: `fd` is owned by this slot.
                unsafe {
                    libc::close(fd);
                }
                if !warmup_active {
                    metrics.record_error(
                        req_id,
                        TransportErrorKind::TcpReset,
                        clock.delta_as_nanos(start_raw, clock.raw()),
                        if sample_phases || slot.first_req_on_conn {
                            &cold.phases
                        } else {
                            &REUSED_ZERO_PHASES
                        },
                    );
                }
                slot.state = ConnState::Idle;
                return ReadStep::ClosedOrFailed;
            }

            let n = n_raw as usize;
            let now_raw = clock.raw();
            let first_byte_raw = if sample_phases {
                cold.phases.ttfb_ns = clock.delta_as_nanos(cold.phase_ts_raw, now_raw);
                Some(now_raw)
            } else {
                None
            };

            let mut offset = 0usize;
            while offset < n && in_flight > 0 {
                let slice = &shared_buf[offset..n];
                let parsed = match parse_response_headers(slice) {
                    Ok(Some(p)) => p,
                    Ok(None) => {
                        slot.spill_append(cold, slice);
                        cold.body_cont.first_byte_raw = first_byte_raw;
                        slot.state = ConnState::Reading {
                            fd,
                            req_idx,
                            in_flight,
                            total_batch,
                            start_raw,
                            sample_phases,
                            body: ReadBodyState::Spilled,
                        };
                        return ReadStep::StillReading;
                    }
                    Err(kind) => {
                        // SAFETY: `fd` is owned by this slot.
                        unsafe {
                            libc::close(fd);
                        }
                        if !warmup_active {
                            metrics.record_error(
                                req_id,
                                kind,
                                clock.delta_as_nanos(start_raw, now_raw),
                                if sample_phases || slot.first_req_on_conn {
                                    &cold.phases
                                } else {
                                    &REUSED_ZERO_PHASES
                                },
                            );
                        }
                        slot.state = ConnState::Idle;
                        return ReadStep::ClosedOrFailed;
                    }
                };

                let (status_code, header_len, framing, server_keep_alive, is_gzip) = parsed;
                let decompress_body = cfg.decompress && is_gzip;
                let reuse = cfg.keep_alive && server_keep_alive;

                match framing {
                    BodyFraming::ContentLength(len) => {
                        let avail = slice.len() - header_len;
                        if avail >= len {
                            if decompress_body && len > 0 {
                                if let Err(kind) =
                                    decompress_gzip_slice(&slice[header_len..header_len + len])
                                {
                                    // SAFETY: `fd` is owned by this slot.
                                    unsafe {
                                        libc::close(fd);
                                    }
                                    if !warmup_active {
                                        metrics.record_error(
                                            req_id,
                                            kind,
                                            clock.delta_as_nanos(start_raw, now_raw),
                                            if sample_phases || slot.first_req_on_conn {
                                                &cold.phases
                                            } else {
                                                &REUSED_ZERO_PHASES
                                            },
                                        );
                                    }
                                    slot.state = ConnState::Idle;
                                    return ReadStep::ClosedOrFailed;
                                }
                            }
                            if !warmup_active {
                                let raw_latency_ns = clock.delta_as_nanos(start_raw, now_raw);
                                let item_phases = if (sample_phases || slot.first_req_on_conn)
                                    && in_flight == total_batch
                                {
                                    &cold.phases
                                } else {
                                    &REUSED_ZERO_PHASES
                                };
                                metrics.record_success(
                                    status_code,
                                    raw_latency_ns,
                                    None,
                                    None,
                                    item_phases,
                                    single_req_bytes,
                                    header_len as u64 + len as u64,
                                    elapsed_s,
                                    sample_phases,
                                );
                            }
                            offset += header_len + len;
                            in_flight -= 1;

                            if !reuse {
                                // SAFETY: `fd` is owned by this slot.
                                unsafe {
                                    libc::close(fd);
                                }
                                slot.clear_spill(cold);
                                slot.state = ConnState::Idle;
                                return ReadStep::ClosedOrFailed;
                            }
                            if in_flight == 0 {
                                if offset < n {
                                    slot.spill_append(cold, &shared_buf[offset..n]);
                                }
                                return ReadStep::BatchCompleteKeepAlive {
                                    fd,
                                    end_raw: now_raw,
                                };
                            }
                        } else {
                            let mut gzip = if decompress_body && len > 0 {
                                let mut dec = Box::new(GzDecoder::new(CountingSink(0)));
                                if avail > 0 && dec.write_all(&slice[header_len..]).is_err() {
                                    // SAFETY: `fd` is owned by this slot.
                                    unsafe {
                                        libc::close(fd);
                                    }
                                    if !warmup_active {
                                        metrics.record_error(
                                            req_id,
                                            TransportErrorKind::ProtocolError,
                                            clock.delta_as_nanos(start_raw, clock.raw()),
                                            if sample_phases || slot.first_req_on_conn {
                                                &cold.phases
                                            } else {
                                                &REUSED_ZERO_PHASES
                                            },
                                        );
                                    }
                                    slot.state = ConnState::Idle;
                                    return ReadStep::ClosedOrFailed;
                                }
                                Some(dec)
                            } else {
                                None
                            };
                            let mut already_taken = avail as u64;
                            let mut remaining = len - avail;
                            while remaining > 0 {
                                let max_r = remaining.min(shared_buf.len());
                                // SAFETY: `fd` is valid and `max_r <= shared_buf.len()`.
                                let m = unsafe {
                                    libc::read(
                                        fd,
                                        shared_buf.as_mut_ptr().cast::<libc::c_void>(),
                                        max_r,
                                    )
                                };
                                if m > 0 {
                                    let m = m as usize;
                                    if let Some(ref mut dec) = gzip
                                        && dec.write_all(&shared_buf[..m]).is_err()
                                    {
                                        // SAFETY: `fd` is owned by this slot.
                                        unsafe {
                                            libc::close(fd);
                                        }
                                        if !warmup_active {
                                            metrics.record_error(
                                                req_id,
                                                TransportErrorKind::ProtocolError,
                                                clock.delta_as_nanos(start_raw, clock.raw()),
                                                if sample_phases || slot.first_req_on_conn {
                                                    &cold.phases
                                                } else {
                                                    &REUSED_ZERO_PHASES
                                                },
                                            );
                                        }
                                        slot.state = ConnState::Idle;
                                        return ReadStep::ClosedOrFailed;
                                    }
                                    remaining -= m;
                                    already_taken += m as u64;
                                } else if m == 0 {
                                    // SAFETY: `fd` is owned by this slot.
                                    unsafe {
                                        libc::close(fd);
                                    }
                                    if !warmup_active {
                                        metrics.record_error(
                                            req_id,
                                            TransportErrorKind::TcpReset,
                                            clock.delta_as_nanos(start_raw, clock.raw()),
                                            if sample_phases || slot.first_req_on_conn {
                                                &cold.phases
                                            } else {
                                                &REUSED_ZERO_PHASES
                                            },
                                        );
                                    }
                                    slot.state = ConnState::Idle;
                                    return ReadStep::ClosedOrFailed;
                                } else {
                                    let err = std::io::Error::last_os_error();
                                    if err.kind() == std::io::ErrorKind::WouldBlock {
                                        cold.body_cont = BodyContinuation {
                                            status_code,
                                            header_len: header_len as u64,
                                            already_taken,
                                            remaining,
                                            keep_alive: server_keep_alive,
                                            first_byte_raw,
                                            gzip,
                                        };
                                        slot.state = ConnState::Reading {
                                            fd,
                                            req_idx,
                                            in_flight,
                                            total_batch,
                                            start_raw,
                                            sample_phases,
                                            body: ReadBodyState::ContentLength,
                                        };
                                        return ReadStep::StillReading;
                                    }
                                    if err.kind() == std::io::ErrorKind::Interrupted {
                                        continue;
                                    }
                                    // SAFETY: `fd` is owned by this slot.
                                    unsafe {
                                        libc::close(fd);
                                    }
                                    if !warmup_active {
                                        metrics.record_error(
                                            req_id,
                                            classify_io_error(&err, counters),
                                            clock.delta_as_nanos(start_raw, clock.raw()),
                                            if sample_phases || slot.first_req_on_conn {
                                                &cold.phases
                                            } else {
                                                &REUSED_ZERO_PHASES
                                            },
                                        );
                                    }
                                    slot.state = ConnState::Idle;
                                    return ReadStep::ClosedOrFailed;
                                }
                            }
                            if let Some(dec) = gzip
                                && dec.finish().is_err()
                            {
                                // SAFETY: `fd` is owned by this slot.
                                unsafe {
                                    libc::close(fd);
                                }
                                if !warmup_active {
                                    metrics.record_error(
                                        req_id,
                                        TransportErrorKind::ProtocolError,
                                        clock.delta_as_nanos(start_raw, clock.raw()),
                                        if sample_phases || slot.first_req_on_conn {
                                            &cold.phases
                                        } else {
                                            &REUSED_ZERO_PHASES
                                        },
                                    );
                                }
                                slot.state = ConnState::Idle;
                                return ReadStep::ClosedOrFailed;
                            }
                            let end_raw = clock.raw();
                            if let Some(fb) = first_byte_raw {
                                cold.phases.body_read_ns = clock.delta_as_nanos(fb, end_raw);
                            }
                            if !warmup_active {
                                let raw_latency_ns = clock.delta_as_nanos(start_raw, end_raw);
                                metrics.record_success(
                                    status_code,
                                    raw_latency_ns,
                                    None,
                                    None,
                                    if sample_phases || slot.first_req_on_conn {
                                        &cold.phases
                                    } else {
                                        &REUSED_ZERO_PHASES
                                    },
                                    single_req_bytes,
                                    header_len as u64 + already_taken,
                                    elapsed_s,
                                    sample_phases,
                                );
                            }
                            in_flight -= 1;
                            if !reuse {
                                // SAFETY: `fd` is owned by this slot.
                                unsafe {
                                    libc::close(fd);
                                }
                                slot.state = ConnState::Idle;
                                return ReadStep::ClosedOrFailed;
                            }
                            if in_flight == 0 {
                                return ReadStep::BatchCompleteKeepAlive { fd, end_raw };
                            }
                            slot.state = ConnState::Reading {
                                fd,
                                req_idx,
                                in_flight,
                                total_batch,
                                start_raw,
                                sample_phases,
                                body: ReadBodyState::Headers,
                            };
                            return ReadStep::StillReading;
                        }
                    }
                    BodyFraming::Chunked => {
                        if !decompress_body
                            && let Ok(Some((chunk_bytes, end_off))) =
                                try_drain_chunked_in_slice(&slice[header_len..])
                        {
                            if !warmup_active {
                                let raw_latency_ns = clock.delta_as_nanos(start_raw, now_raw);
                                metrics.record_success(
                                    status_code,
                                    raw_latency_ns,
                                    None,
                                    None,
                                    if sample_phases || slot.first_req_on_conn {
                                        &cold.phases
                                    } else {
                                        &REUSED_ZERO_PHASES
                                    },
                                    single_req_bytes,
                                    header_len as u64 + chunk_bytes,
                                    elapsed_s,
                                    sample_phases,
                                );
                            }
                            offset += header_len + end_off;
                            in_flight -= 1;
                            if !reuse {
                                // SAFETY: `fd` is owned by this slot.
                                unsafe {
                                    libc::close(fd);
                                }
                                slot.state = ConnState::Idle;
                                return ReadStep::ClosedOrFailed;
                            }
                            if in_flight == 0 {
                                if offset < n {
                                    slot.spill_append(cold, &shared_buf[offset..n]);
                                }
                                return ReadStep::BatchCompleteKeepAlive {
                                    fd,
                                    end_raw: now_raw,
                                };
                            }
                        } else {
                            slot.spill_append(cold, slice);
                            cold.body_cont.first_byte_raw = first_byte_raw;
                            slot.state = ConnState::Reading {
                                fd,
                                req_idx,
                                in_flight,
                                total_batch,
                                start_raw,
                                sample_phases,
                                body: ReadBodyState::Spilled,
                            };
                            return handle_spilled_read(
                                slot,
                                cold,
                                shared_buf,
                                cfg,
                                clock,
                                counters,
                                warmup_active,
                                elapsed_s,
                                metrics,
                                req_id,
                                false,
                            );
                        }
                    }
                    BodyFraming::UntilEof => {
                        let mut gzip = if decompress_body {
                            let mut dec = Box::new(GzDecoder::new(CountingSink(0)));
                            let avail = &slice[header_len..];
                            if !avail.is_empty() && dec.write_all(avail).is_err() {
                                // SAFETY: `fd` is owned by this slot.
                                unsafe {
                                    libc::close(fd);
                                }
                                if !warmup_active {
                                    metrics.record_error(
                                        req_id,
                                        TransportErrorKind::ProtocolError,
                                        clock.delta_as_nanos(start_raw, clock.raw()),
                                        if sample_phases || slot.first_req_on_conn {
                                            &cold.phases
                                        } else {
                                            &REUSED_ZERO_PHASES
                                        },
                                    );
                                }
                                slot.state = ConnState::Idle;
                                return ReadStep::ClosedOrFailed;
                            }
                            Some(dec)
                        } else {
                            None
                        };
                        let mut already_taken = (slice.len() - header_len) as u64;
                        loop {
                            // SAFETY: `fd` is valid and `shared_buf` is writable.
                            let m = unsafe {
                                libc::read(
                                    fd,
                                    shared_buf.as_mut_ptr().cast::<libc::c_void>(),
                                    shared_buf.len(),
                                )
                            };
                            if m > 0 {
                                let m = m as usize;
                                if let Some(ref mut dec) = gzip
                                    && dec.write_all(&shared_buf[..m]).is_err()
                                {
                                    // SAFETY: `fd` is owned by this slot.
                                    unsafe {
                                        libc::close(fd);
                                    }
                                    if !warmup_active {
                                        metrics.record_error(
                                            req_id,
                                            TransportErrorKind::ProtocolError,
                                            clock.delta_as_nanos(start_raw, clock.raw()),
                                            if sample_phases || slot.first_req_on_conn {
                                                &cold.phases
                                            } else {
                                                &REUSED_ZERO_PHASES
                                            },
                                        );
                                    }
                                    slot.state = ConnState::Idle;
                                    return ReadStep::ClosedOrFailed;
                                }
                                already_taken += m as u64;
                            } else if m == 0 {
                                if let Some(dec) = gzip
                                    && already_taken > 0
                                    && dec.finish().is_err()
                                {
                                    // SAFETY: `fd` is owned by this slot.
                                    unsafe {
                                        libc::close(fd);
                                    }
                                    if !warmup_active {
                                        metrics.record_error(
                                            req_id,
                                            TransportErrorKind::ProtocolError,
                                            clock.delta_as_nanos(start_raw, clock.raw()),
                                            if sample_phases || slot.first_req_on_conn {
                                                &cold.phases
                                            } else {
                                                &REUSED_ZERO_PHASES
                                            },
                                        );
                                    }
                                    slot.state = ConnState::Idle;
                                    return ReadStep::ClosedOrFailed;
                                }
                                let end_raw = clock.raw();
                                if let Some(fb) = first_byte_raw {
                                    cold.phases.body_read_ns = clock.delta_as_nanos(fb, end_raw);
                                }
                                if !warmup_active {
                                    metrics.record_success(
                                        status_code,
                                        clock.delta_as_nanos(start_raw, end_raw),
                                        None,
                                        None,
                                        if sample_phases || slot.first_req_on_conn {
                                            &cold.phases
                                        } else {
                                            &REUSED_ZERO_PHASES
                                        },
                                        single_req_bytes,
                                        header_len as u64 + already_taken,
                                        elapsed_s,
                                        sample_phases,
                                    );
                                }
                                // SAFETY: `fd` is owned by this slot.
                                unsafe {
                                    libc::close(fd);
                                }
                                slot.state = ConnState::Idle;
                                return ReadStep::ClosedOrFailed;
                            } else {
                                let err = std::io::Error::last_os_error();
                                if err.kind() == std::io::ErrorKind::WouldBlock {
                                    cold.body_cont = BodyContinuation {
                                        status_code,
                                        header_len: header_len as u64,
                                        already_taken,
                                        remaining: 0,
                                        keep_alive: server_keep_alive,
                                        first_byte_raw,
                                        gzip,
                                    };
                                    slot.state = ConnState::Reading {
                                        fd,
                                        req_idx,
                                        in_flight,
                                        total_batch,
                                        start_raw,
                                        sample_phases,
                                        body: ReadBodyState::UntilEof,
                                    };
                                    return ReadStep::StillReading;
                                }
                                if err.kind() == std::io::ErrorKind::Interrupted {
                                    continue;
                                }
                                // SAFETY: `fd` is owned by this slot.
                                unsafe {
                                    libc::close(fd);
                                }
                                if !warmup_active {
                                    metrics.record_error(
                                        req_id,
                                        classify_io_error(&err, counters),
                                        clock.delta_as_nanos(start_raw, clock.raw()),
                                        if sample_phases || slot.first_req_on_conn {
                                            &cold.phases
                                        } else {
                                            &REUSED_ZERO_PHASES
                                        },
                                    );
                                }
                                slot.state = ConnState::Idle;
                                return ReadStep::ClosedOrFailed;
                            }
                        }
                    }
                }
            }

            slot.state = ConnState::Reading {
                fd,
                req_idx,
                in_flight,
                total_batch,
                start_raw,
                sample_phases,
                body: ReadBodyState::Headers,
            };
            ReadStep::StillReading
        }
        ReadBodyState::ContentLength => {
            let status_code = cold.body_cont.status_code;
            let header_len = cold.body_cont.header_len;
            let mut already_taken = cold.body_cont.already_taken;
            let mut remaining = cold.body_cont.remaining;
            let keep_alive = cold.body_cont.keep_alive;
            let first_byte_raw = cold.body_cont.first_byte_raw;
            let mut gzip = cold.body_cont.gzip.take();
            while remaining > 0 {
                let max_r = remaining.min(shared_buf.len());
                // SAFETY: `fd` is valid and `max_r <= shared_buf.len()`.
                let m = unsafe {
                    libc::read(fd, shared_buf.as_mut_ptr().cast::<libc::c_void>(), max_r)
                };
                if m > 0 {
                    let m = m as usize;
                    if let Some(ref mut dec) = gzip
                        && dec.write_all(&shared_buf[..m]).is_err()
                    {
                        // SAFETY: `fd` is owned by this slot.
                        unsafe {
                            libc::close(fd);
                        }
                        if !warmup_active {
                            metrics.record_error(
                                req_id,
                                TransportErrorKind::ProtocolError,
                                clock.delta_as_nanos(start_raw, clock.raw()),
                                if sample_phases || slot.first_req_on_conn {
                                    &cold.phases
                                } else {
                                    &REUSED_ZERO_PHASES
                                },
                            );
                        }
                        slot.state = ConnState::Idle;
                        return ReadStep::ClosedOrFailed;
                    }
                    remaining -= m;
                    already_taken += m as u64;
                } else if m == 0 {
                    // SAFETY: `fd` is owned by this slot.
                    unsafe {
                        libc::close(fd);
                    }
                    if !warmup_active {
                        metrics.record_error(
                            req_id,
                            TransportErrorKind::TcpReset,
                            clock.delta_as_nanos(start_raw, clock.raw()),
                            if sample_phases || slot.first_req_on_conn {
                                &cold.phases
                            } else {
                                &REUSED_ZERO_PHASES
                            },
                        );
                    }
                    slot.state = ConnState::Idle;
                    return ReadStep::ClosedOrFailed;
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        cold.body_cont.already_taken = already_taken;
                        cold.body_cont.remaining = remaining;
                        cold.body_cont.gzip = gzip;
                        slot.state = ConnState::Reading {
                            fd,
                            req_idx,
                            in_flight,
                            total_batch,
                            start_raw,
                            sample_phases,
                            body: ReadBodyState::ContentLength,
                        };
                        return ReadStep::StillReading;
                    }
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    // SAFETY: `fd` is owned by this slot.
                    unsafe {
                        libc::close(fd);
                    }
                    if !warmup_active {
                        metrics.record_error(
                            req_id,
                            classify_io_error(&err, counters),
                            clock.delta_as_nanos(start_raw, clock.raw()),
                            if sample_phases || slot.first_req_on_conn {
                                &cold.phases
                            } else {
                                &REUSED_ZERO_PHASES
                            },
                        );
                    }
                    slot.state = ConnState::Idle;
                    return ReadStep::ClosedOrFailed;
                }
            }
            if let Some(dec) = gzip
                && dec.finish().is_err()
            {
                // SAFETY: `fd` is owned by this slot.
                unsafe {
                    libc::close(fd);
                }
                if !warmup_active {
                    metrics.record_error(
                        req_id,
                        TransportErrorKind::ProtocolError,
                        clock.delta_as_nanos(start_raw, clock.raw()),
                        if sample_phases || slot.first_req_on_conn {
                            &cold.phases
                        } else {
                            &REUSED_ZERO_PHASES
                        },
                    );
                }
                slot.state = ConnState::Idle;
                return ReadStep::ClosedOrFailed;
            }
            let end_raw = clock.raw();
            if let Some(fb) = first_byte_raw {
                cold.phases.body_read_ns = clock.delta_as_nanos(fb, end_raw);
            }
            if !warmup_active {
                metrics.record_success(
                    status_code,
                    clock.delta_as_nanos(start_raw, end_raw),
                    None,
                    None,
                    if sample_phases || slot.first_req_on_conn {
                        &cold.phases
                    } else {
                        &REUSED_ZERO_PHASES
                    },
                    single_req_bytes,
                    header_len + already_taken,
                    elapsed_s,
                    sample_phases,
                );
            }
            in_flight -= 1;
            let reuse = cfg.keep_alive && keep_alive;
            if !reuse {
                // SAFETY: `fd` is owned by this slot.
                unsafe {
                    libc::close(fd);
                }
                slot.state = ConnState::Idle;
                return ReadStep::ClosedOrFailed;
            }
            if in_flight == 0 {
                return ReadStep::BatchCompleteKeepAlive { fd, end_raw };
            }
            slot.state = ConnState::Reading {
                fd,
                req_idx,
                in_flight,
                total_batch,
                start_raw,
                sample_phases,
                body: ReadBodyState::Headers,
            };
            ReadStep::StillReading
        }
        ReadBodyState::UntilEof => {
            let status_code = cold.body_cont.status_code;
            let header_len = cold.body_cont.header_len;
            let mut already_taken = cold.body_cont.already_taken;
            let first_byte_raw = cold.body_cont.first_byte_raw;
            let mut gzip = cold.body_cont.gzip.take();
            loop {
                // SAFETY: `fd` is valid and `shared_buf` is writable.
                let m = unsafe {
                    libc::read(
                        fd,
                        shared_buf.as_mut_ptr().cast::<libc::c_void>(),
                        shared_buf.len(),
                    )
                };
                if m > 0 {
                    let m = m as usize;
                    if let Some(ref mut dec) = gzip
                        && dec.write_all(&shared_buf[..m]).is_err()
                    {
                        // SAFETY: `fd` is owned by this slot.
                        unsafe {
                            libc::close(fd);
                        }
                        if !warmup_active {
                            metrics.record_error(
                                req_id,
                                TransportErrorKind::ProtocolError,
                                clock.delta_as_nanos(start_raw, clock.raw()),
                                if sample_phases || slot.first_req_on_conn {
                                    &cold.phases
                                } else {
                                    &REUSED_ZERO_PHASES
                                },
                            );
                        }
                        slot.state = ConnState::Idle;
                        return ReadStep::ClosedOrFailed;
                    }
                    already_taken += m as u64;
                } else if m == 0 {
                    if let Some(dec) = gzip
                        && already_taken > 0
                        && dec.finish().is_err()
                    {
                        // SAFETY: `fd` is owned by this slot.
                        unsafe {
                            libc::close(fd);
                        }
                        if !warmup_active {
                            metrics.record_error(
                                req_id,
                                TransportErrorKind::ProtocolError,
                                clock.delta_as_nanos(start_raw, clock.raw()),
                                if sample_phases || slot.first_req_on_conn {
                                    &cold.phases
                                } else {
                                    &REUSED_ZERO_PHASES
                                },
                            );
                        }
                        slot.state = ConnState::Idle;
                        return ReadStep::ClosedOrFailed;
                    }
                    let end_raw = clock.raw();
                    if let Some(fb) = first_byte_raw {
                        cold.phases.body_read_ns = clock.delta_as_nanos(fb, end_raw);
                    }
                    if !warmup_active {
                        metrics.record_success(
                            status_code,
                            clock.delta_as_nanos(start_raw, end_raw),
                            None,
                            None,
                            if sample_phases || slot.first_req_on_conn {
                                &cold.phases
                            } else {
                                &REUSED_ZERO_PHASES
                            },
                            single_req_bytes,
                            header_len + already_taken,
                            elapsed_s,
                            sample_phases,
                        );
                    }
                    // SAFETY: `fd` is owned by this slot.
                    unsafe {
                        libc::close(fd);
                    }
                    slot.state = ConnState::Idle;
                    return ReadStep::ClosedOrFailed;
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        cold.body_cont.already_taken = already_taken;
                        cold.body_cont.gzip = gzip;
                        slot.state = ConnState::Reading {
                            fd,
                            req_idx,
                            in_flight,
                            total_batch,
                            start_raw,
                            sample_phases,
                            body: ReadBodyState::UntilEof,
                        };
                        return ReadStep::StillReading;
                    }
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    // SAFETY: `fd` is owned by this slot.
                    unsafe {
                        libc::close(fd);
                    }
                    if !warmup_active {
                        metrics.record_error(
                            req_id,
                            classify_io_error(&err, counters),
                            clock.delta_as_nanos(start_raw, clock.raw()),
                            if sample_phases || slot.first_req_on_conn {
                                &cold.phases
                            } else {
                                &REUSED_ZERO_PHASES
                            },
                        );
                    }
                    slot.state = ConnState::Idle;
                    return ReadStep::ClosedOrFailed;
                }
            }
        }
        ReadBodyState::Headers | ReadBodyState::Spilled => {
            if matches!(body, ReadBodyState::Headers) {
                cold.body_cont.first_byte_raw = None;
            }
            slot.state = ConnState::Reading {
                fd,
                req_idx,
                in_flight,
                total_batch,
                start_raw,
                sample_phases,
                body: ReadBodyState::Spilled,
            };
            handle_spilled_read(
                slot,
                cold,
                shared_buf,
                cfg,
                clock,
                counters,
                warmup_active,
                elapsed_s,
                metrics,
                req_id,
                true,
            )
        }
    }
}

/// Cold fallback for responses whose headers or chunked bodies span multiple TCP reads.
#[allow(clippy::too_many_arguments)]
fn handle_spilled_read(
    slot: &mut ConnSlot,
    cold: &mut ColdSlot,
    shared_buf: &mut [u8],
    cfg: &EpollHttp1Config,
    clock: &Clock,
    counters: &WatchdogCounters,
    warmup_active: bool,
    elapsed_s: usize,
    metrics: &mut WorkerMetrics,
    req_id: u64,
    do_read: bool,
) -> ReadStep {
    let state = slot.state;
    let ConnState::Reading {
        fd,
        req_idx,
        mut in_flight,
        total_batch,
        start_raw,
        sample_phases,
        body: ReadBodyState::Spilled,
    } = state
    else {
        slot.state = state;
        return ReadStep::StillReading;
    };

    let single_req_bytes = cfg.wire_reqs[req_idx as usize].len() as u64;
    let mut first_byte_raw = cold.body_cont.first_byte_raw;
    let mut peer_eof = false;

    if do_read {
        // SAFETY: `fd` is valid and `shared_buf` is writable.
        let n_raw = unsafe {
            libc::read(
                fd,
                shared_buf.as_mut_ptr().cast::<libc::c_void>(),
                shared_buf.len(),
            )
        };
        if n_raw < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::Interrupted
            {
                // If pipelined bytes are already buffered in `spill_buf`, fall through and parse them
                // instead of returning `StillReading` (which would deadlock waiting for more EPOLLIN).
                if cold.spill_consumed >= cold.spill_filled {
                    cold.body_cont.first_byte_raw = first_byte_raw;
                    slot.state = ConnState::Reading {
                        fd,
                        req_idx,
                        in_flight,
                        total_batch,
                        start_raw,
                        sample_phases,
                        body: ReadBodyState::Spilled,
                    };
                    return ReadStep::StillReading;
                }
            } else {
                // SAFETY: `fd` is owned by this slot.
                unsafe {
                    libc::close(fd);
                }
                slot.clear_spill(cold);
                if !warmup_active {
                    metrics.record_error(
                        req_id,
                        classify_io_error(&err, counters),
                        clock.delta_as_nanos(start_raw, clock.raw()),
                        if sample_phases || slot.first_req_on_conn {
                            &cold.phases
                        } else {
                            &REUSED_ZERO_PHASES
                        },
                    );
                }
                slot.state = ConnState::Idle;
                return ReadStep::ClosedOrFailed;
            }
        } else if n_raw == 0 {
            if cold.spill_consumed < cold.spill_filled {
                // Drain any already-buffered pipelined responses before closing on EOF.
                peer_eof = true;
            } else {
                // SAFETY: `fd` is owned by this slot.
                unsafe {
                    libc::close(fd);
                }
                slot.clear_spill(cold);
                if !warmup_active {
                    metrics.record_error(
                        req_id,
                        TransportErrorKind::TcpReset,
                        clock.delta_as_nanos(start_raw, clock.raw()),
                        if sample_phases || slot.first_req_on_conn {
                            &cold.phases
                        } else {
                            &REUSED_ZERO_PHASES
                        },
                    );
                }
                slot.state = ConnState::Idle;
                return ReadStep::ClosedOrFailed;
            }
        } else {
            if first_byte_raw.is_none() && sample_phases {
                let now = clock.raw();
                first_byte_raw = Some(now);
                cold.phases.ttfb_ns = clock.delta_as_nanos(cold.phase_ts_raw, now);
            }
            slot.spill_append(cold, &shared_buf[..n_raw as usize]);
        }
    }

    while cold.spill_consumed < cold.spill_filled && in_flight > 0 {
        let slice = &cold.spill_buf[cold.spill_consumed..cold.spill_filled];
        let parsed = match parse_response_headers(slice) {
            Ok(Some(p)) => p,
            Ok(None) => {
                if slice.len() >= MAX_HEADER_BUF_SIZE {
                    // SAFETY: `fd` is owned by this slot.
                    unsafe {
                        libc::close(fd);
                    }
                    slot.clear_spill(cold);
                    if !warmup_active {
                        metrics.record_error(
                            req_id,
                            TransportErrorKind::ProtocolError,
                            clock.delta_as_nanos(start_raw, clock.raw()),
                            if sample_phases || slot.first_req_on_conn {
                                &cold.phases
                            } else {
                                &REUSED_ZERO_PHASES
                            },
                        );
                    }
                    slot.state = ConnState::Idle;
                    return ReadStep::ClosedOrFailed;
                }
                break;
            }
            Err(kind) => {
                // SAFETY: `fd` is owned by this slot.
                unsafe {
                    libc::close(fd);
                }
                slot.clear_spill(cold);
                if !warmup_active {
                    metrics.record_error(
                        req_id,
                        kind,
                        clock.delta_as_nanos(start_raw, clock.raw()),
                        if sample_phases || slot.first_req_on_conn {
                            &cold.phases
                        } else {
                            &REUSED_ZERO_PHASES
                        },
                    );
                }
                slot.state = ConnState::Idle;
                return ReadStep::ClosedOrFailed;
            }
        };

        let (status_code, header_len, framing, server_keep_alive, is_gzip) = parsed;
        let decompress_body = cfg.decompress && is_gzip;
        let reuse = cfg.keep_alive && server_keep_alive;

        match framing {
            BodyFraming::ContentLength(len) => {
                let avail = slice.len() - header_len;
                if avail >= len {
                    if decompress_body && len > 0 {
                        if let Err(kind) =
                            decompress_gzip_slice(&slice[header_len..header_len + len])
                        {
                            // SAFETY: `fd` is owned by this slot.
                            unsafe {
                                libc::close(fd);
                            }
                            slot.clear_spill(cold);
                            if !warmup_active {
                                metrics.record_error(
                                    req_id,
                                    kind,
                                    clock.delta_as_nanos(start_raw, clock.raw()),
                                    if sample_phases || slot.first_req_on_conn {
                                        &cold.phases
                                    } else {
                                        &REUSED_ZERO_PHASES
                                    },
                                );
                            }
                            slot.state = ConnState::Idle;
                            return ReadStep::ClosedOrFailed;
                        }
                    }
                    let end_raw = clock.raw();
                    if let Some(fb) = first_byte_raw {
                        cold.phases.body_read_ns = clock.delta_as_nanos(fb, end_raw);
                    }
                    if !warmup_active {
                        metrics.record_success(
                            status_code,
                            clock.delta_as_nanos(start_raw, end_raw),
                            None,
                            None,
                            if sample_phases || slot.first_req_on_conn {
                                &cold.phases
                            } else {
                                &REUSED_ZERO_PHASES
                            },
                            single_req_bytes,
                            header_len as u64 + len as u64,
                            elapsed_s,
                            sample_phases,
                        );
                    }
                    cold.spill_consumed += header_len + len;
                    if cold.spill_consumed == cold.spill_filled {
                        slot.clear_spill(cold);
                    }
                    in_flight -= 1;
                    if !reuse || (peer_eof && in_flight == 0) {
                        // SAFETY: `fd` is owned by this slot.
                        unsafe {
                            libc::close(fd);
                        }
                        slot.clear_spill(cold);
                        slot.state = ConnState::Idle;
                        return ReadStep::ClosedOrFailed;
                    }
                    if in_flight == 0 {
                        return ReadStep::BatchCompleteKeepAlive { fd, end_raw };
                    }
                } else if peer_eof {
                    // Peer closed before sending the declared Content-Length bytes.
                    // SAFETY: `fd` is owned by this slot.
                    unsafe {
                        libc::close(fd);
                    }
                    slot.clear_spill(cold);
                    if !warmup_active {
                        metrics.record_error(
                            req_id,
                            TransportErrorKind::TcpReset,
                            clock.delta_as_nanos(start_raw, clock.raw()),
                            if sample_phases || slot.first_req_on_conn {
                                &cold.phases
                            } else {
                                &REUSED_ZERO_PHASES
                            },
                        );
                    }
                    slot.state = ConnState::Idle;
                    return ReadStep::ClosedOrFailed;
                } else {
                    let gzip = if decompress_body && len > 0 {
                        let mut dec = Box::new(GzDecoder::new(CountingSink(0)));
                        if avail > 0 && dec.write_all(&slice[header_len..]).is_err() {
                            // SAFETY: `fd` is owned by this slot.
                            unsafe {
                                libc::close(fd);
                            }
                            slot.clear_spill(cold);
                            if !warmup_active {
                                metrics.record_error(
                                    req_id,
                                    TransportErrorKind::ProtocolError,
                                    clock.delta_as_nanos(start_raw, clock.raw()),
                                    if sample_phases || slot.first_req_on_conn {
                                        &cold.phases
                                    } else {
                                        &REUSED_ZERO_PHASES
                                    },
                                );
                            }
                            slot.state = ConnState::Idle;
                            return ReadStep::ClosedOrFailed;
                        }
                        Some(dec)
                    } else {
                        None
                    };
                    slot.clear_spill(cold);
                    cold.body_cont = BodyContinuation {
                        status_code,
                        header_len: header_len as u64,
                        already_taken: avail as u64,
                        remaining: len - avail,
                        keep_alive: server_keep_alive,
                        first_byte_raw,
                        gzip,
                    };
                    slot.state = ConnState::Reading {
                        fd,
                        req_idx,
                        in_flight,
                        total_batch,
                        start_raw,
                        sample_phases,
                        body: ReadBodyState::ContentLength,
                    };
                    return ReadStep::StillReading;
                }
            }
            BodyFraming::Chunked => {
                let body_slice = &slice[header_len..];
                let chunk_res = if decompress_body {
                    try_drain_chunked_gzip_in_slice(body_slice)
                } else {
                    try_drain_chunked_in_slice(body_slice)
                };
                match chunk_res {
                    Ok(Some((chunk_bytes, end_off))) => {
                        let end_raw = clock.raw();
                        if let Some(fb) = first_byte_raw {
                            cold.phases.body_read_ns = clock.delta_as_nanos(fb, end_raw);
                        }
                        if !warmup_active {
                            metrics.record_success(
                                status_code,
                                clock.delta_as_nanos(start_raw, end_raw),
                                None,
                                None,
                                if sample_phases || slot.first_req_on_conn {
                                    &cold.phases
                                } else {
                                    &REUSED_ZERO_PHASES
                                },
                                single_req_bytes,
                                header_len as u64 + chunk_bytes,
                                elapsed_s,
                                sample_phases,
                            );
                        }
                        cold.spill_consumed += header_len + end_off;
                        if cold.spill_consumed == cold.spill_filled {
                            slot.clear_spill(cold);
                        }
                        in_flight -= 1;
                        if !reuse || (peer_eof && in_flight == 0) {
                            // SAFETY: `fd` is owned by this slot.
                            unsafe {
                                libc::close(fd);
                            }
                            slot.clear_spill(cold);
                            slot.state = ConnState::Idle;
                            return ReadStep::ClosedOrFailed;
                        }
                        if in_flight == 0 {
                            return ReadStep::BatchCompleteKeepAlive { fd, end_raw };
                        }
                    }
                    Ok(None) => {
                        break;
                    }
                    Err(kind) => {
                        // SAFETY: `fd` is owned by this slot.
                        unsafe {
                            libc::close(fd);
                        }
                        slot.clear_spill(cold);
                        if !warmup_active {
                            metrics.record_error(
                                req_id,
                                kind,
                                clock.delta_as_nanos(start_raw, clock.raw()),
                                if sample_phases || slot.first_req_on_conn {
                                    &cold.phases
                                } else {
                                    &REUSED_ZERO_PHASES
                                },
                            );
                        }
                        slot.state = ConnState::Idle;
                        return ReadStep::ClosedOrFailed;
                    }
                }
            }
            BodyFraming::UntilEof => {
                if peer_eof {
                    let avail = &slice[header_len..];
                    if decompress_body
                        && !avail.is_empty()
                        && let Err(kind) = decompress_gzip_slice(avail)
                    {
                        // SAFETY: `fd` is owned by this slot.
                        unsafe {
                            libc::close(fd);
                        }
                        slot.clear_spill(cold);
                        if !warmup_active {
                            metrics.record_error(
                                req_id,
                                kind,
                                clock.delta_as_nanos(start_raw, clock.raw()),
                                if sample_phases || slot.first_req_on_conn {
                                    &cold.phases
                                } else {
                                    &REUSED_ZERO_PHASES
                                },
                            );
                        }
                        slot.state = ConnState::Idle;
                        return ReadStep::ClosedOrFailed;
                    }
                    let end_raw = clock.raw();
                    if let Some(fb) = first_byte_raw {
                        cold.phases.body_read_ns = clock.delta_as_nanos(fb, end_raw);
                    }
                    if !warmup_active {
                        metrics.record_success(
                            status_code,
                            clock.delta_as_nanos(start_raw, end_raw),
                            None,
                            None,
                            if sample_phases || slot.first_req_on_conn {
                                &cold.phases
                            } else {
                                &REUSED_ZERO_PHASES
                            },
                            single_req_bytes,
                            slice.len() as u64,
                            elapsed_s,
                            sample_phases,
                        );
                    }
                    // SAFETY: `fd` is owned by this slot.
                    unsafe {
                        libc::close(fd);
                    }
                    slot.clear_spill(cold);
                    slot.state = ConnState::Idle;
                    return ReadStep::ClosedOrFailed;
                }
                let gzip = if decompress_body {
                    let mut dec = Box::new(GzDecoder::new(CountingSink(0)));
                    let avail = &slice[header_len..];
                    if !avail.is_empty() && dec.write_all(avail).is_err() {
                        // SAFETY: `fd` is owned by this slot.
                        unsafe {
                            libc::close(fd);
                        }
                        slot.clear_spill(cold);
                        if !warmup_active {
                            metrics.record_error(
                                req_id,
                                TransportErrorKind::ProtocolError,
                                clock.delta_as_nanos(start_raw, clock.raw()),
                                if sample_phases || slot.first_req_on_conn {
                                    &cold.phases
                                } else {
                                    &REUSED_ZERO_PHASES
                                },
                            );
                        }
                        slot.state = ConnState::Idle;
                        return ReadStep::ClosedOrFailed;
                    }
                    Some(dec)
                } else {
                    None
                };
                let already_taken = (slice.len() - header_len) as u64;
                slot.clear_spill(cold);
                cold.body_cont = BodyContinuation {
                    status_code,
                    header_len: header_len as u64,
                    already_taken,
                    remaining: 0,
                    keep_alive: server_keep_alive,
                    first_byte_raw,
                    gzip,
                };
                slot.state = ConnState::Reading {
                    fd,
                    req_idx,
                    in_flight,
                    total_batch,
                    start_raw,
                    sample_phases,
                    body: ReadBodyState::UntilEof,
                };
                return ReadStep::StillReading;
            }
        }
    }

    if peer_eof {
        // Peer closed before all in-flight pipelined responses completed.
        // SAFETY: `fd` is owned by this slot.
        unsafe {
            libc::close(fd);
        }
        slot.clear_spill(cold);
        if !warmup_active {
            metrics.record_error(
                req_id,
                TransportErrorKind::TcpReset,
                clock.delta_as_nanos(start_raw, clock.raw()),
                if sample_phases || slot.first_req_on_conn {
                    &cold.phases
                } else {
                    &REUSED_ZERO_PHASES
                },
            );
        }
        slot.state = ConnState::Idle;
        return ReadStep::ClosedOrFailed;
    }

    cold.body_cont.first_byte_raw = first_byte_raw;
    slot.state = ConnState::Reading {
        fd,
        req_idx,
        in_flight,
        total_batch,
        start_raw,
        sample_phases,
        body: ReadBodyState::Spilled,
    };
    ReadStep::StillReading
}

/// Validates and decompresses a complete chunked + gzipped body in `buf`.
fn try_drain_chunked_gzip_in_slice(buf: &[u8]) -> Result<Option<(u64, usize)>, TransportErrorKind> {
    let Some((wire_bytes, end_off)) = try_drain_chunked_in_slice(buf)? else {
        return Ok(None);
    };
    let mut dec = GzDecoder::new(CountingSink(0));
    let mut pos = 0usize;
    let mut saw_payload = false;
    while pos < end_off {
        let Some(rel_end) = find_crlf(&buf[pos..end_off]) else {
            return Err(TransportErrorKind::ProtocolError);
        };
        let line_end = pos + rel_end;
        let chunk_size =
            parse_hex_chunk_size(&buf[pos..line_end]).ok_or(TransportErrorKind::ProtocolError)?;
        pos = line_end + 2;
        if chunk_size == 0 {
            if buf[pos..].starts_with(b"\r\n") {
                break;
            }
            if find_double_crlf(&buf[pos..]).is_some() {
                break;
            }
            return Err(TransportErrorKind::ProtocolError);
        }
        if pos + chunk_size + 2 > end_off {
            return Err(TransportErrorKind::ProtocolError);
        }
        saw_payload = true;
        dec.write_all(&buf[pos..pos + chunk_size])
            .map_err(|_| TransportErrorKind::ProtocolError)?;
        pos += chunk_size + 2;
    }
    if saw_payload {
        dec.finish()
            .map_err(|_| TransportErrorKind::ProtocolError)?;
    }
    Ok(Some((wire_bytes, end_off)))
}
