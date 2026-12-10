use celer_core::{PhaseTimings, TransportErrorKind};
use hdrhistogram::Histogram;
use std::collections::{BTreeMap, VecDeque};

/// 1 nanosecond minimum bound.
pub const HIST_MIN_NS: u64 = 1;
/// 1 hour maximum bound in nanoseconds.
pub const HIST_MAX_NS: u64 = 3_600_000_000_000;
/// 3 significant digits (0.1% precision across the entire dynamic range).
pub const HIST_SIGFIGS: u8 = 3;
/// Default bounded inspector ring buffer capacity per worker.
pub const DEFAULT_INSPECTOR_CAPACITY: usize = 256;

/// 2 significant digits (1% precision, ~10x smaller memory footprint) for diagnostic phase histograms.
pub const PHASE_HIST_SIGFIGS: u8 = 2;

/// Initial latency histogram upper bound (10 ms, auto-resizes seamlessly up to 1 hour).
/// Starts at ~18 KiB instead of ~220 KiB for faster cold start and tighter L1/L2 cache residency.
const HIST_INIT_MAX_NS: u64 = 10_000_000;
/// Initial phase histogram upper bound (1 ms, auto-resizes seamlessly).
const PHASE_HIST_INIT_MAX_NS: u64 = 1_000_000;

/// Creates a standard Celer nanosecond histogram with auto-resize enabled.
pub fn new_latency_histogram() -> Histogram<u64> {
    let mut h = Histogram::<u64>::new_with_bounds(HIST_MIN_NS, HIST_INIT_MAX_NS, HIST_SIGFIGS)
        .expect("valid constant HdrHistogram bounds");
    h.auto(true);
    h
}

/// Creates a compact L2-cache-friendly nanosecond histogram for per-phase diagnostic timings.
pub fn new_phase_histogram() -> Histogram<u64> {
    let mut h =
        Histogram::<u64>::new_with_bounds(HIST_MIN_NS, PHASE_HIST_INIT_MAX_NS, PHASE_HIST_SIGFIGS)
            .expect("valid constant phase HdrHistogram bounds");
    h.auto(true);
    h
}

/// Compact snapshot published periodically (100ms–250ms) over a wait-free SPSC ring (`rtrb`).
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkerSnapshot {
    pub worker_id: usize,
    pub elapsed_ns: u64,
    pub delta_completed: u64,
    pub delta_errors: u64,
    pub p50_ns: u64,
    pub p95_ns: u64,
    pub p99_ns: u64,
    pub active_connections: usize,
}

/// Bounded record of a slow or failed request retained for post-run inspection.
#[derive(Debug, Clone)]
pub struct SampledRequest {
    pub request_id: u64,
    pub status_code: Option<u16>,
    pub latency_ns: u64,
    pub error: Option<TransportErrorKind>,
    pub phases: PhaseTimings,
}

/// Wait-free SPSC channel pair for publishing `WorkerSnapshot`s off the hot path.
pub type SnapshotProducer = rtrb::Producer<WorkerSnapshot>;
pub type SnapshotConsumer = rtrb::Consumer<WorkerSnapshot>;

pub fn snapshot_channel(capacity: usize) -> (SnapshotProducer, SnapshotConsumer) {
    rtrb::RingBuffer::new(capacity)
}

fn error_kind_index(kind: TransportErrorKind) -> usize {
    match kind {
        TransportErrorKind::DnsError => 0,
        TransportErrorKind::TcpRefused => 1,
        TransportErrorKind::TcpReset => 2,
        TransportErrorKind::TlsError => 3,
        TransportErrorKind::Timeout => 4,
        TransportErrorKind::ProtocolError => 5,
        TransportErrorKind::LocalResourceError => 6,
        TransportErrorKind::CancelledOnDrain => 7,
    }
}

pub(crate) const ALL_ERROR_KINDS: [TransportErrorKind; 8] = [
    TransportErrorKind::DnsError,
    TransportErrorKind::TcpRefused,
    TransportErrorKind::TcpReset,
    TransportErrorKind::TlsError,
    TransportErrorKind::Timeout,
    TransportErrorKind::ProtocolError,
    TransportErrorKind::LocalResourceError,
    TransportErrorKind::CancelledOnDrain,
];

/// Cache-line-padded, strictly thread-local per-worker metrics recorder.
///
/// Zero atomic RMWs and zero heap allocations occur in steady-state recording.
#[repr(align(64))]
pub struct WorkerMetrics {
    pub worker_id: usize,
    pub attempted: u64,
    pub completed: u64,
    pub succeeded: u64,
    pub failed: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub connections_created: u64,
    pub connections_reused: u64,
    pub assertion_failures: u64,
    pub scenario_aborts: u64,
    pub delayed_pacing_ticks: u64,
    pub write_would_block: u64,
    pub write_attempts: u64,
    pub fd_exhaustion_events: u64,
    pub port_exhaustion_events: u64,

    /// Pre-allocated per-second completed request counts (indexed by elapsed second).
    /// Placed beside hot counters so steady-state recording stays on the first 2–3 cache lines.
    pub rps_series: Vec<u64>,

    /// Service latency (`completed_at - sent_at`) in nanoseconds.
    pub latency_raw: Histogram<u64>,
    /// Coordinated Omission corrected latency (`completed_at - scheduled_at`) in open-loop mode.
    pub latency_co: Option<Histogram<u64>>,

    /// Per-phase nanosecond histograms.
    pub phase_dns: Histogram<u64>,
    pub phase_tcp: Histogram<u64>,
    pub phase_tls: Histogram<u64>,
    pub phase_write: Histogram<u64>,
    pub phase_ttfb: Histogram<u64>,
    pub phase_body: Histogram<u64>,

    /// Fast fixed-size HTTP status code counters (0..600) avoiding hot-path HashMap allocations.
    pub status_counts: [u64; 600],
    pub other_status_counts: BTreeMap<u16, u64>,
    pub error_counts: [u64; 8],

    /// Bounded ring buffer of recent failed/slow requests.
    pub recent_failures: VecDeque<SampledRequest>,
    pub inspector_capacity: usize,

    /// Last snapshot watermark for computing deltas.
    last_snap_completed: u64,
    last_snap_errors: u64,
}

impl WorkerMetrics {
    /// Creates a new thread-local `WorkerMetrics` with pre-allocated histograms and time-series capacity.
    pub fn new(worker_id: usize, enable_co: bool, expected_duration_secs: usize) -> Self {
        let series_cap = expected_duration_secs.saturating_add(16).max(64);
        let rps_series = vec![0; series_cap];

        Self {
            worker_id,
            attempted: 0,
            completed: 0,
            succeeded: 0,
            failed: 0,
            bytes_sent: 0,
            bytes_received: 0,
            connections_created: 0,
            connections_reused: 0,
            assertion_failures: 0,
            scenario_aborts: 0,
            delayed_pacing_ticks: 0,
            write_would_block: 0,
            write_attempts: 0,
            fd_exhaustion_events: 0,
            port_exhaustion_events: 0,
            latency_raw: new_latency_histogram(),
            latency_co: if enable_co {
                Some(new_latency_histogram())
            } else {
                None
            },
            phase_dns: new_phase_histogram(),
            phase_tcp: new_phase_histogram(),
            phase_tls: new_phase_histogram(),
            phase_write: new_phase_histogram(),
            phase_ttfb: new_phase_histogram(),
            phase_body: new_phase_histogram(),
            status_counts: [0; 600],
            other_status_counts: BTreeMap::new(),
            error_counts: [0; 8],
            rps_series,
            recent_failures: VecDeque::new(),
            inspector_capacity: DEFAULT_INSPECTOR_CAPACITY,
            last_snap_completed: 0,
            last_snap_errors: 0,
        }
    }

    /// Resets all counters and histograms at the exact warmup boundary without freeing allocations.
    pub fn reset(&mut self) {
        self.attempted = 0;
        self.completed = 0;
        self.succeeded = 0;
        self.failed = 0;
        self.bytes_sent = 0;
        self.bytes_received = 0;
        self.connections_created = 0;
        self.connections_reused = 0;
        self.assertion_failures = 0;
        self.scenario_aborts = 0;
        self.delayed_pacing_ticks = 0;
        self.write_would_block = 0;
        self.write_attempts = 0;
        self.fd_exhaustion_events = 0;
        self.port_exhaustion_events = 0;
        self.latency_raw.reset();
        if let Some(co) = &mut self.latency_co {
            co.reset();
        }
        self.phase_dns.reset();
        self.phase_tcp.reset();
        self.phase_tls.reset();
        self.phase_write.reset();
        self.phase_ttfb.reset();
        self.phase_body.reset();
        self.status_counts.fill(0);
        self.other_status_counts.clear();
        self.error_counts.fill(0);
        self.rps_series.fill(0);
        self.recent_failures.clear();
        self.last_snap_completed = 0;
        self.last_snap_errors = 0;
    }

    /// Hot-path zero-allocation recording of a completed HTTP response.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn record_success(
        &mut self,
        status_code: u16,
        raw_latency_ns: u64,
        co_latency_ns: Option<u64>,
        expected_interval_ns: Option<u64>,
        phases: &PhaseTimings,
        bytes_sent: u64,
        bytes_received: u64,
        elapsed_secs: usize,
        record_phases: bool,
    ) {
        self.attempted += 1;
        self.completed += 1;
        if (200..400).contains(&status_code) {
            self.succeeded += 1;
        } else {
            self.failed += 1;
        }
        self.bytes_sent += bytes_sent;
        self.bytes_received += bytes_received;

        if phases.connection_reused {
            self.connections_reused += 1;
        } else {
            self.connections_created += 1;
        }

        if (status_code as usize) < self.status_counts.len() {
            self.status_counts[status_code as usize] += 1;
        } else {
            *self.other_status_counts.entry(status_code).or_insert(0) += 1;
        }

        let clamped_raw = raw_latency_ns.max(HIST_MIN_NS);
        let _ = self.latency_raw.record(clamped_raw);

        if let Some(co_hist) = &mut self.latency_co {
            let co_val = co_latency_ns.unwrap_or(clamped_raw).max(HIST_MIN_NS);
            if let Some(interval_ns) = expected_interval_ns {
                if interval_ns > 0 {
                    let _ = co_hist.record_correct(co_val, interval_ns);
                } else {
                    let _ = co_hist.record(co_val);
                }
            } else {
                let _ = co_hist.record(co_val);
            }
        }

        if record_phases
            && (phases.dns_ns
                | phases.tcp_connect_ns
                | phases.tls_handshake_ns
                | phases.req_write_ns
                | phases.ttfb_ns
                | phases.body_read_ns)
                != 0
        {
            if phases.dns_ns > 0 {
                let _ = self.phase_dns.record(phases.dns_ns);
            }
            if phases.tcp_connect_ns > 0 {
                let _ = self.phase_tcp.record(phases.tcp_connect_ns);
            }
            if phases.tls_handshake_ns > 0 {
                let _ = self.phase_tls.record(phases.tls_handshake_ns);
            }
            if phases.req_write_ns > 0 {
                let _ = self.phase_write.record(phases.req_write_ns);
            }
            if phases.ttfb_ns > 0 {
                let _ = self.phase_ttfb.record(phases.ttfb_ns);
            }
            if phases.body_read_ns > 0 {
                let _ = self.phase_body.record(phases.body_read_ns);
            }
        }

        const MAX_RPS_SERIES_SECS: usize = 86_400;
        if elapsed_secs < self.rps_series.len() {
            self.rps_series[elapsed_secs] += 1;
        } else if elapsed_secs < MAX_RPS_SERIES_SECS {
            let new_len = (elapsed_secs + 1)
                .next_power_of_two()
                .min(MAX_RPS_SERIES_SECS);
            self.rps_series.resize(new_len, 0);
            self.rps_series[elapsed_secs] += 1;
        }
    }

    /// Records a transport error. `CancelledOnDrain` is excluded from latency histograms.
    #[inline]
    pub fn record_error(
        &mut self,
        request_id: u64,
        kind: TransportErrorKind,
        raw_latency_ns: u64,
        phases: &PhaseTimings,
    ) {
        self.attempted += 1;
        self.failed += 1;
        self.error_counts[error_kind_index(kind)] += 1;

        if kind != TransportErrorKind::CancelledOnDrain {
            self.completed += 1;
            let clamped = raw_latency_ns.max(HIST_MIN_NS);
            let _ = self.latency_raw.record(clamped);
            if let Some(co_hist) = &mut self.latency_co {
                let _ = co_hist.record(clamped);
            }
        }

        if self.inspector_capacity > 0 {
            if self.recent_failures.len() >= self.inspector_capacity {
                self.recent_failures.pop_front();
            }
            self.recent_failures.push_back(SampledRequest {
                request_id,
                status_code: None,
                latency_ns: raw_latency_ns,
                error: Some(kind),
                phases: *phases,
            });
        }
    }

    /// Publishes a non-blocking snapshot to the SPSC ring (dropping if consumer lags).
    pub fn publish_snapshot(
        &mut self,
        producer: &mut SnapshotProducer,
        elapsed_ns: u64,
        active_connections: usize,
    ) {
        let delta_completed = self.completed.saturating_sub(self.last_snap_completed);
        let delta_errors = self.failed.saturating_sub(self.last_snap_errors);
        self.last_snap_completed = self.completed;
        self.last_snap_errors = self.failed;

        let (p50_ns, p95_ns, p99_ns) = snapshot_quantiles(&self.latency_raw);
        let snap = WorkerSnapshot {
            worker_id: self.worker_id,
            elapsed_ns,
            delta_completed,
            delta_errors,
            p50_ns,
            p95_ns,
            p99_ns,
            active_connections,
        };
        let _ = producer.push(snap);
    }
}

/// Extracts `(p50, p95, p99)` in a single `iter_recorded()` pass instead of 3 separate scans.
fn snapshot_quantiles(hist: &Histogram<u64>) -> (u64, u64, u64) {
    let total = hist.len();
    if total == 0 {
        return (0, 0, 0);
    }
    let t50 = ((0.50 * total as f64).ceil() as u64).max(1);
    let t95 = ((0.95 * total as f64).ceil() as u64).max(1);
    let t99 = ((0.99 * total as f64).ceil() as u64).max(1);
    let mut p50 = 0u64;
    let mut p95 = 0u64;
    let mut p99 = 0u64;
    let mut cum = 0u64;
    for v in hist.iter_recorded() {
        cum += v.count_at_value();
        let val = v.value_iterated_to();
        if p50 == 0 && cum >= t50 {
            p50 = val;
        }
        if p95 == 0 && cum >= t95 {
            p95 = val;
        }
        if cum >= t99 {
            p99 = val;
            break;
        }
    }
    (p50, p95, p99)
}
