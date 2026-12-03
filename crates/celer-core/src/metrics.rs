use crate::config::{EngineMode, LoadModel, WorkerModel};
use crate::error::TransportErrorKind;
use crate::guardrails::Verdict;
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema version for JSON reports (`schema_version: 1`).
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Per-request nanosecond phase timings captured via `quanta::Clock` and `TimedIo`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema)]
pub struct PhaseTimings {
    pub dns_ns: u64,
    pub tcp_connect_ns: u64,
    pub tls_handshake_ns: u64,
    pub req_write_ns: u64,
    pub ttfb_ns: u64,
    pub body_read_ns: u64,
    pub connection_reused: bool,
}

/// Individual request execution record.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RequestSample {
    pub request_id: u64,
    pub step_name: Option<String>,
    pub scheduled_at_ns: u64,
    pub sent_at_ns: u64,
    pub completed_at_ns: u64,
    pub phases: PhaseTimings,
    pub status_code: Option<u16>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub error: Option<TransportErrorKind>,
    pub assertions_passed: bool,
    pub failed_assertions: Vec<String>,
}

/// Sanitized slow or failed request record stored in reports for TUI inspection & `curl` export.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SampledRequestRecord {
    pub request_id: u64,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub status_code: Option<u16>,
    pub latency_ms: f64,
    pub error: Option<TransportErrorKind>,
    pub phases: PhaseTimings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_preview: Option<String>,
}

/// Live snapshot streamed off the hot path via SPSC rings for TUI/Web UI/exporters.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct LiveSnapshot {
    pub elapsed_secs: f64,
    pub total_requests: u64,
    pub interval_rps: f64,
    pub error_count: u64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub active_connections: usize,
    pub generator_saturated: bool,
    #[serde(default)]
    pub co_p50_ms: Option<f64>,
    #[serde(default)]
    pub co_p95_ms: Option<f64>,
    #[serde(default)]
    pub co_p99_ms: Option<f64>,
    #[serde(default)]
    pub status_2xx: u64,
    #[serde(default)]
    pub status_3xx: u64,
    #[serde(default)]
    pub status_4xx: u64,
    #[serde(default)]
    pub status_5xx: u64,
    #[serde(default)]
    pub phase_dns_ms: f64,
    #[serde(default)]
    pub phase_tcp_ms: f64,
    #[serde(default)]
    pub phase_tls_ms: f64,
    #[serde(default)]
    pub phase_write_ms: f64,
    #[serde(default)]
    pub phase_ttfb_ms: f64,
    #[serde(default)]
    pub phase_body_ms: f64,
    #[serde(default)]
    pub latency_buckets: Vec<LatencyBucket>,
}

/// Timestamped user or automated annotation dropped onto the run timeline.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RunBookmark {
    pub elapsed_secs: f64,
    pub label: String,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LatencyBucket {
    pub lower_ms: f64,
    pub upper_ms: f64,
    pub count: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct LatencySummary {
    pub count: u64,
    pub min_ms: f64,
    pub mean_ms: f64,
    pub stddev_ms: f64,
    pub max_ms: f64,
    pub p50_ms: f64,
    pub p75_ms: f64,
    pub p90_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub p99_9_ms: f64,
    pub p99_99_ms: f64,
    pub p99_999_ms: f64,
    pub buckets: Vec<LatencyBucket>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct LatencyReport {
    pub raw: LatencySummary,
    pub co_corrected: Option<LatencySummary>,
    /// Lossless HdrHistogram V2 serialized blob encoded in base64 for `celer compare` and cluster merges.
    pub histogram_v2_b64: Option<String>,
    pub co_histogram_v2_b64: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct PhaseStat {
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct PhaseSummary {
    pub dns: PhaseStat,
    pub tcp_connect: PhaseStat,
    pub tls_handshake: PhaseStat,
    pub req_write: PhaseStat,
    pub ttfb: PhaseStat,
    pub body_read: PhaseStat,
    pub connections_created: u64,
    pub connections_reused: u64,
    pub connection_reuse_ratio: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ThroughputSummary {
    pub duration_secs: f64,
    pub total_attempted: u64,
    pub total_completed: u64,
    pub total_succeeded: u64,
    pub total_failed: u64,
    pub error_rate: f64,
    pub rps_mean: f64,
    pub rps_peak_1s: f64,
    pub rps_series: Vec<u64>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub tx_mb_per_sec: f64,
    pub rx_mb_per_sec: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ClientTelemetry {
    pub cpu_mean_pct: f64,
    pub cpu_peak_pct: f64,
    pub peak_rss_bytes: u64,
    pub scheduler_lag_p99_ms: f64,
    pub fd_exhaustion_events: u64,
    pub port_exhaustion_events: u64,
    pub write_backpressure_ratio: f64,
    pub delayed_pacing_ticks: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RunMetadata {
    pub celer_version: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub target: String,
    pub method: String,
    pub protocol: String,
    pub engine_used: EngineMode,
    pub worker_model: WorkerModel,
    pub workers: usize,
    pub load_model: LoadModel,
    pub interrupted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RunReport {
    pub schema_version: u32,
    pub metadata: RunMetadata,
    pub throughput: ThroughputSummary,
    pub latency: LatencyReport,
    pub phases: PhaseSummary,
    pub status_codes: BTreeMap<u16, u64>,
    pub errors: BTreeMap<TransportErrorKind, u64>,
    pub assertion_failures: u64,
    pub scenario_aborts: u64,
    pub bookmarks: Vec<RunBookmark>,
    pub client_telemetry: ClientTelemetry,
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sampled_requests: Vec<SampledRequestRecord>,
}
