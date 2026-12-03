#![forbid(unsafe_code)]

pub mod aggregator;
pub mod compare;
pub mod worker;

pub use aggregator::{
    MetricsAggregator, decode_histogram_v2_b64, encode_histogram_v2_b64, evaluate_verdict,
    summarize_histogram,
};
pub use compare::{
    Classification, CompareMetricKind, CompareOptions, ComparisonReport,
    DEFAULT_BOOTSTRAP_RESAMPLES, DEFAULT_BOOTSTRAP_SEED, MetricComparison, OutlierSummary,
    compare_reports, extract_stratified_samples_ms, mann_whitney_u_p_value, welch_t_from_summary,
};
pub use worker::{
    DEFAULT_INSPECTOR_CAPACITY, HIST_MAX_NS, HIST_MIN_NS, HIST_SIGFIGS, SampledRequest,
    SnapshotConsumer, SnapshotProducer, WorkerMetrics, WorkerSnapshot, new_latency_histogram,
    snapshot_channel,
};
