#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod guardrails;
pub mod metrics;
pub mod paths;
pub mod scenario;
pub mod traits;

pub use config::{
    ArrivalDistribution, CelerTomlConfig, ConnectToOverride, DnsCacheMode, DnsConfig, EngineMode,
    IpPreference, LoadModel, LoadStage, ProtocolConfig, RunConfig, StageInterpolation, StageUnit,
    ThinkTime, TlsConfig, TlsVersion, WorkerModel, parse_connect_to, parse_stages,
};
pub use error::{
    CelerError, EXIT_GATE_FAILED, EXIT_INTERRUPTED, EXIT_OK, EXIT_RUNTIME_ERROR,
    EXIT_USAGE_OR_GUARDRAIL, TransportErrorKind,
};
pub use guardrails::{
    Guardrails, ThresholdEvaluation, ThresholdMetric, ThresholdOp, ThresholdRule, Verdict,
    pattern_matches_host, redact_header_value, redact_url,
};
pub use metrics::{
    ClientTelemetry, LatencyBucket, LatencyReport, LatencySummary, LiveSnapshot, PhaseStat,
    PhaseSummary, PhaseTimings, REPORT_SCHEMA_VERSION, RequestSample, RunBookmark, RunMetadata,
    RunReport, SampledRequestRecord, ThroughputSummary,
};
pub use paths::{CELER_HOME_ENV, CelerPaths};
pub use scenario::{
    AssertionRule, CaptureRule, CompiledRequest, DataFeeder, GeneratorKind, ReplayPlan,
    ScenarioPlan, ScenarioSource, ScenarioStep, TemplateSegment, WeightedScenario,
    build_http1_wire_request,
};
pub use traits::{LiveControl, LoadEngine, MetricsSink, NoopMetricsSink, Reporter, ScenarioLoader};
