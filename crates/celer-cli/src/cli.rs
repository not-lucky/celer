use base64::Engine as _;
use bytes::Bytes;
use celer_core::{
    ArrivalDistribution, CelerError, CelerTomlConfig, DnsCacheMode, DnsConfig, EngineMode,
    Guardrails, IpPreference, LoadModel, RunConfig, ScenarioPlan, StageUnit, ThinkTime,
    ThresholdRule, TlsConfig, WorkerModel, parse_connect_to, parse_stages,
};
use celer_report::{CompareFormat, ReportFormat, StreamEncoding};
use celer_scenarios::{
    DetectedInput, UrlOrder, detect_input, parse_curl_command, parse_hurl_spec, parse_openapi_spec,
    parse_siege_urls, parse_vegeta_targets, parse_yaml_workflow, read_clipboard_paste,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

#[derive(Debug, Parser)]
#[command(
    name = "celer",
    version,
    about = "Celer — ultra-fast Rust HTTP/1.1 & HTTP/2 benchmarking and load-testing tool",
    long_about = "Celer combines bare-metal thread-per-core performance, SIMD HTTP/1.1, Hyper HTTP/2, \
                  TSC nanosecond pacing, Coordinated Omission correction, live ratatui TUI, \
                  statistical regression detection, and rich CI reporting."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    #[command(flatten)]
    pub run: RunArgs,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run a load test against a target URL (default when a URL is passed directly)
    Run(Box<RunArgs>),
    /// Composable attack streaming CELER1 binary or NDJSON RequestSample records to stdout
    Attack(Box<AttackArgs>),
    /// Aggregate a CELER1/NDJSON sample stream into text, json, csv, markdown, or junit
    Report(ReportArgs),
    /// Render a self-contained offline HTML5 report from a sample stream or JSON report
    Plot(PlotArgs),
    /// Statistical diff between two JSON reports or history aliases (@prev, @last, @tag:<name>)
    Compare(CompareArgs),
    /// List, tag, inspect, or prune local benchmark run history
    History(HistoryArgs),
    /// Print Draft 2020-12 JSON Schema for schema_version: 1 JSON reports
    Schema,
    /// 1 RPS phase-timing diagnostic waterfall & bottleneck verdict
    Ping(PingArgs),
    /// Start the embedded Axum echo/delay/fault target server
    Server(ServerArgs),
    /// Audit host OS, ulimit, ephemeral ports, TCP tuning, io_uring, and CPU/TSC readiness
    Doctor(DoctorArgs),
    /// Automated capacity discovery with optional binary-search refinement (--refine)
    Ramp(RampArgs),
    /// Replay Nginx, Apache, or JSON access logs at 1x or Nx speed
    Replay(ReplayArgs),
    /// Generate and execute schema-valid requests from an OpenAPI 3.x specification
    Openapi(OpenApiArgs),
    /// Run distributed coordinator or worker daemon
    Cluster(ClusterArgs),
    /// Start guardrail-bounded MCP server over stdio for AI coding agents
    Mcp(McpArgs),
    /// Scaffold celer.toml and starter YAML / .hurl scenarios
    Init(InitArgs),
    /// Generate shell completions (bash, zsh, fish, powershell)
    Completions(CompletionsArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliEngine {
    Auto,
    Lean,
    Hyper,
    Http3,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliWorkerModel {
    ThreadPerCore,
    MultiThread,
    IoUring,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliArrivalDist {
    Uniform,
    Poisson,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliDnsCache {
    Ttl,
    Off,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliUrlOrder {
    Sequential,
    Random,
}

impl From<CliUrlOrder> for UrlOrder {
    fn from(o: CliUrlOrder) -> Self {
        match o {
            CliUrlOrder::Sequential => Self::Sequential,
            CliUrlOrder::Random => Self::Random,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliOutputFormat {
    Text,
    Json,
    Csv,
    Markdown,
    Junit,
    Html,
}

impl From<CliOutputFormat> for ReportFormat {
    fn from(f: CliOutputFormat) -> Self {
        match f {
            CliOutputFormat::Text => Self::Text,
            CliOutputFormat::Json => Self::Json,
            CliOutputFormat::Csv => Self::Csv,
            CliOutputFormat::Markdown => Self::Markdown,
            CliOutputFormat::Junit => Self::Junit,
            CliOutputFormat::Html => Self::Html,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliCompareFormat {
    Text,
    Markdown,
    Json,
}

impl From<CliCompareFormat> for CompareFormat {
    fn from(f: CliCompareFormat) -> Self {
        match f {
            CliCompareFormat::Text => Self::Text,
            CliCompareFormat::Markdown => Self::Markdown,
            CliCompareFormat::Json => Self::Json,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliStreamEncoding {
    Bin,
    Ndjson,
}

impl From<CliStreamEncoding> for StreamEncoding {
    fn from(e: CliStreamEncoding) -> Self {
        match e {
            CliStreamEncoding::Bin => Self::Bin,
            CliStreamEncoding::Ndjson => Self::Ndjson,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    /// Target URL (e.g. https://api.example.com/health)
    pub target: Option<String>,

    /// Concurrent Virtual Users (closed-loop mode, default: 50)
    #[arg(short = 'c', long = "concurrency")]
    pub concurrency: Option<usize>,

    /// Target arrival rate in requests/sec (activates open-loop mode; alias: -q)
    #[arg(short = 'r', long = "rate", visible_short_alias = 'q')]
    pub rate: Option<f64>,

    /// Arrival distribution for open-loop pacing (uniform | poisson)
    #[arg(long = "arrival-dist", value_enum, default_value = "uniform")]
    pub arrival_dist: CliArrivalDist,

    /// Maximum concurrent in-flight requests in open-loop mode
    #[arg(long = "max-in-flight", default_value_t = 1000)]
    pub max_in_flight: usize,

    /// Test duration (e.g. 10s, 1m, or 0s for indefinite soak mode)
    #[arg(short = 'z', long = "duration")]
    pub duration: Option<String>,

    /// Total number of requests to execute
    #[arg(short = 'n', long = "requests")]
    pub requests: Option<u64>,

    /// Staged ramping profile (e.g. "30s:100,1m:500,30s:0")
    #[arg(long = "stages")]
    pub stages: Option<String>,

    /// Warmup duration executed before measurement begins (e.g. 2s)
    #[arg(long = "warmup")]
    pub warmup: Option<String>,

    /// Fixed think-time between requests in closed-loop mode (e.g. 50ms)
    #[arg(long = "think-time")]
    pub think_time: Option<String>,

    /// Per-request timeout (default: 10s)
    #[arg(short = 'T', long = "timeout")]
    pub timeout: Option<String>,

    /// Drain timeout for in-flight requests on completion or Ctrl-C (default: 2s)
    #[arg(long = "drain-timeout")]
    pub drain_timeout: Option<String>,

    /// Worker threading model (thread-per-core | multi-thread | io-uring)
    #[arg(long = "worker-model", value_enum)]
    pub worker_model: Option<CliWorkerModel>,

    /// Number of worker threads (defaults to physical core count)
    #[arg(long = "threads")]
    pub threads: Option<usize>,

    /// Transport engine selection (auto | lean | hyper | http3)
    #[arg(long = "engine", value_enum)]
    pub engine: Option<CliEngine>,

    /// Skip intermediate phase timestamps (t3/t4/t5) for peak micro-benchmark RPS
    #[arg(long = "no-phase-timings")]
    pub no_phase_timings: bool,

    /// Disable Coordinated Omission correction in open-loop mode
    #[arg(long = "no-co-correction")]
    pub no_co_correction: bool,

    /// HTTP method (default: GET)
    #[arg(short = 'm', long = "method", default_value = "GET")]
    pub method: String,

    /// Custom request header ("Key: Value", repeatable)
    #[arg(short = 'H', long = "header")]
    pub headers: Vec<String>,

    /// Inline request body string
    #[arg(short = 'd', long = "data")]
    pub data: Option<String>,

    /// Read request body from file path
    #[arg(short = 'D', long = "data-file")]
    pub data_file: Option<PathBuf>,

    /// Shorthand for Content-Type header (e.g. application/json)
    #[arg(long = "content-type")]
    pub content_type: Option<String>,

    /// Shorthand for HTTP Basic authentication ("user:pass")
    #[arg(long = "basic-auth")]
    pub basic_auth: Option<String>,

    /// Shorthand for Authorization: Bearer <TOKEN>
    #[arg(long = "bearer")]
    pub bearer: Option<String>,

    /// Import a `curl ...` command directly
    #[arg(long = "curl")]
    pub curl_cmd: Option<String>,

    /// Read a `curl` command or URL from the system clipboard (or CELER_CLIPBOARD)
    #[arg(long = "paste")]
    pub paste: bool,

    /// Vegeta targets file path (or '-' for stdin)
    #[arg(short = 't', long = "targets")]
    pub targets_file: Option<PathBuf>,

    /// Siege-style URL list file (one URL per line)
    #[arg(short = 'f', long = "urls")]
    pub urls_file: Option<PathBuf>,

    /// Iteration order for --urls (sequential | random)
    #[arg(long = "url-order", value_enum, default_value = "random")]
    pub url_order: CliUrlOrder,

    /// Multi-step scenario file (.yaml/.yml or .hurl)
    #[arg(short = 's', long = "scenario")]
    pub scenario_file: Option<PathBuf>,

    /// Lua 5.4 script file (wrk-compatible setup/request/response/done hooks)
    #[arg(long = "lua")]
    pub lua_script: Option<PathBuf>,

    /// Enable HTTP/2 (ALPN h2 over TLS, or h2c prior knowledge over cleartext)
    #[arg(long = "http2")]
    pub http2: bool,

    /// Enable HTTP/3 (Phase 3 feature)
    #[arg(long = "http3")]
    pub http3: bool,

    /// Disable HTTP keep-alive connection reuse
    #[arg(long = "disable-keepalive")]
    pub disable_keepalive: bool,

    /// HTTP/1.1 pipelining depth per connection (default: 1)
    #[arg(long = "pipeline")]
    pub pipeline: Option<usize>,

    /// Maximum concurrent HTTP/2 streams per TCP connection
    #[arg(long = "h2-streams", default_value_t = 100)]
    pub h2_streams: usize,

    /// Follow HTTP redirects up to N hops (re-validating guardrails on every Location)
    #[arg(long = "follow-redirects", default_value_t = 0)]
    pub follow_redirects: usize,

    /// Decompress gzip-encoded HTTP response bodies (adds Accept-Encoding: gzip if unset)
    #[arg(long = "decompress")]
    pub decompress: bool,

    /// Skip TLS certificate verification (use for self-signed test servers)
    #[arg(short = 'k', long = "insecure")]
    pub insecure: bool,

    /// Custom PEM CA certificate bundle for TLS/HTTP3 verification
    #[arg(long = "cacert")]
    pub cacert: Option<PathBuf>,

    /// Override TLS SNI hostname
    #[arg(long = "sni")]
    pub sni: Option<String>,

    /// Disable TLS 1.3 session ticket resumption
    #[arg(long = "no-tls-resumption")]
    pub no_tls_resumption: bool,

    /// DNS cache mode (ttl | off)
    #[arg(long = "dns-cache", value_enum, default_value = "ttl")]
    pub dns_cache: CliDnsCache,

    /// Custom DNS server IP[:PORT]
    #[arg(long = "dns-server")]
    pub dns_server: Option<String>,

    /// Host/port routing override ("HOST:PORT:TARGET_HOST:TARGET_PORT", repeatable)
    #[arg(long = "connect-to")]
    pub connect_to: Vec<String>,

    /// Bind outbound sockets to local IP(s) round-robin (repeatable)
    #[arg(long = "local-addr")]
    pub local_addr: Vec<IpAddr>,

    /// Force IPv4 resolution only
    #[arg(long = "ipv4")]
    pub ipv4: bool,

    /// Force IPv6 resolution only
    #[arg(long = "ipv6")]
    pub ipv6: bool,

    /// Path to celer.toml config file
    #[arg(long = "config")]
    pub config: Option<PathBuf>,

    /// Named profile from celer.toml (e.g. smoke, stress, soak)
    #[arg(short = 'P', long = "profile")]
    pub profile: Option<String>,

    /// Disable interactive ratatui TUI even when stdout is a TTY
    #[arg(long = "no-tui")]
    pub no_tui: bool,

    /// Emit versioned schema_version: 1 JSON report to stdout
    #[arg(long = "json")]
    pub json: bool,

    /// Stdout report format (text | json | csv | markdown | junit | html)
    #[arg(long = "format", value_enum)]
    pub format: Option<CliOutputFormat>,

    /// Write versioned JSON report to file path
    #[arg(long = "out-json")]
    pub out_json: Option<PathBuf>,

    /// Write self-contained offline HTML5 report to file path
    #[arg(long = "out-html")]
    pub out_html: Option<PathBuf>,

    /// Write CSV report to file path
    #[arg(long = "out-csv")]
    pub out_csv: Option<PathBuf>,

    /// Write JUnit XML report to file path
    #[arg(long = "out-junit")]
    pub out_junit: Option<PathBuf>,

    /// Expose live Prometheus /metrics HTTP endpoint on this address (e.g. 127.0.0.1:9100)
    #[arg(long = "metrics")]
    pub metrics_addr: Option<SocketAddr>,

    /// Serve embedded offline live WebSocket Web UI on this address (e.g. 127.0.0.1:9090)
    #[arg(long = "web-ui")]
    pub web_ui_addr: Option<SocketAddr>,

    /// Enable interactive live RPS/VU scaling controls in the Web UI
    #[arg(long = "web-ui-control")]
    pub web_ui_control: bool,

    /// Tag this run in local history for instant `celer compare @tag:<NAME> @last`
    #[arg(long = "tag")]
    pub tag: Option<String>,

    /// Skip saving this run to local history store
    #[arg(long = "no-history", env = "CELER_NO_HISTORY")]
    pub no_history: bool,

    /// SLO failure gate expression (e.g. "p99 > 250ms", repeatable)
    #[arg(long = "fail-if")]
    pub fail_if: Vec<String>,

    /// Exit with code 1 if client generator saturation is detected
    #[arg(long = "fail-on-saturation")]
    pub fail_on_saturation: bool,

    /// Pre-socket host/CIDR allowlist pattern (repeatable)
    #[arg(long = "allow-host")]
    pub allow_host: Vec<String>,

    /// Guardrail ceiling on target RPS
    #[arg(long = "max-rate")]
    pub max_rate: Option<f64>,

    /// Guardrail ceiling on concurrency / max-in-flight
    #[arg(long = "max-concurrency")]
    pub max_concurrency: Option<usize>,

    /// Guardrail ceiling on total requests
    #[arg(long = "max-requests")]
    pub max_requests: Option<u64>,

    /// Guardrail ceiling on test duration
    #[arg(long = "max-duration")]
    pub max_duration: Option<String>,

    /// Explicitly allow CLI flags to widen guardrails from celer.toml
    #[arg(long = "override-guardrails")]
    pub override_guardrails: bool,

    /// Validate plan, resolved engine, DNS, and guardrails without sending traffic
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// Deterministic PRNG seed for Poisson arrivals
    #[arg(long = "seed")]
    pub seed: Option<u64>,

    /// Disable automatic secret redaction in outputs
    #[arg(long = "show-secrets")]
    pub show_secrets: bool,
}

#[derive(Debug, Clone, Args)]
pub struct AttackArgs {
    #[command(flatten)]
    pub run: RunArgs,

    /// Stream encoding for stdout/file output (bin = CELER1 postcard, ndjson = newline JSON)
    #[arg(long = "output-encoding", value_enum, default_value = "bin")]
    pub output_encoding: CliStreamEncoding,

    /// Optional output file path (defaults to stdout)
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct ReportArgs {
    /// Input stream file path (defaults to stdin)
    #[arg(short = 'i', long = "input")]
    pub input: Option<PathBuf>,

    /// Output format (text | json | csv | markdown | junit | html)
    #[arg(long = "format", value_enum, default_value = "text")]
    pub format: CliOutputFormat,

    /// Write versioned JSON report to file path
    #[arg(long = "out-json")]
    pub out_json: Option<PathBuf>,

    /// Write offline HTML5 report to file path
    #[arg(long = "out-html")]
    pub out_html: Option<PathBuf>,

    /// Write CSV report to file path
    #[arg(long = "out-csv")]
    pub out_csv: Option<PathBuf>,

    /// Write JUnit XML report to file path
    #[arg(long = "out-junit")]
    pub out_junit: Option<PathBuf>,

    /// SLO failure gate expression (repeatable)
    #[arg(long = "fail-if")]
    pub fail_if: Vec<String>,

    /// Disable automatic secret redaction in HTML/curl exports
    #[arg(long = "show-secrets")]
    pub show_secrets: bool,
}

#[derive(Debug, Clone, Args)]
pub struct PlotArgs {
    /// Input stream or JSON report file path (defaults to stdin)
    #[arg(short = 'i', long = "input")]
    pub input: Option<PathBuf>,

    /// Output HTML file path (defaults to stdout)
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,

    /// Disable automatic secret redaction in curl exports
    #[arg(long = "show-secrets")]
    pub show_secrets: bool,
}

#[derive(Debug, Clone, Args)]
pub struct CompareArgs {
    /// Baseline report path or history alias (e.g. baseline.json, @prev, @tag:main)
    pub baseline: String,

    /// Candidate report path or history alias (e.g. candidate.json, @last)
    pub candidate: String,

    /// Minimum relative delta threshold (e.g. "5%" or "5", default: 5%)
    #[arg(long = "threshold", default_value = "5%")]
    pub threshold: String,

    /// Statistical confidence level (default: 0.95 -> alpha = 0.05)
    #[arg(long = "confidence", default_value_t = 0.95)]
    pub confidence: f64,

    /// Comma-separated gated metrics that trigger exit code 4 on regression
    #[arg(long = "metrics", default_value = "rps,p95,p99,error_rate")]
    pub metrics: String,

    /// Output format (text | markdown | json)
    #[arg(long = "format", value_enum, default_value = "text")]
    pub format: CliCompareFormat,
}

#[derive(Debug, Clone, Args)]
pub struct HistoryArgs {
    #[command(subcommand)]
    pub action: HistoryCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum HistoryCommand {
    /// List saved benchmark runs (newest first)
    List {
        /// Output JSON array
        #[arg(long = "json")]
        json: bool,
    },
    /// Attach a persistent tag to a history run (tagged runs are never auto-pruned)
    Tag {
        /// History reference (@last, @prev, @<N>, #<id>)
        reference: String,
        /// Tag name (e.g. baseline-v2)
        name: String,
    },
    /// Inspect a saved run by reference (@last, @prev, @tag:<name>, #<id>)
    Show {
        /// History reference
        reference: String,
        /// Output raw JSON report
        #[arg(long = "json")]
        json: bool,
    },
    /// Prune old untagged runs (tagged baselines are preserved)
    Prune {
        /// Number of most recent untagged runs to keep (default: 20)
        #[arg(long = "keep", default_value_t = 20)]
        keep: usize,
    },
}

#[derive(Debug, Clone, Args)]
pub struct RampArgs {
    /// Target URL to ramp against
    pub target: String,

    /// Starting arrival rate in RPS (default: 50)
    #[arg(long = "start", default_value_t = 50.0)]
    pub start: f64,

    /// Linear RPS increment per step (default: 50)
    #[arg(long = "step", default_value_t = 50.0)]
    pub step: f64,

    /// Exponential multiplier per step (overrides --step when set, e.g. 2.0)
    #[arg(long = "factor")]
    pub factor: Option<f64>,

    /// Duration per ramp step (default: 10s)
    #[arg(long = "step-duration", default_value = "10s")]
    pub step_duration: String,

    /// Maximum RPS ceiling (default: 10000)
    #[arg(long = "max-rps", default_value_t = 10_000.0)]
    pub max_rps: f64,

    /// Enable binary-search refinement between last passing and first failing step (~5% accuracy)
    #[arg(long = "refine")]
    pub refine: bool,

    /// SLO failure gate expression (repeatable; default: error_rate > 1%, p99 > 500ms)
    #[arg(long = "fail-if")]
    pub fail_if: Vec<String>,

    /// Pre-socket host/CIDR allowlist pattern (repeatable)
    #[arg(long = "allow-host")]
    pub allow_host: Vec<String>,

    /// Guardrail ceiling on target RPS
    #[arg(long = "max-rate")]
    pub max_rate: Option<f64>,

    /// Emit JSON report to stdout
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ReplayArgs {
    /// Path to Nginx, Apache, or JSON access log
    pub log_file: PathBuf,

    /// Base URL to replay logged paths against (e.g. http://127.0.0.1:8080)
    #[arg(long = "base-url")]
    pub base_url: String,

    /// Replay speed multiplier (default: 1.0, e.g. 2.0 = 2x faster)
    #[arg(long = "speed", default_value_t = 1.0)]
    pub speed: f64,

    /// Only replay entries matching this HTTP method (e.g. GET)
    #[arg(long = "filter-method")]
    pub filter_method: Option<String>,

    /// Concurrent VUs executing replay (default: 4)
    #[arg(short = 'c', long = "concurrency", default_value_t = 4)]
    pub concurrency: usize,

    /// Pre-socket host/CIDR allowlist pattern (repeatable)
    #[arg(long = "allow-host")]
    pub allow_host: Vec<String>,

    /// Emit JSON report to stdout
    #[arg(long = "json")]
    pub json: bool,

    /// Write JSON report to file path
    #[arg(long = "out-json")]
    pub out_json: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct OpenApiArgs {
    /// Path to OpenAPI 3.x YAML or JSON spec
    pub spec_file: PathBuf,

    /// Override server base URL from spec
    #[arg(long = "base-url")]
    pub base_url: Option<String>,

    /// Comma-separated HTTP methods to include (e.g. GET,POST)
    #[arg(long = "methods")]
    pub methods: Option<String>,

    /// Optional YAML overrides file for auth headers and custom request bodies
    #[arg(long = "override-file")]
    pub override_file: Option<PathBuf>,

    /// Concurrent VUs (default: 4)
    #[arg(short = 'c', long = "concurrency", default_value_t = 4)]
    pub concurrency: usize,

    /// Total scenario iterations to execute
    #[arg(short = 'n', long = "requests")]
    pub requests: Option<u64>,

    /// Test duration (default: 5s if -n unset)
    #[arg(short = 'z', long = "duration")]
    pub duration: Option<String>,

    /// Pre-socket host/CIDR allowlist pattern (repeatable)
    #[arg(long = "allow-host")]
    pub allow_host: Vec<String>,

    /// Emit JSON report to stdout
    #[arg(long = "json")]
    pub json: bool,

    /// Write JSON report to file path
    #[arg(long = "out-json")]
    pub out_json: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct InitArgs {
    /// Skip interactive prompts and write default celer.toml + starter scenarios
    #[arg(long = "non-interactive")]
    pub non_interactive: bool,

    /// Target directory (defaults to current working directory)
    #[arg(long = "dir")]
    pub dir: Option<PathBuf>,

    /// Overwrite existing files if present
    #[arg(long = "force")]
    pub force: bool,
}

#[derive(Debug, Clone, Args)]
pub struct CompletionsArgs {
    /// Target shell (bash, zsh, fish, powershell, elvish)
    pub shell: Shell,
}

#[derive(Debug, Clone, Args)]
pub struct PingArgs {
    /// Target URL to probe at 1 RPS
    pub target: String,

    /// Number of diagnostic probes to send (default: 5)
    #[arg(short = 'n', long = "count", default_value_t = 5)]
    pub count: u64,

    /// HTTP method (default: GET)
    #[arg(short = 'm', long = "method", default_value = "GET")]
    pub method: String,

    /// Custom request header ("Key: Value", repeatable)
    #[arg(short = 'H', long = "header")]
    pub headers: Vec<String>,

    /// Enable HTTP/2
    #[arg(long = "http2")]
    pub http2: bool,

    /// Skip TLS certificate verification
    #[arg(short = 'k', long = "insecure")]
    pub insecure: bool,

    /// Per-probe timeout (default: 5s)
    #[arg(short = 'T', long = "timeout", default_value = "5s")]
    pub timeout: String,

    /// Emit JSON output
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ServerArgs {
    /// Socket address to listen on (default: 127.0.0.1:8080)
    #[arg(long = "listen", default_value = "127.0.0.1:8080")]
    pub listen: SocketAddr,

    /// Maximum response size in bytes for ?size=N (default: 16 MiB)
    #[arg(long = "max-response-bytes", default_value_t = 16 * 1024 * 1024)]
    pub max_response_bytes: usize,

    /// Enable SO_REUSEPORT on the listener socket
    #[arg(long = "so-reuseport")]
    pub so_reuseport: bool,

    /// Enable HTTP/2 (h2c / ALPN h2) support alongside HTTP/1.1
    #[arg(long = "http2", default_value_t = true, conflicts_with = "no_http2")]
    pub http2: bool,

    /// Disable HTTP/2 (serve HTTP/1.1 only)
    #[arg(long = "no-http2")]
    pub no_http2: bool,

    /// Path to PEM server certificate for HTTPS (TLS 1.3 / ALPN h2)
    #[arg(long = "tls-cert")]
    pub tls_cert: Option<PathBuf>,

    /// Path to PEM private key for HTTPS
    #[arg(long = "tls-key")]
    pub tls_key: Option<PathBuf>,

    /// Enable HTTP/3 (QUIC) UDP listener alongside HTTPS (requires --tls-cert and --tls-key)
    #[arg(long = "http3")]
    pub http3: bool,
}

#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Output machine-readable JSON for CI pre-flight checks
    #[arg(long = "json")]
    pub json: bool,
}

/// Resolves `RunArgs` + optional `celer.toml` into `(RunConfig, ScenarioPlan)`.
pub fn build_run_config_and_plan(args: &RunArgs) -> Result<(RunConfig, ScenarioPlan), CelerError> {
    let toml_cfg = load_toml_config(args.config.as_deref())?;
    let profile = if let Some(name) = &args.profile {
        Some(toml_cfg.profiles.get(name).ok_or_else(|| {
            CelerError::InvalidConfig(format!("profile '{name}' not found in celer.toml"))
        })?)
    } else {
        None
    };

    let mut cfg = RunConfig::default();

    if let Some(w) = &toml_cfg.defaults.warmup {
        cfg.warmup = parse_dur(w, "defaults.warmup")?;
    }
    if let Some(t) = &toml_cfg.defaults.timeout {
        cfg.timeout = parse_dur(t, "defaults.timeout")?;
    }
    if let Some(dt) = &toml_cfg.defaults.drain_timeout {
        cfg.drain_timeout = parse_dur(dt, "defaults.drain_timeout")?;
    }
    if let Some(h2) = toml_cfg.defaults.http2 {
        cfg.protocol.http2 = h2;
    }
    if let Some(co) = toml_cfg.defaults.co_correction {
        cfg.co_correction = co;
    }

    let mut effective_concurrency = 50usize;
    let mut effective_rate: Option<f64> = None;

    if let Some(p) = profile {
        if let Some(c) = p.concurrency {
            effective_concurrency = c;
        }
        if let Some(r) = p.rate {
            effective_rate = Some(r);
        }
        if let Some(d) = &p.duration {
            cfg.duration = Some(parse_dur(d, "profile.duration")?);
        }
        if let Some(n) = p.requests {
            cfg.max_requests = Some(n);
            if p.duration.is_none() {
                cfg.duration = None;
            }
        }
        if let Some(w) = &p.warmup {
            cfg.warmup = parse_dur(w, "profile.warmup")?;
        }
        if let Some(t) = &p.timeout {
            cfg.timeout = parse_dur(t, "profile.timeout")?;
        }
        if let Some(h2) = p.http2 {
            cfg.protocol.http2 = h2;
        }
        if let Some(pl) = p.pipeline {
            cfg.protocol.pipeline = pl;
        }
        if let Some(eng) = &p.engine {
            cfg.engine_mode = parse_engine_str(eng)?;
        }
    }

    if let Some(c) = args.concurrency {
        effective_concurrency = c;
    }
    if let Some(r) = args.rate {
        effective_rate = Some(r);
    }
    if let Some(n) = args.requests {
        cfg.max_requests = Some(n);
        if args.duration.is_none() {
            cfg.duration = None;
        }
    }
    if let Some(d) = &args.duration {
        let parsed = parse_dur(d, "--duration")?;
        cfg.duration = if parsed.is_zero() { None } else { Some(parsed) };
    }
    if let Some(w) = &args.warmup {
        cfg.warmup = parse_dur(w, "--warmup")?;
    }
    if let Some(t) = &args.timeout {
        cfg.timeout = parse_dur(t, "--timeout")?;
    }
    if let Some(dt) = &args.drain_timeout {
        cfg.drain_timeout = parse_dur(dt, "--drain-timeout")?;
    }
    if let Some(threads) = args.threads {
        cfg.threads = Some(threads);
    }
    if let Some(wm) = args.worker_model {
        cfg.worker_model = match wm {
            CliWorkerModel::ThreadPerCore => WorkerModel::ThreadPerCore,
            CliWorkerModel::MultiThread => WorkerModel::MultiThread,
            CliWorkerModel::IoUring => WorkerModel::IoUring,
        };
    }
    if let Some(eng) = args.engine {
        cfg.engine_mode = match eng {
            CliEngine::Auto => EngineMode::Auto,
            CliEngine::Lean => EngineMode::LeanHttp1,
            CliEngine::Hyper => EngineMode::Hyper,
            CliEngine::Http3 => EngineMode::Http3,
        };
    }

    let think_time = match &args.think_time {
        Some(s) => Some(ThinkTime::fixed(parse_dur(s, "--think-time")?)),
        None => None,
    };

    cfg.load_model = if let Some(stages_spec) = &args.stages {
        let stages = parse_stages(stages_spec)?;
        LoadModel::Staged {
            stages,
            mode: StageUnit::Rps,
        }
    } else if let Some(rate_rps) = effective_rate {
        if rate_rps <= 0.0 || !rate_rps.is_finite() {
            return Err(CelerError::InvalidConfig(format!(
                "--rate must be positive, got {rate_rps}"
            )));
        }
        LoadModel::OpenLoop {
            rate_rps,
            distribution: match args.arrival_dist {
                CliArrivalDist::Uniform => ArrivalDistribution::Uniform,
                CliArrivalDist::Poisson => ArrivalDistribution::Poisson,
            },
            max_in_flight: args.max_in_flight.max(1),
        }
    } else {
        LoadModel::ClosedLoop {
            concurrency: effective_concurrency.max(1),
            think_time,
        }
    };

    if args.http2 {
        cfg.protocol.http2 = true;
    }
    if args.http3 {
        cfg.protocol.http3 = true;
    }
    cfg.protocol.keep_alive = !args.disable_keepalive;
    if let Some(pl) = args.pipeline {
        cfg.protocol.pipeline = pl.max(1);
    } else {
        cfg.protocol.pipeline = cfg.protocol.pipeline.max(1);
    }
    cfg.protocol.h2_max_concurrent_streams = args.h2_streams.max(1);
    cfg.protocol.follow_redirects = args.follow_redirects;
    cfg.protocol.decompress = args.decompress;
    cfg.protocol.local_addrs = args.local_addr.clone();

    cfg.tls = TlsConfig {
        insecure: args.insecure,
        cacert: args.cacert.clone(),
        sni: args.sni.clone(),
        session_resumption: !args.no_tls_resumption,
        ..Default::default()
    };

    let mut connect_to = Vec::new();
    for spec in &args.connect_to {
        connect_to.push(parse_connect_to(spec)?);
    }
    cfg.dns = DnsConfig {
        cache_mode: match args.dns_cache {
            CliDnsCache::Ttl => DnsCacheMode::Ttl,
            CliDnsCache::Off => DnsCacheMode::Off,
        },
        dns_server: args.dns_server.clone(),
        connect_to,
        ip_preference: if args.ipv4 {
            IpPreference::Ipv4Only
        } else if args.ipv6 {
            IpPreference::Ipv6Only
        } else {
            IpPreference::Any
        },
    };

    cfg.record_phase_timings = !args.no_phase_timings;
    if args.no_co_correction {
        cfg.co_correction = false;
    }
    cfg.fail_on_saturation = args.fail_on_saturation;
    cfg.dry_run = args.dry_run;
    cfg.seed = args.seed;
    cfg.save_history = !args.no_history;
    cfg.redact_secrets = !args.show_secrets;

    // Guardrail Tightening Rule (see ADR 0005).
    let toml_guardrails = Guardrails {
        allow_hosts: toml_cfg.guardrails.allow_hosts.clone(),
        deny_all: false,
        max_rate: toml_cfg.guardrails.max_rate,
        max_concurrency: toml_cfg.guardrails.max_concurrency,
        max_requests: toml_cfg.guardrails.max_requests,
        max_duration: match &toml_cfg.guardrails.max_duration {
            Some(s) => Some(parse_dur(s, "guardrails.max_duration")?),
            None => None,
        },
    };
    let cli_guardrails = Guardrails {
        allow_hosts: args.allow_host.clone(),
        deny_all: false,
        max_rate: args.max_rate,
        max_concurrency: args.max_concurrency,
        max_requests: args.max_requests,
        max_duration: match &args.max_duration {
            Some(s) => Some(parse_dur(s, "--max-duration")?),
            None => None,
        },
    };
    if args.override_guardrails {
        cfg.guardrails = cli_guardrails;
    } else {
        cfg.guardrails = cli_guardrails;
        cfg.guardrails.tighten_with(&toml_guardrails);
    }

    for expr in &toml_cfg.thresholds.fail_if {
        cfg.thresholds.push(ThresholdRule::parse(expr)?);
    }
    for expr in &args.fail_if {
        cfg.thresholds.push(ThresholdRule::parse(expr)?);
    }

    // Build ScenarioPlan from explicit input flags OR smart positional auto-detection.
    let mut plan = resolve_scenario_plan(args, &mut cfg)?;
    if let Some(lua_path) = &args.lua_script {
        let src = std::fs::read_to_string(lua_path).map_err(|e| {
            CelerError::InvalidConfig(format!(
                "failed to read --lua '{}': {e}",
                lua_path.display()
            ))
        })?;
        plan.lua_script = Some(src);
    }
    Ok((cfg, plan))
}

fn resolve_scenario_plan(args: &RunArgs, cfg: &mut RunConfig) -> Result<ScenarioPlan, CelerError> {
    let keep_alive = cfg.protocol.keep_alive;

    if let Some(ref curl_str) = args.curl_cmd {
        let parsed = parse_curl_command(curl_str, keep_alive)?;
        if parsed.insecure {
            cfg.tls.insecure = true;
        }
        if parsed.http2 {
            cfg.protocol.http2 = true;
        }
        for w in &parsed.warnings {
            eprintln!("warning: {w}");
        }
        return Ok(parsed.plan);
    }

    if args.paste {
        let pasted = read_clipboard_paste()?;
        let trimmed = pasted.trim();
        if trimmed.starts_with("curl ") || trimmed == "curl" {
            let parsed = parse_curl_command(trimmed, keep_alive)?;
            if parsed.insecure {
                cfg.tls.insecure = true;
            }
            if parsed.http2 {
                cfg.protocol.http2 = true;
            }
            return Ok(parsed.plan);
        }
        return build_single_url_plan(trimmed, args, keep_alive);
    }

    if let Some(ref targets_path) = args.targets_file {
        if targets_path.as_os_str() == "-" {
            return parse_vegeta_targets(std::io::stdin().lock(), keep_alive);
        }
        let f = std::fs::File::open(targets_path).map_err(|e| {
            CelerError::InvalidConfig(format!(
                "failed to open --targets '{}': {e}",
                targets_path.display()
            ))
        })?;
        return parse_vegeta_targets(f, keep_alive);
    }

    if let Some(ref urls_path) = args.urls_file {
        let f = std::fs::File::open(urls_path).map_err(|e| {
            CelerError::InvalidConfig(format!(
                "failed to open --urls '{}': {e}",
                urls_path.display()
            ))
        })?;
        return parse_siege_urls(f, args.url_order.into(), keep_alive);
    }

    if let Some(ref sc_path) = args.scenario_file {
        return load_scenario_file(sc_path, cfg, keep_alive);
    }

    let target_str = args.target.as_deref().ok_or_else(|| {
        CelerError::InvalidConfig(
            "missing target URL or scenario input; usage: celer <URL|SCENARIO> (run 'celer --help' for examples)".into(),
        )
    })?;

    match detect_input(target_str)? {
        DetectedInput::Url(u) => build_single_url_plan(&u, args, keep_alive),
        DetectedInput::Curl(cmd) => {
            let parsed = parse_curl_command(&cmd, keep_alive)?;
            if parsed.insecure {
                cfg.tls.insecure = true;
            }
            if parsed.http2 {
                cfg.protocol.http2 = true;
            }
            Ok(parsed.plan)
        }
        DetectedInput::YamlWorkflow(path) | DetectedInput::Hurl(path) => {
            load_scenario_file(&path, cfg, keep_alive)
        }
        DetectedInput::OpenApi(path) => {
            let raw = std::fs::read_to_string(&path).map_err(|e| {
                CelerError::InvalidConfig(format!("failed to read '{}': {e}", path.display()))
            })?;
            parse_openapi_spec(&raw, None, None, None, keep_alive)
        }
        DetectedInput::AccessLog(path) => Err(CelerError::InvalidConfig(format!(
            "detected access log '{}'; run `celer replay {} --base-url <URL>`",
            path.display(),
            path.display()
        ))),
        DetectedInput::Lua(path) => Err(CelerError::InvalidConfig(format!(
            "detected Lua script '{}'; pass it with `--lua {} <BASE_URL>`",
            path.display(),
            path.display()
        ))),
    }
}

fn load_scenario_file(
    path: &Path,
    cfg: &mut RunConfig,
    keep_alive: bool,
) -> Result<ScenarioPlan, CelerError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        CelerError::InvalidConfig(format!("failed to read scenario '{}': {e}", path.display()))
    })?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "hurl" {
        let (plan, _vars) = parse_hurl_spec(&raw, keep_alive)?;
        Ok(plan)
    } else {
        let loaded = parse_yaml_workflow(&raw, path.parent(), keep_alive)?;
        if !loaded.stages.is_empty() && matches!(cfg.load_model, LoadModel::ClosedLoop { .. }) {
            cfg.load_model = LoadModel::Staged {
                stages: loaded.stages,
                mode: StageUnit::Rps,
            };
        }
        Ok(loaded.plan)
    }
}

fn build_single_url_plan(
    target_str: &str,
    args: &RunArgs,
    keep_alive: bool,
) -> Result<ScenarioPlan, CelerError> {
    let url = Url::parse(target_str)
        .map_err(|e| CelerError::ParseError(format!("invalid target URL '{target_str}': {e}")))?;

    if !matches!(url.scheme(), "http" | "https") {
        return Err(CelerError::InvalidConfig(format!(
            "unsupported URL scheme '{}'; expected http or https",
            url.scheme()
        )));
    }

    let method =
        http::Method::from_bytes(args.method.to_ascii_uppercase().as_bytes()).map_err(|e| {
            CelerError::ParseError(format!("invalid HTTP method '{}': {e}", args.method))
        })?;

    let mut headers = Vec::with_capacity(args.headers.len() + 3);
    if let Some(ref ct) = args.content_type {
        headers.push(("Content-Type".to_string(), ct.clone()));
    }
    if let Some(ref basic) = args.basic_auth {
        let enc = base64::engine::general_purpose::STANDARD.encode(basic);
        headers.push(("Authorization".to_string(), format!("Basic {enc}")));
    }
    if let Some(ref tok) = args.bearer {
        headers.push(("Authorization".to_string(), format!("Bearer {tok}")));
    }
    for raw in &args.headers {
        let (k, v) = raw.split_once(':').ok_or_else(|| {
            CelerError::ParseError(format!("invalid header '{raw}'; expected 'Name: Value'"))
        })?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }

    let body = if let Some(path) = &args.data_file {
        let bytes = std::fs::read(path).map_err(|e| {
            CelerError::InvalidConfig(format!(
                "failed to read --data-file '{}': {e}",
                path.display()
            ))
        })?;
        Bytes::from(bytes)
    } else if let Some(s) = &args.data {
        Bytes::from(s.clone().into_bytes())
    } else {
        Bytes::new()
    };

    ScenarioPlan::single_request(method, url, headers, body, keep_alive)
}

pub fn parse_threshold_pct(raw: &str) -> Result<f64, CelerError> {
    let trimmed = raw.trim().trim_end_matches('%');
    let val: f64 = trimmed
        .parse()
        .map_err(|e| CelerError::ParseError(format!("invalid --threshold '{raw}': {e}")))?;
    if val < 0.0 || !val.is_finite() {
        return Err(CelerError::InvalidConfig(format!(
            "--threshold must be >= 0, got {val}"
        )));
    }
    Ok(val)
}

fn load_toml_config(explicit: Option<&Path>) -> Result<CelerTomlConfig, CelerError> {
    if let Some(path) = explicit {
        return CelerTomlConfig::load_from_path(path);
    }
    let local = Path::new("celer.toml");
    if local.exists() {
        return CelerTomlConfig::load_from_path(local);
    }
    let global = celer_core::paths::config_path();
    if global.exists() {
        return CelerTomlConfig::load_from_path(&global);
    }
    Ok(CelerTomlConfig::default())
}

fn parse_dur(raw: &str, field: &str) -> Result<Duration, CelerError> {
    if raw.trim() == "0" {
        return Ok(Duration::ZERO);
    }
    humantime::parse_duration(raw.trim())
        .map_err(|e| CelerError::ParseError(format!("invalid duration for {field} '{raw}': {e}")))
}

fn parse_engine_str(raw: &str) -> Result<EngineMode, CelerError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(EngineMode::Auto),
        "lean" => Ok(EngineMode::LeanHttp1),
        "hyper" => Ok(EngineMode::Hyper),
        "http3" => Ok(EngineMode::Http3),
        other => Err(CelerError::ParseError(format!(
            "unknown engine '{other}'; expected auto|lean|hyper|http3"
        ))),
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliPartition {
    CoreWeighted,
    Equal,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliWorkerLoss {
    Abort,
    Continue,
}

#[derive(Debug, Clone, Args)]
pub struct ClusterArgs {
    #[command(subcommand)]
    pub action: ClusterCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ClusterCommand {
    /// Start cluster coordinator, wait for N workers, run synchronized test, and merge lossless histograms
    Run(Box<ClusterRunArgs>),
    /// Connect as a worker node to a cluster coordinator
    Worker(ClusterWorkerArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ClusterRunArgs {
    #[command(flatten)]
    pub run: RunArgs,

    /// Address for coordinator control plane listener (default: 0.0.0.0:7777)
    #[arg(long = "listen", default_value = "0.0.0.0:7777")]
    pub listen: SocketAddr,

    /// Number of worker nodes to wait for before starting (default: 1)
    #[arg(long = "workers", default_value_t = 1)]
    pub workers: usize,

    /// Shared authentication token for cluster workers
    #[arg(long = "token", env = "CELER_CLUSTER_TOKEN")]
    pub token: Option<String>,

    /// Load partitioning strategy (core-weighted | equal)
    #[arg(long = "partition", value_enum, default_value = "core-weighted")]
    pub partition: CliPartition,

    /// Policy when a worker disconnects mid-run (abort | continue)
    #[arg(long = "on-worker-loss", value_enum, default_value = "abort")]
    pub on_worker_loss: CliWorkerLoss,

    /// Max time to wait for workers to register (default: 60s)
    #[arg(long = "wait-timeout", default_value = "60s")]
    pub wait_timeout: String,
}

#[derive(Debug, Clone, Args)]
pub struct ClusterWorkerArgs {
    /// Coordinator host:port to connect to (e.g. 127.0.0.1:7777)
    #[arg(long = "coordinator")]
    pub coordinator: SocketAddr,

    /// Unique worker ID (defaults to hostname + pid)
    #[arg(long = "worker-id")]
    pub worker_id: Option<String>,

    /// Shared authentication token matching coordinator
    #[arg(long = "token", env = "CELER_CLUSTER_TOKEN")]
    pub token: Option<String>,

    /// Override local worker thread count
    #[arg(long = "threads")]
    pub threads: Option<usize>,

    /// Local worker host/CIDR allowlist (never widened by coordinator)
    #[arg(long = "allow-host")]
    pub allow_host: Vec<String>,
}

#[derive(Debug, Clone, Args)]
pub struct McpArgs {
    /// Comma-separated or repeatable host/CIDR allowlist (default: localhost,127.0.0.1,::1)
    #[arg(long = "allow-host", value_delimiter = ',')]
    pub allow_host: Vec<String>,

    /// Immutable startup ceiling on RPS (default: 2000)
    #[arg(long = "max-rate")]
    pub max_rate: Option<f64>,

    /// Immutable startup ceiling on concurrency (default: 100)
    #[arg(long = "max-concurrency")]
    pub max_concurrency: Option<usize>,

    /// Immutable startup ceiling on total requests
    #[arg(long = "max-requests")]
    pub max_requests: Option<u64>,

    /// Immutable startup ceiling on test duration (default: 60s)
    #[arg(long = "max-duration")]
    pub max_duration: Option<String>,
}
