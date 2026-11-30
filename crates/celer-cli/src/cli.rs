use bytes::Bytes;
use celer_core::{
    ArrivalDistribution, CelerError, CelerTomlConfig, DnsCacheMode, DnsConfig, EngineMode,
    Guardrails, IpPreference, LoadModel, RunConfig, ScenarioPlan, StageUnit, ThinkTime,
    ThresholdRule, TlsConfig, WorkerModel, parse_connect_to, parse_stages,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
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
                  TSC nanosecond pacing, and Coordinated Omission correction with modern developer UX."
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
    /// 1 RPS phase-timing diagnostic waterfall & bottleneck verdict
    Ping(PingArgs),
    /// Start the embedded Axum echo/delay/fault target server
    Server(ServerArgs),
    /// Audit host OS, ulimit, ephemeral ports, TCP tuning, io_uring, and CPU/TSC readiness
    Doctor(DoctorArgs),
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
    #[arg(long = "pipeline", default_value_t = 1)]
    pub pipeline: usize,

    /// Maximum concurrent HTTP/2 streams per TCP connection
    #[arg(long = "h2-streams", default_value_t = 100)]
    pub h2_streams: usize,

    /// Skip TLS certificate verification (use for self-signed test servers)
    #[arg(short = 'k', long = "insecure")]
    pub insecure: bool,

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

    /// Emit versioned schema_version: 1 JSON report to stdout
    #[arg(long = "json")]
    pub json: bool,

    /// Write versioned JSON report to file path
    #[arg(long = "out-json")]
    pub out_json: Option<PathBuf>,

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

    /// Enable HTTP/2 (h2c) support alongside HTTP/1.1
    #[arg(long = "http2", default_value_t = true)]
    pub http2: bool,
}

#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Output machine-readable JSON for CI pre-flight checks
    #[arg(long = "json")]
    pub json: bool,
}

/// Resolves `RunArgs` + optional `celer.toml` into `(RunConfig, ScenarioPlan)`.
pub fn build_run_config_and_plan(args: &RunArgs) -> Result<(RunConfig, ScenarioPlan), CelerError> {
    let target_str = args.target.as_deref().ok_or_else(|| {
        CelerError::InvalidConfig(
            "missing target URL; usage: celer <URL> (run 'celer --help' for examples)".into(),
        )
    })?;
    let url = Url::parse(target_str)
        .map_err(|e| CelerError::ParseError(format!("invalid target URL '{target_str}': {e}")))?;

    if !matches!(url.scheme(), "http" | "https") {
        return Err(CelerError::InvalidConfig(format!(
            "unsupported URL scheme '{}'; expected http or https",
            url.scheme()
        )));
    }

    // Load project/explicit celer.toml if present.
    let toml_cfg = load_toml_config(args.config.as_deref())?;
    let profile = if let Some(name) = &args.profile {
        Some(toml_cfg.profiles.get(name).ok_or_else(|| {
            CelerError::InvalidConfig(format!("profile '{name}' not found in celer.toml"))
        })?)
    } else {
        None
    };

    let mut cfg = RunConfig::default();

    // Apply defaults from celer.toml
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

    // Apply profile overrides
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

    // Apply CLI overrides (highest precedence)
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

    // Protocol, TLS, DNS
    if args.http2 {
        cfg.protocol.http2 = true;
    }
    if args.http3 {
        cfg.protocol.http3 = true;
    }
    cfg.protocol.keep_alive = !args.disable_keepalive;
    cfg.protocol.pipeline = args.pipeline.max(1);
    cfg.protocol.h2_max_concurrent_streams = args.h2_streams.max(1);
    cfg.protocol.local_addrs = args.local_addr.clone();

    cfg.tls = TlsConfig {
        insecure: args.insecure,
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
    cfg.redact_secrets = !args.show_secrets;

    // Guardrails: enforce Guardrail Tightening Rule (spec 07-cli-and-configuration.md Section 3).
    let toml_guardrails = Guardrails {
        allow_hosts: toml_cfg.guardrails.allow_hosts.clone(),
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

    // Thresholds (--fail-if)
    for expr in &toml_cfg.thresholds.fail_if {
        cfg.thresholds.push(ThresholdRule::parse(expr)?);
    }
    for expr in &args.fail_if {
        cfg.thresholds.push(ThresholdRule::parse(expr)?);
    }

    // Request method, headers, body -> ScenarioPlan
    let method =
        http::Method::from_bytes(args.method.to_ascii_uppercase().as_bytes()).map_err(|e| {
            CelerError::ParseError(format!("invalid HTTP method '{}': {e}", args.method))
        })?;

    let mut headers = Vec::with_capacity(args.headers.len());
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

    let plan = ScenarioPlan::single_request(method, url, headers, body, cfg.protocol.keep_alive)?;
    Ok((cfg, plan))
}

fn load_toml_config(explicit: Option<&Path>) -> Result<CelerTomlConfig, CelerError> {
    if let Some(path) = explicit {
        return CelerTomlConfig::load_from_path(path);
    }
    let local = Path::new("celer.toml");
    if local.exists() {
        return CelerTomlConfig::load_from_path(local);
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
