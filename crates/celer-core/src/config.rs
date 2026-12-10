use crate::error::CelerError;
use crate::guardrails::{Guardrails, ThresholdRule};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunConfig {
    pub load_model: LoadModel,
    pub worker_model: WorkerModel,
    pub engine_mode: EngineMode,
    pub threads: Option<usize>,
    pub duration: Option<Duration>,
    pub max_requests: Option<u64>,
    pub warmup: Duration,
    pub timeout: Duration,
    pub drain_timeout: Duration,
    pub protocol: ProtocolConfig,
    pub tls: TlsConfig,
    pub dns: DnsConfig,
    pub guardrails: Guardrails,
    pub thresholds: Vec<ThresholdRule>,
    pub co_correction: bool,
    pub record_phase_timings: bool,
    pub fail_on_saturation: bool,
    pub dry_run: bool,
    pub seed: Option<u64>,
    pub save_history: bool,
    pub redact_secrets: bool,
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            load_model: LoadModel::ClosedLoop {
                concurrency: 50,
                think_time: None,
            },
            worker_model: WorkerModel::ThreadPerCore,
            engine_mode: EngineMode::Auto,
            threads: None,
            duration: Some(Duration::from_secs(10)),
            max_requests: None,
            warmup: Duration::ZERO,
            timeout: Duration::from_secs(10),
            drain_timeout: Duration::from_secs(2),
            protocol: ProtocolConfig::default(),
            tls: TlsConfig::default(),
            dns: DnsConfig::default(),
            guardrails: Guardrails::default(),
            thresholds: Vec::new(),
            co_correction: true,
            record_phase_timings: true,
            fail_on_saturation: false,
            dry_run: false,
            seed: None,
            save_history: true,
            redact_secrets: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LoadModel {
    ClosedLoop {
        concurrency: usize,
        think_time: Option<ThinkTime>,
    },
    OpenLoop {
        rate_rps: f64,
        distribution: ArrivalDistribution,
        max_in_flight: usize,
    },
    Staged {
        stages: Vec<LoadStage>,
        mode: StageUnit,
    },
    CapacityRamp {
        start_rps: f64,
        step_rps: f64,
        step_duration: Duration,
        max_rps: f64,
        refine_binary_search: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ArrivalDistribution {
    #[default]
    Uniform,
    Poisson,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
pub struct ThinkTime {
    pub min: Duration,
    pub max: Duration,
}

impl ThinkTime {
    pub fn fixed(duration: Duration) -> Self {
        Self {
            min: duration,
            max: duration,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StageInterpolation {
    #[default]
    Linear,
    Step,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LoadStage {
    pub duration: Duration,
    pub target: f64,
    #[serde(default)]
    pub interpolation: StageInterpolation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StageUnit {
    #[default]
    Rps,
    VirtualUsers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WorkerModel {
    #[default]
    ThreadPerCore,
    MultiThread,
    IoUring,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EngineMode {
    #[default]
    Auto,
    LeanHttp1,
    Hyper,
    Http3,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolConfig {
    pub http2: bool,
    pub http3: bool,
    pub keep_alive: bool,
    pub pipeline: usize,
    pub h2_max_concurrent_streams: usize,
    pub h2_initial_stream_window: Option<u32>,
    pub h2_initial_conn_window: Option<u32>,
    pub h2_keepalive_interval: Option<Duration>,
    pub follow_redirects: usize,
    pub proxy: Option<String>,
    pub unix_socket: Option<PathBuf>,
    pub local_addrs: Vec<IpAddr>,
    pub accept_encoding: Option<String>,
    pub decompress: bool,
}

impl Default for ProtocolConfig {
    fn default() -> Self {
        Self {
            http2: false,
            http3: false,
            keep_alive: true,
            pipeline: 1,
            h2_max_concurrent_streams: 100,
            h2_initial_stream_window: None,
            h2_initial_conn_window: None,
            h2_keepalive_interval: None,
            follow_redirects: 0,
            proxy: None,
            unix_socket: None,
            local_addrs: Vec::new(),
            accept_encoding: None,
            decompress: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsVersion {
    Tls12,
    Tls13,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    pub insecure: bool,
    pub cacert: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub min_version: Option<TlsVersion>,
    pub max_version: Option<TlsVersion>,
    pub sni: Option<String>,
    pub session_resumption: bool,
    pub keylog_path: Option<PathBuf>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            insecure: false,
            cacert: None,
            client_cert: None,
            client_key: None,
            min_version: None,
            max_version: None,
            sni: None,
            session_resumption: true,
            keylog_path: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsCacheMode {
    #[default]
    Ttl,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IpPreference {
    #[default]
    Any,
    Ipv4Only,
    Ipv6Only,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectToOverride {
    pub source_host: String,
    pub source_port: u16,
    pub target_host: String,
    pub target_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    pub cache_mode: DnsCacheMode,
    pub dns_server: Option<String>,
    pub connect_to: Vec<ConnectToOverride>,
    pub ip_preference: IpPreference,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            cache_mode: DnsCacheMode::Ttl,
            dns_server: None,
            connect_to: Vec::new(),
            ip_preference: IpPreference::Any,
        }
    }
}

/// Parses `--stages "30s:100,1m:500,30s:0"` into a list of `LoadStage`s.
pub fn parse_stages(spec: &str) -> Result<Vec<LoadStage>, CelerError> {
    let mut stages = Vec::new();
    for part in spec.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (dur_str, target_str) = trimmed.split_once(':').ok_or_else(|| {
            CelerError::ParseError(format!(
                "invalid stage '{trimmed}'; expected '<duration>:<target>' (e.g. '30s:100')"
            ))
        })?;
        let duration = humantime::parse_duration(dur_str.trim()).map_err(|e| {
            CelerError::ParseError(format!("invalid stage duration '{dur_str}': {e}"))
        })?;
        let target: f64 = target_str.trim().parse().map_err(|e| {
            CelerError::ParseError(format!("invalid stage target '{target_str}': {e}"))
        })?;
        if target < 0.0 || !target.is_finite() {
            return Err(CelerError::InvalidConfig(format!(
                "stage target must be finite and >= 0, got {target}"
            )));
        }
        stages.push(LoadStage {
            duration,
            target,
            interpolation: StageInterpolation::Linear,
        });
    }
    if stages.is_empty() {
        return Err(CelerError::InvalidConfig(
            "stages specification must contain at least one stage".into(),
        ));
    }
    Ok(stages)
}

/// Parses `--connect-to "HOST:PORT:TARGET_HOST:TARGET_PORT"` (supports bracketed IPv6 literals).
pub fn parse_connect_to(spec: &str) -> Result<ConnectToOverride, CelerError> {
    fn parse_host_port<'a>(
        input: &'a str,
        full_spec: &str,
    ) -> Result<(&'a str, u16, Option<&'a str>), CelerError> {
        let (host, after_host) = if let Some(rest) = input.strip_prefix('[') {
            let close = rest.find(']').ok_or_else(|| {
                CelerError::ParseError(format!("unclosed '[' in --connect-to '{full_spec}'"))
            })?;
            let h = &rest[..close];
            let rem = rest[close + 1..].strip_prefix(':').ok_or_else(|| {
                CelerError::ParseError(format!(
                    "invalid --connect-to '{full_spec}'; expected 'HOST:PORT:TARGET_HOST:TARGET_PORT'"
                ))
            })?;
            (h, rem)
        } else {
            let (h, rem) = input.split_once(':').ok_or_else(|| {
                CelerError::ParseError(format!(
                    "invalid --connect-to '{full_spec}'; expected 'HOST:PORT:TARGET_HOST:TARGET_PORT'"
                ))
            })?;
            (h, rem)
        };
        let (port_str, tail) = match after_host.split_once(':') {
            Some((p, t)) => (p, Some(t)),
            None => (after_host, None),
        };
        let port: u16 = port_str.parse().map_err(|e| {
            CelerError::ParseError(format!(
                "invalid port '{port_str}' in --connect-to '{full_spec}': {e}"
            ))
        })?;
        Ok((host, port, tail))
    }

    let (source_host, source_port, rest) = parse_host_port(spec, spec)?;
    let Some(rest) = rest.filter(|r| !r.is_empty()) else {
        return Err(CelerError::ParseError(format!(
            "invalid --connect-to '{spec}'; expected 'HOST:PORT:TARGET_HOST:TARGET_PORT'"
        )));
    };
    let (target_host, target_port, trailing) = parse_host_port(rest, spec)?;
    // Reject any trailing ':' delimiter (even with an empty suffix).
    if trailing.is_some() {
        return Err(CelerError::ParseError(format!(
            "invalid --connect-to '{spec}'; expected 'HOST:PORT:TARGET_HOST:TARGET_PORT'"
        )));
    }
    Ok(ConnectToOverride {
        source_host: source_host.to_string(),
        source_port,
        target_host: target_host.to_string(),
        target_port,
    })
}

/// Schema for `./celer.toml` and `~/.celer/celer.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CelerTomlConfig {
    #[serde(default)]
    pub guardrails: TomlGuardrails,
    #[serde(default)]
    pub defaults: TomlDefaults,
    #[serde(default)]
    pub thresholds: TomlThresholds,
    #[serde(default)]
    pub profiles: BTreeMap<String, TomlProfile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TomlGuardrails {
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    pub max_rate: Option<f64>,
    pub max_concurrency: Option<usize>,
    pub max_requests: Option<u64>,
    pub max_duration: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TomlDefaults {
    pub warmup: Option<String>,
    pub timeout: Option<String>,
    pub drain_timeout: Option<String>,
    pub http2: Option<bool>,
    pub co_correction: Option<bool>,
    pub engine: Option<String>,
    pub worker_model: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TomlThresholds {
    #[serde(default)]
    pub fail_if: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TomlProfile {
    pub concurrency: Option<usize>,
    pub rate: Option<f64>,
    pub duration: Option<String>,
    pub requests: Option<u64>,
    pub warmup: Option<String>,
    pub timeout: Option<String>,
    pub engine: Option<String>,
    pub http2: Option<bool>,
    pub pipeline: Option<usize>,
}

impl CelerTomlConfig {
    pub fn from_toml_str(contents: &str) -> Result<Self, CelerError> {
        toml::from_str(contents)
            .map_err(|e| CelerError::ParseError(format!("invalid celer.toml: {e}")))
    }

    pub fn load_from_path(path: &std::path::Path) -> Result<Self, CelerError> {
        let contents = std::fs::read_to_string(path).map_err(|e| {
            CelerError::InvalidConfig(format!("failed to read config '{}': {e}", path.display()))
        })?;
        Self::from_toml_str(&contents)
    }
}
