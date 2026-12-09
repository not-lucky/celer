#![forbid(unsafe_code)]

use bytes::Bytes;
use celer_core::{
    ArrivalDistribution, CelerError, Guardrails, LiveControl, LoadEngine, LoadModel,
    NoopMetricsSink, RunConfig, RunReport, ScenarioPlan, ThresholdRule, redact_header_value,
    redact_url,
};
use celer_engine::{
    CelerEngine, RampOptions, resolve_engine_mode, run_capacity_ramp, run_single_ping_probe,
};
use celer_metrics::{CompareOptions, compare_reports};
use celer_report::HistoryStore;
use celer_scenarios::parse_yaml_workflow;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use url::Url;

/// Immutable startup security policy for `celer mcp` (see ADR 0010).
#[derive(Debug, Clone)]
pub struct McpPolicy {
    pub guardrails: Guardrails,
    pub history_dir: Option<PathBuf>,
}

impl McpPolicy {
    /// Builds an immutable `McpPolicy` enforcing default-deny hosts (`localhost`, `127.0.0.1`, `::1`)
    /// and safe default ceilings (`max_rate = 2000`, `max_concurrency = 100`, `max_duration = 60s`).
    pub fn new(
        allow_hosts: Vec<String>,
        max_rate: Option<f64>,
        max_concurrency: Option<usize>,
        max_requests: Option<u64>,
        max_duration: Option<Duration>,
    ) -> Self {
        let effective_hosts = if allow_hosts.is_empty() {
            vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                "::1".to_string(),
            ]
        } else {
            allow_hosts
        };

        Self {
            guardrails: Guardrails {
                allow_hosts: effective_hosts,
                deny_all: false,
                max_rate: Some(max_rate.unwrap_or(2_000.0)),
                max_concurrency: Some(max_concurrency.unwrap_or(100)),
                max_requests,
                max_duration: Some(max_duration.unwrap_or(Duration::from_secs(60))),
            },
            history_dir: None,
        }
    }

    pub fn with_history_dir(mut self, dir: PathBuf) -> Self {
        self.history_dir = Some(dir);
        self
    }

    fn open_history(&self) -> Result<HistoryStore, CelerError> {
        match &self.history_dir {
            Some(dir) => Ok(HistoryStore::with_dir(dir, 100)),
            None => HistoryStore::open_default(),
        }
    }
}

impl Default for McpPolicy {
    fn default() -> Self {
        Self::new(Vec::new(), None, None, None, None)
    }
}

/// Guardrail-bounded Model Context Protocol (MCP) JSON-RPC 2.0 server.
#[derive(Clone)]
pub struct McpServer {
    policy: McpPolicy,
    /// Single active run lock rejecting overlapping benchmark calls with `RunAlreadyInProgress`.
    active_run_lock: Arc<Semaphore>,
}

impl McpServer {
    pub fn new(policy: McpPolicy) -> Self {
        Self {
            policy,
            active_run_lock: Arc::new(Semaphore::new(1)),
        }
    }

    pub fn policy(&self) -> &McpPolicy {
        &self.policy
    }

    /// Runs the JSON-RPC 2.0 stdio loop until stdin reaches EOF.
    pub async fn serve_stdio(&self) -> Result<(), CelerError> {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(16);
        tokio::task::spawn_blocking(move || {
            let stdin = std::io::stdin();
            for line_res in stdin.lock().lines() {
                if tx.blocking_send(line_res).is_err() {
                    break;
                }
            }
        });
        while let Some(line_res) = rx.recv().await {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let req: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    let err_resp = jsonrpc_error(Value::Null, -32700, format!("parse error: {e}"));
                    let mut stdout = std::io::stdout().lock();
                    writeln!(stdout, "{err_resp}")?;
                    stdout.flush()?;
                    continue;
                }
            };
            if let Some(resp) = self.handle_request(req).await {
                let mut stdout = std::io::stdout().lock();
                writeln!(stdout, "{resp}")?;
                stdout.flush()?;
            }
        }
        Ok(())
    }

    /// Handles a single JSON-RPC 2.0 request object (returns `None` for notifications).
    pub async fn handle_request(&self, req: Value) -> Option<Value> {
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(Value::Null);

        // JSON-RPC notifications have no `id`.
        if method.starts_with("notifications/") && id.is_none() {
            return None;
        }
        let req_id = id.unwrap_or(Value::Null);

        match method {
            "initialize" => Some(jsonrpc_ok(
                req_id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "celer",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )),
            "ping" => Some(jsonrpc_ok(req_id, json!({}))),
            "tools/list" => Some(jsonrpc_ok(req_id, json!({ "tools": tool_definitions() }))),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let tool_res = self.call_tool(name, args).await;
                match tool_res {
                    Ok(payload) => Some(jsonrpc_ok(
                        req_id,
                        json!({
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                            }],
                            "structuredContent": payload,
                            "isError": false
                        }),
                    )),
                    Err(McpToolError { code, message }) => Some(jsonrpc_ok(
                        req_id,
                        json!({
                            "content": [{
                                "type": "text",
                                "text": format!("{code}: {message}")
                            }],
                            "structuredContent": {
                                "error_code": code,
                                "message": message
                            },
                            "isError": true
                        }),
                    )),
                }
            }
            other => Some(jsonrpc_error(
                req_id,
                -32601,
                format!("method not found: {other}"),
            )),
        }
    }

    async fn call_tool(&self, name: &str, args: Value) -> Result<Value, McpToolError> {
        match name {
            "celer_dry_run" => self.tool_dry_run(args),
            "celer_ping" => self.tool_ping(args).await,
            "celer_run" => self.tool_run(args).await,
            "celer_ramp" => self.tool_ramp(args).await,
            "celer_compare" => self.tool_compare(args),
            "celer_doctor" => Ok(self.tool_doctor()),
            other => Err(McpToolError::invalid(format!("unknown tool '{other}'"))),
        }
    }

    fn tool_dry_run(&self, args: Value) -> Result<Value, McpToolError> {
        let input: RunToolInput = serde_json::from_value(args)
            .map_err(|e| McpToolError::invalid(format!("invalid arguments: {e}")))?;
        let (cfg, plan) = self.build_bounded_run(&input)?;
        let engine = resolve_engine_mode(&cfg, &plan).map_err(McpToolError::from_celer)?;
        let step = &plan.scenarios[0].steps[0];
        let redacted_headers: Vec<(String, String)> = step
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), redact_header_value(k, v, true)))
            .collect();
        Ok(json!({
            "dry_run": true,
            "guardrails_passed": true,
            "engine_selected": engine,
            "worker_model": cfg.worker_model,
            "target": redact_url(&step.url, true),
            "method": step.method,
            "headers": redacted_headers,
            "steps": plan.scenarios[0].steps.len(),
        }))
    }

    async fn tool_ping(&self, args: Value) -> Result<Value, McpToolError> {
        let _permit = self
            .active_run_lock
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                McpToolError::new(
                    "RunAlreadyInProgress",
                    "another benchmark run is already active",
                )
            })?;

        let input: PingToolInput = serde_json::from_value(args)
            .map_err(|e| McpToolError::invalid(format!("invalid arguments: {e}")))?;
        let url = Url::parse(&input.url)
            .map_err(|e| McpToolError::invalid(format!("invalid url: {e}")))?;
        self.policy
            .guardrails
            .validate_url(&url)
            .map_err(McpToolError::from_celer)?;

        let count = input.count.unwrap_or(3).clamp(1, 20);
        if let Some(max_req) = self.policy.guardrails.max_requests
            && count > max_req
        {
            return Err(McpToolError::guardrail(format!(
                "ping probe count {count} exceeds max_requests guardrail {max_req}"
            )));
        }
        let headers: Vec<(String, String)> =
            input.headers.unwrap_or_default().into_iter().collect();
        let plan = ScenarioPlan::single_request(
            http::Method::GET,
            url.clone(),
            headers,
            Bytes::new(),
            false,
        )
        .map_err(McpToolError::from_celer)?;

        let probe_timeout = self
            .policy
            .guardrails
            .max_duration
            .map_or(Duration::from_secs(5), |m| m.min(Duration::from_secs(5)));
        let mut cfg = RunConfig {
            load_model: LoadModel::ClosedLoop {
                concurrency: 1,
                think_time: None,
            },
            duration: None,
            max_requests: Some(1),
            timeout: probe_timeout,
            guardrails: self.policy.guardrails.clone(),
            redact_secrets: true,
            ..Default::default()
        };
        cfg.protocol.http2 = input.http2.unwrap_or(false);
        cfg.protocol.keep_alive = false;

        let mut probes = Vec::with_capacity(count as usize);
        let mut dns_sum = 0.0;
        let mut tcp_sum = 0.0;
        let mut tls_sum = 0.0;
        let mut write_sum = 0.0;
        let mut ttfb_sum = 0.0;
        let mut body_sum = 0.0;
        let mut ok_count = 0usize;

        let overall_deadline = self
            .policy
            .guardrails
            .max_duration
            .map(|d| tokio::time::Instant::now() + d);
        for i in 1..=count {
            if let Some(dl) = overall_deadline {
                let rem = dl.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    return Err(McpToolError::guardrail(
                        "ping probe sequence exceeded MCP max_duration ceiling",
                    ));
                }
                cfg.timeout = rem.min(probe_timeout);
            }
            let sample = run_single_ping_probe(&cfg, &plan, i)
                .await
                .map_err(McpToolError::from_celer)?;
            let p = &sample.phases;
            if sample.error.is_none() {
                ok_count += 1;
                dns_sum += p.dns_ns as f64 / 1e6;
                tcp_sum += p.tcp_connect_ns as f64 / 1e6;
                tls_sum += p.tls_handshake_ns as f64 / 1e6;
                write_sum += p.req_write_ns as f64 / 1e6;
                ttfb_sum += p.ttfb_ns as f64 / 1e6;
                body_sum += p.body_read_ns as f64 / 1e6;
            }
            probes.push(json!({
                "probe": i,
                "status_code": sample.status_code,
                "error": sample.error,
                "total_ms": sample.completed_at_ns as f64 / 1e6,
                "ttfb_ms": p.ttfb_ns as f64 / 1e6,
            }));
        }

        let denom = ok_count.max(1) as f64;
        Ok(json!({
            "target": redact_url(&url, true),
            "probes_sent": count,
            "probes_succeeded": ok_count,
            "waterfall_mean_ms": {
                "dns": dns_sum / denom,
                "tcp_connect": tcp_sum / denom,
                "tls_handshake": tls_sum / denom,
                "req_write": write_sum / denom,
                "ttfb": ttfb_sum / denom,
                "body_read": body_sum / denom,
            },
            "probes": probes,
        }))
    }

    async fn tool_run(&self, args: Value) -> Result<Value, McpToolError> {
        let _permit = self
            .active_run_lock
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                McpToolError::new(
                    "RunAlreadyInProgress",
                    "another benchmark run is already active",
                )
            })?;

        let input: RunToolInput = serde_json::from_value(args)
            .map_err(|e| McpToolError::invalid(format!("invalid arguments: {e}")))?;
        // Validate report_path before executing traffic so invalid/disallowed paths fail fast.
        if let Some(ref p) = input.report_path {
            validate_mcp_relative_path(p, "report_path")?;
        }
        let (cfg, plan) = self.build_bounded_run(&input)?;

        let engine = CelerEngine::new();
        let control = LiveControl::default();
        let sink = NoopMetricsSink;
        let cancel = CancellationToken::new();
        let report = engine
            .run(&cfg, &plan, &sink, &control, cancel)
            .await
            .map_err(McpToolError::from_celer)?;

        let mut report_path = input.report_path.clone();
        if let Some(ref p) = report_path {
            let bytes = serde_json::to_vec_pretty(&report)
                .map_err(|e| McpToolError::runtime(format!("serialize report: {e}")))?;
            let path_owned = p.clone();
            tokio::task::spawn_blocking(move || std::fs::write(&path_owned, bytes))
                .await
                .map_err(|e| McpToolError::runtime(format!("report write task failed: {e}")))?
                .map_err(|e| McpToolError::runtime(e.to_string()))?;
        }
        let history_id = if let Ok(store) = self.policy.open_history()
            && let Ok(entry) = store.save_run(&report, None)
        {
            if report_path.is_none() {
                report_path = Some(store.root().join(&entry.filename).display().to_string());
            }
            Some(entry.id)
        } else {
            None
        };

        Ok(compact_mcp_report(&report, report_path, history_id))
    }

    async fn tool_ramp(&self, args: Value) -> Result<Value, McpToolError> {
        let _permit = self
            .active_run_lock
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                McpToolError::new(
                    "RunAlreadyInProgress",
                    "another benchmark run is already active",
                )
            })?;

        let input: RampToolInput = serde_json::from_value(args)
            .map_err(|e| McpToolError::invalid(format!("invalid arguments: {e}")))?;
        let url = Url::parse(&input.url)
            .map_err(|e| McpToolError::invalid(format!("invalid url: {e}")))?;
        self.policy
            .guardrails
            .validate_url(&url)
            .map_err(McpToolError::from_celer)?;

        let plan =
            ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), true)
                .map_err(McpToolError::from_celer)?;

        let mut cfg = RunConfig {
            guardrails: self.policy.guardrails.clone(),
            redact_secrets: true,
            ..Default::default()
        };
        for expr in input.fail_if.unwrap_or_default() {
            cfg.thresholds
                .push(ThresholdRule::parse(&expr).map_err(McpToolError::from_celer)?);
        }

        let step_duration = match input.step_duration {
            Some(ref s) => humantime::parse_duration(s)
                .map_err(|e| McpToolError::invalid(format!("invalid step_duration: {e}")))?,
            None => Duration::from_secs(2),
        };
        if step_duration.is_zero() {
            return Err(McpToolError::invalid("step_duration must be > 0"));
        }
        if let Some(max_dur) = self.policy.guardrails.max_duration
            && step_duration > max_dur
        {
            return Err(McpToolError::guardrail(format!(
                "step_duration {step_duration:?} exceeds MCP startup ceiling {max_dur:?}"
            )));
        }
        let start_rps = input.start_rps.unwrap_or(50.0);
        let step_rps = input.step_rps.unwrap_or(50.0);
        if !start_rps.is_finite() || start_rps <= 0.0 || !step_rps.is_finite() || step_rps <= 0.0 {
            return Err(McpToolError::invalid("start_rps and step_rps must be finite and > 0"));
        }
        let max_rps = input
            .max_rps
            .unwrap_or_else(|| self.policy.guardrails.max_rate.unwrap_or(1000.0));
        if !max_rps.is_finite() || max_rps <= 0.0 {
            return Err(McpToolError::invalid("max_rps must be finite and > 0"));
        }
        if start_rps > max_rps {
            return Err(McpToolError::invalid(format!(
                "start_rps ({start_rps}) must be <= max_rps ({max_rps})"
            )));
        }
        if let Some(ceiling) = self.policy.guardrails.max_rate
            && max_rps > ceiling
        {
            return Err(McpToolError::guardrail(format!(
                "max_rps {max_rps} exceeds MCP startup ceiling {ceiling}"
            )));
        }
        let refine = input.refine.unwrap_or(true);
        let max_refine_steps: usize = if refine { 4 } else { 0 };
        if let Some(max_dur) = self.policy.guardrails.max_duration {
            // Match `run_capacity_ramp` step increment (`step_rps.max(1.0)`) and `+ 1e-6` boundary tolerance.
            let eff_step = step_rps.max(1.0);
            let discover_steps = ((((max_rps - start_rps) + 1e-6) / eff_step)
                .floor()
                .max(0.0) as u64)
                .saturating_add(1);
            let total_steps = discover_steps.saturating_add(max_refine_steps as u64);
            let total_est = u32::try_from(total_steps)
                .ok()
                .and_then(|s| step_duration.checked_mul(s));
            if total_est.is_none_or(|d| d > max_dur) {
                return Err(McpToolError::guardrail(format!(
                    "estimated ramp duration ({total_steps} steps x {step_duration:?}) exceeds MCP startup ceiling {max_dur:?}"
                )));
            }
        }

        let opts = RampOptions {
            start_rps,
            step_rps,
            factor: None,
            step_duration,
            max_rps,
            refine,
            max_refine_steps,
        };

        let report = run_capacity_ramp(&cfg, &plan, &opts, CancellationToken::new())
            .await
            .map_err(McpToolError::from_celer)?;
        serde_json::to_value(&report).map_err(|e| McpToolError::runtime(e.to_string()))
    }

    fn tool_compare(&self, args: Value) -> Result<Value, McpToolError> {
        let input: CompareToolInput = serde_json::from_value(args)
            .map_err(|e| McpToolError::invalid(format!("invalid arguments: {e}")))?;
        let store = self
            .policy
            .open_history()
            .map_err(McpToolError::from_celer)?;
        let (base, base_lbl) = store
            .load_report(&input.baseline)
            .map_err(McpToolError::from_celer)?;
        let (cand, cand_lbl) = store
            .load_report(&input.candidate)
            .map_err(McpToolError::from_celer)?;

        let opts = CompareOptions {
            threshold_pct: input.threshold_pct.unwrap_or(5.0),
            confidence: input.confidence.unwrap_or(0.95),
            ..CompareOptions::default()
        };
        let cmp = compare_reports(&base, &cand, base_lbl, cand_lbl, &opts);
        serde_json::to_value(&cmp).map_err(|e| McpToolError::runtime(e.to_string()))
    }

    fn tool_doctor(&self) -> Value {
        let logical_cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let physical_cores = core_affinity::get_core_ids()
            .map(|c| c.len())
            .unwrap_or(logical_cores);
        let port_range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
            .ok()
            .map(|s| s.trim().to_string());
        let tw_reuse = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_tw_reuse")
            .ok()
            .map(|s| s.trim().to_string());

        json!({
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "physical_cores": physical_cores,
            "logical_cores": logical_cores,
            "io_uring_supported": celer_engine::io_uring_backend::is_io_uring_supported(),
            "http3_compiled": celer_engine::http3_client::is_http3_compiled(),
            "ephemeral_port_range": port_range,
            "tcp_tw_reuse": tw_reuse,
            "mcp_guardrails": {
                "allow_hosts": self.policy.guardrails.allow_hosts,
                "max_rate": self.policy.guardrails.max_rate,
                "max_concurrency": self.policy.guardrails.max_concurrency,
                "max_duration_secs": self.policy.guardrails.max_duration.map(|d| d.as_secs()),
            }
        })
    }

    fn build_bounded_run(
        &self,
        input: &RunToolInput,
    ) -> Result<(RunConfig, ScenarioPlan), McpToolError> {
        let mut cfg = RunConfig {
            guardrails: self.policy.guardrails.clone(),
            redact_secrets: true, // ALWAYS forced on in MCP mode
            ..Default::default()
        };
        cfg.protocol.http2 = input.http2.unwrap_or(false);

        if let Some(ref w) = input.warmup {
            cfg.warmup = humantime::parse_duration(w)
                .map_err(|e| McpToolError::invalid(format!("invalid warmup '{w}': {e}")))?;
        }
        if let Some(n) = input.requests {
            cfg.max_requests = Some(n);
            cfg.duration = None;
        }
        if let Some(ref d) = input.duration {
            let dur = humantime::parse_duration(d)
                .map_err(|e| McpToolError::invalid(format!("invalid duration '{d}': {e}")))?;
            cfg.duration = if dur.is_zero() { None } else { Some(dur) };
        } else if cfg.max_requests.is_none() {
            cfg.duration = Some(Duration::from_secs(5));
        }

        if let Some(rate) = input.rate {
            cfg.load_model = LoadModel::OpenLoop {
                rate_rps: rate,
                distribution: ArrivalDistribution::Uniform,
                max_in_flight: input.concurrency.unwrap_or(50).max(1),
            };
        } else {
            cfg.load_model = LoadModel::ClosedLoop {
                concurrency: input.concurrency.unwrap_or(10).max(1),
                think_time: None,
            };
        }

        for expr in input.fail_if.clone().unwrap_or_default() {
            cfg.thresholds
                .push(ThresholdRule::parse(&expr).map_err(McpToolError::from_celer)?);
        }

        let plan = if let Some(ref yaml) = input.scenario_yaml {
            let plan = parse_yaml_workflow(yaml, None, cfg.protocol.keep_alive)
                .map_err(McpToolError::from_celer)?
                .plan;
            for feeder in &plan.feeders {
                validate_mcp_relative_path(&feeder.path, "scenario feeder path")?;
            }
            plan
        } else {
            let raw_url = input.url.as_deref().ok_or_else(|| {
                McpToolError::invalid("either 'url' or 'scenario_yaml' must be provided")
            })?;
            let url = Url::parse(raw_url)
                .map_err(|e| McpToolError::invalid(format!("invalid url '{raw_url}': {e}")))?;
            let method = http::Method::from_bytes(
                input
                    .method
                    .as_deref()
                    .unwrap_or("GET")
                    .to_ascii_uppercase()
                    .as_bytes(),
            )
            .map_err(|e| McpToolError::invalid(format!("invalid method: {e}")))?;
            let headers: Vec<(String, String)> = input
                .headers
                .clone()
                .unwrap_or_default()
                .into_iter()
                .collect();
            let body = input
                .body
                .as_ref()
                .map(|b| Bytes::from(b.clone().into_bytes()))
                .unwrap_or_default();
            ScenarioPlan::single_request(method, url, headers, body, cfg.protocol.keep_alive)
                .map_err(McpToolError::from_celer)?
        };

        let urls = plan.target_urls();
        cfg.guardrails
            .validate_pre_flight(&cfg, &urls)
            .map_err(McpToolError::from_celer)?;
        Ok((cfg, plan))
    }
}

/// MCP Response Hygiene (see ADR 0010):
/// Omits raw base64 histogram blobs from inline JSON while surfacing verdict fields at top level.
fn compact_mcp_report(
    report: &RunReport,
    report_path: Option<String>,
    history_id: Option<u64>,
) -> Value {
    let mut trimmed = report.clone();
    trimmed.latency.histogram_v2_b64 = None;
    trimmed.latency.co_histogram_v2_b64 = None;

    json!({
        "schema_version": trimmed.schema_version,
        "verdict_summary": trimmed.verdict.summary,
        "bottleneck_hint": trimmed.verdict.bottleneck_hint,
        "generator_saturated": trimmed.verdict.generator_saturated,
        "passed": trimmed.verdict.passed,
        "exit_code": trimmed.verdict.exit_code,
        "report_path": report_path,
        "history_id": history_id,
        "report": trimmed,
    })
}

#[derive(Debug, Serialize)]
struct McpToolError {
    code: &'static str,
    message: String,
}

impl McpToolError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn invalid(msg: impl Into<String>) -> Self {
        Self::new("InvalidArguments", msg)
    }

    fn guardrail(msg: impl Into<String>) -> Self {
        Self::new("GuardrailViolation", msg)
    }

    fn runtime(msg: impl Into<String>) -> Self {
        Self::new("RuntimeFailure", msg)
    }

    fn from_celer(err: CelerError) -> Self {
        match err {
            CelerError::GuardrailViolation(m) => Self::guardrail(m),
            CelerError::InvalidConfig(m) | CelerError::ParseError(m) => Self::invalid(m),
            other => Self::runtime(other.to_string()),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RunToolInput {
    url: Option<String>,
    method: Option<String>,
    headers: Option<BTreeMap<String, String>>,
    body: Option<String>,
    concurrency: Option<usize>,
    rate: Option<f64>,
    duration: Option<String>,
    requests: Option<u64>,
    warmup: Option<String>,
    http2: Option<bool>,
    fail_if: Option<Vec<String>>,
    scenario_yaml: Option<String>,
    report_path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PingToolInput {
    url: String,
    count: Option<u64>,
    http2: Option<bool>,
    headers: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct RampToolInput {
    url: String,
    start_rps: Option<f64>,
    step_rps: Option<f64>,
    step_duration: Option<String>,
    max_rps: Option<f64>,
    refine: Option<bool>,
    fail_if: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct CompareToolInput {
    baseline: String,
    candidate: String,
    threshold_pct: Option<f64>,
    confidence: Option<f64>,
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn jsonrpc_error(id: Value, code: i32, message: String) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "celer_dry_run",
            "description": "Validate benchmark plan, resolved engine, and safety guardrails with zero traffic.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string" },
                    "method": { "type": "string" },
                    "headers": { "type": "object" },
                    "body": { "type": "string" },
                    "rate": { "type": "number" },
                    "concurrency": { "type": "integer" },
                    "duration": { "type": "string" },
                    "scenario_yaml": { "type": "string" }
                }
            }
        },
        {
            "name": "celer_ping",
            "description": "Send 1-20 diagnostic HTTP probes and return per-phase waterfall timings (DNS/TCP/TLS/TTFB/Body).",
            "inputSchema": {
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string" },
                    "count": { "type": "integer", "minimum": 1, "maximum": 20 },
                    "http2": { "type": "boolean" },
                    "headers": { "type": "object" }
                }
            }
        },
        {
            "name": "celer_run",
            "description": "Execute a guardrail-bounded load test and return compact schema_version: 1 metrics, verdict, and bottleneck hint.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string" },
                    "method": { "type": "string" },
                    "headers": { "type": "object" },
                    "body": { "type": "string" },
                    "concurrency": { "type": "integer" },
                    "rate": { "type": "number" },
                    "duration": { "type": "string" },
                    "requests": { "type": "integer" },
                    "warmup": { "type": "string" },
                    "http2": { "type": "boolean" },
                    "fail_if": { "type": "array", "items": { "type": "string" } },
                    "scenario_yaml": { "type": "string" },
                    "report_path": { "type": "string" }
                }
            }
        },
        {
            "name": "celer_ramp",
            "description": "Discover max sustainable RPS and breaking point with optional binary-search refinement.",
            "inputSchema": {
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string" },
                    "start_rps": { "type": "number" },
                    "step_rps": { "type": "number" },
                    "step_duration": { "type": "string" },
                    "max_rps": { "type": "number" },
                    "refine": { "type": "boolean" },
                    "fail_if": { "type": "array", "items": { "type": "string" } }
                }
            }
        },
        {
            "name": "celer_compare",
            "description": "Statistical regression diff (Welch t-test, Mann-Whitney U, 95% bootstrap CIs) between two reports or @prev/@last.",
            "inputSchema": {
                "type": "object",
                "required": ["baseline", "candidate"],
                "properties": {
                    "baseline": { "type": "string" },
                    "candidate": { "type": "string" },
                    "threshold_pct": { "type": "number" },
                    "confidence": { "type": "number" }
                }
            }
        },
        {
            "name": "celer_doctor",
            "description": "Inspect host OS, core topology, ephemeral ports, and active MCP guardrail ceilings.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }
    ])
}

/// Validates that an MCP file path (`report_path` or YAML feeder path) is a safe relative path
/// confined within the current working directory, rejecting `..`, root/prefix components, and
/// symlinks pointing outside the workspace.
fn validate_mcp_relative_path(raw: &str, field_name: &str) -> Result<(), McpToolError> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(McpToolError::invalid(format!(
            "{field_name} must be a non-empty valid path"
        )));
    }
    let path = std::path::Path::new(raw);
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err(McpToolError::guardrail(format!(
                    "{field_name} must not contain '..' path traversal components"
                )));
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err(McpToolError::guardrail(format!(
                    "{field_name} must be a relative path (absolute paths are not permitted)"
                )));
            }
            _ => {}
        }
    }

    // Reject direct symlink targets and verify the nearest existing ancestor stays within cwd.
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(McpToolError::guardrail(format!(
            "{field_name} must not reference a symlink"
        )));
    }
    let cwd = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .map_err(|e| McpToolError::runtime(format!("failed to resolve working directory: {e}")))?;
    let mut ancestor = path;
    while !ancestor.exists() {
        match ancestor.parent() {
            Some(p) if !p.as_os_str().is_empty() => ancestor = p,
            _ => {
                ancestor = std::path::Path::new(".");
                break;
            }
        }
    }
    let canonical_ancestor = std::fs::canonicalize(ancestor).map_err(|e| {
        McpToolError::guardrail(format!(
            "failed to canonicalize ancestor for {field_name}: {e}"
        ))
    })?;
    if !canonical_ancestor.starts_with(&cwd) {
        return Err(McpToolError::guardrail(format!(
            "{field_name} resolves outside the current working directory"
        )));
    }
    Ok(())
}
