pub mod dns;
#[cfg(target_os = "linux")]
pub mod epoll_http1;
pub mod http3_client;
pub mod hyper_client;
pub mod io_uring_backend;
pub mod lean_http1;
pub mod lua_exec;
pub mod pacer;
pub mod ramp;
pub mod scenario_exec;
pub mod timed_io;
pub mod tls;
pub mod watchdog;

pub use ramp::{
    RampOptions, RampReport, RampStepResult, run_capacity_ramp, write_ramp_text_report,
};

use crate::dns::DnsCache;
use crate::hyper_client::{BatchedH2Event, CachedH2Sender, HyperConnection, SharedH2Connection};
use crate::lean_http1::{LazyTimeout, LeanConnection, LeanResponse};
use crate::pacer::Pacer;
use crate::tls::TlsContext;
use crate::watchdog::{SaturationWatchdog, WatchdogCounters};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use celer_core::{
    ArrivalDistribution, CelerError, CompiledRequest, EngineMode, LiveControl, LiveSnapshot,
    LoadEngine, LoadModel, MetricsSink, PhaseTimings, RequestSample, RunConfig, RunMetadata,
    RunReport, SampledRequestRecord, ScenarioPlan, StageUnit, TransportErrorKind, WorkerModel,
    redact_header_value, redact_url,
};
use celer_metrics::{
    MetricsAggregator, SnapshotConsumer, SnapshotProducer, WorkerMetrics, snapshot_channel,
};
use chrono::Utc;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Uri};
use quanta::Clock;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use tokio::task::LocalSet;
use tokio_util::sync::CancellationToken;

/// Primary Celer load generation engine implementing `celer_core::LoadEngine`.
#[derive(Debug, Default, Clone)]
pub struct CelerEngine;

impl CelerEngine {
    pub fn new() -> Self {
        Self
    }
}

/// Resolves `EngineMode::Auto` to a concrete transport engine (see ADR 0002).
pub fn resolve_engine_mode(
    config: &RunConfig,
    plan: &ScenarioPlan,
) -> Result<EngineMode, CelerError> {
    if config.protocol.http3 || config.engine_mode == EngineMode::Http3 {
        if http3_client::is_http3_compiled() {
            return Ok(EngineMode::Http3);
        }
        return Err(CelerError::InvalidConfig(
            "HTTP/3 (QUIC) requires compiling with `--features http3`".into(),
        ));
    }
    if config.worker_model == WorkerModel::IoUring
        && !cfg!(all(target_os = "linux", feature = "io-uring"))
    {
        return Err(CelerError::InvalidConfig(
            "Linux io_uring backend requires Linux and compiling with `--features io-uring`".into(),
        ));
    }

    match config.engine_mode {
        EngineMode::LeanHttp1 => {
            if config.protocol.http2 {
                return Err(CelerError::InvalidConfig(
                    "--engine lean cannot be combined with --http2; use --engine hyper or --engine auto"
                        .into(),
                ));
            }
            Ok(EngineMode::LeanHttp1)
        }
        EngineMode::Hyper => Ok(EngineMode::Hyper),
        EngineMode::Auto => {
            if config.protocol.http2
                || config.protocol.proxy.is_some()
                || !plan.is_static_fast_path_eligible()
            {
                Ok(EngineMode::Hyper)
            } else {
                Ok(EngineMode::LeanHttp1)
            }
        }
        EngineMode::Http3 => unreachable!(),
    }
}

/// Prepared immutable target details shared across all worker threads.
#[derive(Clone)]
struct PreparedTarget {
    base_url: url::Url,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    wire_req: Bytes,
    pipelined_wire: Bytes,
    pipeline_depth: usize,
    dns: Arc<DnsCache>,
    tls: Option<TlsContext>,
    #[cfg(feature = "http3")]
    h3_client_cfg: Option<quinn::ClientConfig>,
    #[cfg(feature = "http3")]
    h3_server_name: String,
}

impl CelerEngine {
    /// Runs the load engine while streaming every `RequestSample` to `sample_tx` (used by `celer attack`).
    pub async fn run_streaming(
        &self,
        config: &RunConfig,
        plan: &ScenarioPlan,
        sink: &dyn MetricsSink,
        control: &LiveControl,
        cancel: CancellationToken,
        sample_tx: tokio::sync::mpsc::UnboundedSender<RequestSample>,
    ) -> Result<RunReport, CelerError> {
        self.run_inner(config, plan, sink, control, cancel, Some(sample_tx))
            .await
    }

    async fn run_inner(
        &self,
        config: &RunConfig,
        plan: &ScenarioPlan,
        sink: &dyn MetricsSink,
        control: &LiveControl,
        cancel: CancellationToken,
        sample_tx: Option<tokio::sync::mpsc::UnboundedSender<RequestSample>>,
    ) -> Result<RunReport, CelerError> {
        // 1. Pre-flight guardrail validation BEFORE any DNS or socket I/O.
        let target_urls = plan.target_urls();
        if target_urls.is_empty() {
            return Err(CelerError::InvalidConfig(
                "scenario plan contains no target requests".into(),
            ));
        }
        config
            .guardrails
            .validate_pre_flight(config, &target_urls)?;

        // 1b. Route Lua 5.4 scripted runs directly to the isolated per-worker Lua executor.
        if plan.lua_script.is_some() {
            return lua_exec::run_lua_plan(config, plan, sink, control, cancel).await;
        }

        // 2. Resolve concrete engine mode.
        let engine_used = resolve_engine_mode(config, plan)?;

        // 2b. Route multi-step, weighted, feeder-backed, capture/assertion, or dynamic-template
        //     plans to the full scenario executor while keeping static single-URL runs on the
        //     zero-allocation fast path.
        let needs_scenario_runner = sample_tx.is_none()
            && (!plan.is_static_fast_path_eligible()
                || plan.scenarios.len() > 1
                || plan.scenarios.first().is_some_and(|s| s.steps.len() > 1)
                || !plan.feeders.is_empty());
        if needs_scenario_runner {
            return scenario_exec::run_scenario_plan(config, plan, sink, control, cancel).await;
        }

        // 3. Prepare static step & lock-free DNS + TLS contexts.
        let step = &plan.scenarios[0].steps[0];
        let url = step.url.clone();
        let method = Method::from_bytes(step.method.as_bytes()).map_err(|e| {
            CelerError::InvalidConfig(format!("invalid HTTP method '{}': {e}", step.method))
        })?;

        let needs_gzip_hdr = config.protocol.decompress
            && !step
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"));
        let wire_req = if needs_gzip_hdr {
            let mut h = step.headers.clone();
            h.push(("Accept-Encoding".to_string(), "gzip".to_string()));
            celer_core::build_http1_wire_request(
                &method,
                &url,
                &h,
                &step.body,
                config.protocol.keep_alive,
            )?
        } else {
            match &step.compiled {
                CompiledRequest::StaticWire(b) => b.clone(),
                _ => celer_core::build_http1_wire_request(
                    &method,
                    &url,
                    &step.headers,
                    &step.body,
                    config.protocol.keep_alive,
                )?,
            }
        };

        let pipeline_depth = config.protocol.pipeline.max(1);
        let pipelined_wire = if pipeline_depth > 1 {
            let mut buf = BytesMut::with_capacity(wire_req.len() * pipeline_depth);
            for _ in 0..pipeline_depth {
                buf.extend_from_slice(&wire_req);
            }
            buf.freeze()
        } else {
            wire_req.clone()
        };

        let is_h2_or_h3 = config.protocol.http2 || engine_used == EngineMode::Http3;
        let uri_str = if is_h2_or_h3 {
            url.as_str().to_string()
        } else {
            match url.query() {
                Some(q) => format!("{}?{q}", url.path()),
                None => {
                    if url.path().is_empty() {
                        "/".to_string()
                    } else {
                        url.path().to_string()
                    }
                }
            }
        };
        let uri: Uri = uri_str.parse().map_err(|e| {
            CelerError::InvalidConfig(format!("invalid request URI '{uri_str}': {e}"))
        })?;

        let mut headers = HeaderMap::new();
        if !is_h2_or_h3
            && let Some(host) = url.host_str()
        {
            let host_val = match url.port() {
                Some(p) => format!("{host}:{p}"),
                None => host.to_string(),
            };
            if let Ok(hv) = HeaderValue::from_str(&host_val) {
                headers.insert(http::header::HOST, hv);
            }
        }
        for (k, v) in &step.headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.append(hn, hv);
            }
        }
        if !config.protocol.keep_alive
            && !is_h2_or_h3
            && !headers.contains_key(http::header::CONNECTION)
        {
            headers.insert(http::header::CONNECTION, HeaderValue::from_static("close"));
        }
        if config.protocol.decompress && !headers.contains_key(http::header::ACCEPT_ENCODING) {
            headers.insert(
                http::header::ACCEPT_ENCODING,
                HeaderValue::from_static("gzip"),
            );
        }

        let dns = DnsCache::new(&url, &config.dns, &config.guardrails).await?;

        let tls = if url.scheme().eq_ignore_ascii_case("https") {
            let alpn = if config.protocol.http2 {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            } else {
                vec![b"http/1.1".to_vec()]
            };
            Some(TlsContext::build(&url, &config.tls, alpn)?)
        } else {
            None
        };

        #[cfg(feature = "http3")]
        let h3_client_cfg = if engine_used == EngineMode::Http3 {
            Some(http3_client::quic::build_h3_client_config(&config.tls)?)
        } else {
            None
        };
        #[cfg(feature = "http3")]
        let h3_server_name = config
            .tls
            .sni
            .clone()
            .or_else(|| url.host_str().map(str::to_string))
            .unwrap_or_else(|| "localhost".to_string())
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();

        let target = Arc::new(PreparedTarget {
            base_url: url.clone(),
            method,
            uri,
            headers,
            body: step.body.clone(),
            wire_req,
            pipelined_wire,
            pipeline_depth,
            dns,
            tls,
            #[cfg(feature = "http3")]
            h3_client_cfg,
            #[cfg(feature = "http3")]
            h3_server_name,
        });

        // 4. Determine worker thread count & physical CPU core affinities.
        let core_ids = core_affinity::get_core_ids().unwrap_or_default();
        let default_workers = core_ids
            .len()
            .max(std::thread::available_parallelism().map_or(1, |n| n.get()));
        let desired_workers = config.threads.unwrap_or(default_workers).max(1);

        // Cap workers to concurrency in closed-loop mode so we don't spawn idle OS threads.
        let worker_count = match &config.load_model {
            LoadModel::ClosedLoop { concurrency, .. } => desired_workers.min((*concurrency).max(1)),
            _ => desired_workers,
        };

        // 5. Launch background self-saturation watchdog.
        let watchdog_counters = Arc::new(WatchdogCounters::default());
        let watchdog_cancel = CancellationToken::new();
        let watchdog = SaturationWatchdog::spawn(
            worker_count,
            watchdog_counters.clone(),
            watchdog_cancel.clone(),
        );

        let started_at = Utc::now();
        let run_clock = Clock::new();
        let run_start_raw = run_clock.raw();

        // 6. Spawn thread-per-core pinned OS workers (each with its own `current_thread` Tokio runtime).
        let guardrail_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let mut handles = Vec::with_capacity(worker_count);
        let mut snap_consumers: Vec<SnapshotConsumer> = Vec::with_capacity(worker_count);

        #[cfg(target_os = "linux")]
        let epoll_addrs = if engine_used == EngineMode::LeanHttp1
            && target.tls.is_none()
            && sample_tx.is_none()
            && config.protocol.follow_redirects == 0
            && config.worker_model != WorkerModel::IoUring
            && matches!(
                config.load_model,
                LoadModel::ClosedLoop { think_time, .. }
                    if think_time.is_none_or(|tt| tt.min.is_zero())
            )
        {
            target.dns.cached_addrs()
        } else {
            None
        };

        for worker_idx in 0..worker_count {
            let core_id = if config.worker_model == WorkerModel::ThreadPerCore && core_ids.len() > 2
            {
                Some(core_ids[worker_idx % core_ids.len()])
            } else {
                None
            };
            let cfg = config.clone();
            let tgt = target.clone();
            let ctrl = control.clone();
            let tok = cancel.clone();
            let wd_counters = watchdog_counters.clone();
            let (snap_tx, snap_rx) = snapshot_channel(64);
            snap_consumers.push(snap_rx);
            let stx = sample_tx.clone();
            let g_err = guardrail_err.clone();

            #[cfg(target_os = "linux")]
            if let Some(ref addrs) = epoll_addrs
                && let LoadModel::ClosedLoop { concurrency, .. } = cfg.load_model
            {
                let base_vus = concurrency / worker_count;
                let rem_vus = concurrency % worker_count;
                let local_vus = if worker_idx < rem_vus {
                    base_vus + 1
                } else {
                    base_vus
                }
                .max(1);
                let worker_quota = cfg.max_requests.map(|total| {
                    let b = total / worker_count as u64;
                    let r = total % worker_count as u64;
                    if (worker_idx as u64) < r { b + 1 } else { b }
                });
                let epoll_cfg = epoll_http1::EpollHttp1Config {
                    worker_idx,
                    local_vus,
                    worker_quota,
                    addrs: addrs.clone(),
                    local_addrs: cfg.protocol.local_addrs.clone(),
                    wire_reqs: vec![tgt.wire_req.clone()],
                    pipelined_wire: tgt.pipelined_wire.clone(),
                    pipeline_depth: tgt.pipeline_depth,
                    keep_alive: cfg.protocol.keep_alive,
                    decompress: cfg.protocol.decompress,
                    record_phase_timings: cfg.record_phase_timings,
                    timeout: cfg.timeout,
                    warmup: cfg.warmup,
                    duration: cfg.duration.filter(|d| !d.is_zero()),
                    drain_timeout: cfg.drain_timeout,
                };
                let handle = std::thread::Builder::new()
                    .name(format!("celer-ep{worker_idx}"))
                    .spawn(move || {
                        if let Some(cid) = core_id {
                            let _ = core_affinity::set_for_current(cid);
                        }
                        epoll_http1::run_epoll_http1_worker(
                            epoll_cfg,
                            wd_counters,
                            tok,
                            Some(snap_tx),
                        )
                    })
                    .map_err(|e| {
                        CelerError::RuntimeFailure(format!("failed to spawn worker thread: {e}"))
                    })?;
                handles.push(handle);
                continue;
            }

            let handle = std::thread::Builder::new()
                .name(format!("celer-w{worker_idx}"))
                .spawn(move || {
                    if let Some(cid) = core_id {
                        let _ = core_affinity::set_for_current(cid);
                    }
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .max_io_events_per_tick(4096)
                        .build()
                        .expect("failed to build per-core current_thread runtime");
                    let local = LocalSet::new();
                    local.block_on(&rt, async move {
                        run_worker(
                            worker_idx,
                            worker_count,
                            engine_used,
                            cfg,
                            tgt,
                            ctrl,
                            tok,
                            wd_counters,
                            snap_tx,
                            stx,
                            g_err,
                        )
                        .await
                    })
                })
                .map_err(|e| {
                    CelerError::RuntimeFailure(format!("failed to spawn worker thread: {e}"))
                })?;
            handles.push(handle);
        }

        // Wait for all pinned worker threads while polling lock-free SPSC snapshots at 10 Hz for TUI/Prometheus.
        let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<Vec<WorkerMetrics>>();
        tokio::task::spawn_blocking(move || {
            let mut results = Vec::with_capacity(handles.len());
            for h in handles {
                if let Ok(m) = h.join() {
                    results.push(m);
                }
            }
            let _ = done_tx.send(results);
        });

        let mut poll_interval = tokio::time::interval(Duration::from_millis(100));
        poll_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut cum_requests = 0u64;
        let mut cum_errors = 0u64;
        let mut last_snap_raw = run_start_raw;

        let worker_metrics: Vec<WorkerMetrics> = loop {
            tokio::select! {
                res = &mut done_rx => {
                    break res.map_err(|e| CelerError::RuntimeFailure(format!("worker join error: {e}")))?;
                }
                _ = poll_interval.tick() => {
                    let mut interval_reqs = 0u64;
                    let mut active_conns = 0usize;
                    let mut max_p50 = 0u64;
                    let mut max_p95 = 0u64;
                    let mut max_p99 = 0u64;
                    let mut got_any = false;
                    for rx in &mut snap_consumers {
                        while let Ok(ws) = rx.pop() {
                            got_any = true;
                            interval_reqs += ws.delta_completed;
                            cum_requests += ws.delta_completed;
                            cum_errors += ws.delta_errors;
                            active_conns += ws.active_connections;
                            max_p50 = max_p50.max(ws.p50_ns);
                            max_p95 = max_p95.max(ws.p95_ns);
                            max_p99 = max_p99.max(ws.p99_ns);
                        }
                    }
                    if got_any {
                        let now_raw = run_clock.raw();
                        let dt_secs = (run_clock.delta_as_nanos(last_snap_raw, now_raw) as f64
                            / 1_000_000_000.0)
                            .max(1e-3);
                        last_snap_raw = now_raw;
                        let elapsed = run_clock.delta_as_nanos(run_start_raw, now_raw) as f64 / 1_000_000_000.0;
                        let live = LiveSnapshot {
                            elapsed_secs: elapsed,
                            total_requests: cum_requests,
                            interval_rps: interval_reqs as f64 / dt_secs,
                            error_count: cum_errors,
                            p50_ms: max_p50 as f64 / 1_000_000.0,
                            p95_ms: max_p95 as f64 / 1_000_000.0,
                            p99_ms: max_p99 as f64 / 1_000_000.0,
                            active_connections: active_conns,
                            generator_saturated: watchdog_counters.fd_exhaustion.load(std::sync::atomic::Ordering::Relaxed) > 0
                                || watchdog_counters.port_exhaustion.load(std::sync::atomic::Ordering::Relaxed) > 0,
                            ..Default::default()
                        };
                        sink.on_snapshot(&live);
                    }
                }
            }
        };

        if let Some(msg) = guardrail_err.lock().ok().and_then(|mut g| g.take()) {
            watchdog_cancel.cancel();
            let _ = watchdog.finish().await;
            return Err(CelerError::GuardrailViolation(msg));
        }

        watchdog_cancel.cancel();
        let wd_report = watchdog.finish().await;

        let total_elapsed_secs =
            run_clock.delta_as_nanos(run_start_raw, run_clock.raw()) as f64 / 1_000_000_000.0;
        let measured_secs = (total_elapsed_secs - config.warmup.as_secs_f64()).max(1e-6);
        let finished_at = Utc::now();

        let protocol_label = if engine_used == EngineMode::Http3 {
            "HTTP/3".to_string()
        } else if config.protocol.http2 {
            "HTTP/2".to_string()
        } else {
            "HTTP/1.1".to_string()
        };

        let metadata = RunMetadata {
            celer_version: env!("CARGO_PKG_VERSION").to_string(),
            started_at,
            finished_at,
            target: redact_url(&url, config.redact_secrets),
            method: step.method.clone(),
            protocol: protocol_label,
            engine_used,
            worker_model: config.worker_model,
            workers: worker_count,
            load_model: config.load_model.clone(),
            interrupted: cancel.is_cancelled(),
        };

        let mut saturation_reasons = wd_report.saturation_reasons;
        let mut report = MetricsAggregator::aggregate(
            &worker_metrics,
            metadata,
            measured_secs,
            wd_report.telemetry,
            control.bookmarks(),
            &config.thresholds,
            config.fail_on_saturation,
            {
                // Also flag sustained write backpressure > 20% if observed.
                let total_wb: u64 = worker_metrics.iter().map(|w| w.write_would_block).sum();
                let total_wa: u64 = worker_metrics.iter().map(|w| w.write_attempts).sum();
                if total_wa > 100 && (total_wb as f64 / total_wa as f64) > 0.20 {
                    saturation_reasons.push(format!(
                        "NIC write backpressure ratio ({:.1}%) exceeded 20% threshold",
                        (total_wb as f64 / total_wa as f64) * 100.0
                    ));
                }
                saturation_reasons
            },
        );

        // Populate redacted slow/failed sampled requests for HTML & TUI inspector.
        let safe_url = redact_url(&url, config.redact_secrets);
        let safe_headers: Vec<(String, String)> = step
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), redact_header_value(k, v, config.redact_secrets)))
            .collect();
        for w in &worker_metrics {
            for sr in &w.recent_failures {
                if report.sampled_requests.len() >= 256 {
                    break;
                }
                report.sampled_requests.push(SampledRequestRecord {
                    request_id: sr.request_id,
                    method: step.method.clone(),
                    url: safe_url.clone(),
                    headers: safe_headers.clone(),
                    status_code: sr.status_code,
                    latency_ms: sr.latency_ns as f64 / 1_000_000.0,
                    error: sr.error,
                    phases: sr.phases,
                    body_preview: None,
                });
            }
        }

        Ok(report)
    }
}

#[async_trait]
impl LoadEngine for CelerEngine {
    async fn run(
        &self,
        config: &RunConfig,
        plan: &ScenarioPlan,
        sink: &dyn MetricsSink,
        control: &LiveControl,
        cancel: CancellationToken,
    ) -> Result<RunReport, CelerError> {
        self.run_inner(config, plan, sink, control, cancel, None)
            .await
    }
}

/// Executes a single diagnostic probe request for `celer ping`, returning the full `RequestSample`.
pub async fn run_single_ping_probe(
    config: &RunConfig,
    plan: &ScenarioPlan,
    request_id: u64,
) -> Result<RequestSample, CelerError> {
    let urls = plan.target_urls();
    config.guardrails.validate_pre_flight(config, &urls)?;
    let engine_used = resolve_engine_mode(config, plan)?;
    let step = &plan.scenarios[0].steps[0];
    let url = &step.url;
    let method = Method::from_bytes(step.method.as_bytes()).map_err(|e| {
        CelerError::InvalidConfig(format!("invalid HTTP method '{}': {e}", step.method))
    })?;
    let wire_req = celer_core::build_http1_wire_request(
        &method,
        url,
        &step.headers,
        &step.body,
        false, // Fresh connection per ping probe to show full DNS/TCP/TLS waterfall
    )?;

    let dns = DnsCache::new(url, &config.dns, &config.guardrails).await?;
    let tls = if url.scheme().eq_ignore_ascii_case("https") {
        let alpn = if config.protocol.http2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        Some(TlsContext::build(url, &config.tls, alpn)?)
    } else {
        None
    };

    let clock = Clock::new();
    let counters = Arc::new(WatchdogCounters::default());
    let t0 = clock.raw();

    let result = match engine_used {
        EngineMode::LeanHttp1 => {
            let mut conn = LeanConnection::new(
                dns,
                tls,
                config.protocol.local_addrs.clone(),
                counters,
                false,
                true,
            );
            conn.execute(&wire_req, config.timeout, &clock).await
        }
        _ => {
            let local = LocalSet::new();
            let uri: Uri = url
                .as_str()
                .parse()
                .map_err(|e| CelerError::InvalidConfig(format!("invalid URI: {e}")))?;
            let mut headers = HeaderMap::new();
            for (k, v) in &step.headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    headers.append(hn, hv);
                }
            }
            let mut conn = HyperConnection::new(
                dns,
                tls,
                config.protocol.clone(),
                config.protocol.local_addrs.clone(),
                counters,
                true,
            );
            local
                .run_until(conn.execute(
                    &method,
                    &uri,
                    &headers,
                    &step.body,
                    config.timeout,
                    &clock,
                ))
                .await
        }
    };

    match result {
        Ok(resp) => Ok(RequestSample {
            request_id,
            step_name: Some(step.name.clone()),
            scheduled_at_ns: 0,
            sent_at_ns: 0,
            completed_at_ns: resp.raw_latency_ns,
            phases: resp.phases,
            status_code: Some(resp.status_code),
            bytes_sent: resp.bytes_sent,
            bytes_received: resp.bytes_received,
            error: None,
            assertions_passed: true,
            failed_assertions: Vec::new(),
        }),
        Err((kind, phases, elapsed_ns)) => {
            let _ = t0;
            Ok(RequestSample {
                request_id,
                step_name: Some(step.name.clone()),
                scheduled_at_ns: 0,
                sent_at_ns: 0,
                completed_at_ns: elapsed_ns,
                phases,
                status_code: None,
                bytes_sent: 0,
                bytes_received: 0,
                error: Some(kind),
                assertions_passed: false,
                failed_assertions: Vec::new(),
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_worker(
    worker_idx: usize,
    worker_count: usize,
    engine_used: EngineMode,
    config: RunConfig,
    target: Arc<PreparedTarget>,
    control: LiveControl,
    external_cancel: CancellationToken,
    watchdog_counters: Arc<WatchdogCounters>,
    mut snap_tx: SnapshotProducer,
    sample_tx: Option<tokio::sync::mpsc::UnboundedSender<RequestSample>>,
    guardrail_err: Arc<Mutex<Option<String>>>,
) -> WorkerMetrics {
    let clock = Clock::new();
    let is_open_loop = matches!(
        config.load_model,
        LoadModel::OpenLoop { .. }
            | LoadModel::Staged {
                mode: StageUnit::Rps,
                ..
            }
    );
    let enable_co = is_open_loop && config.co_correction;

    let effective_duration = match &config.load_model {
        LoadModel::Staged { stages, .. } => {
            let sum: Duration = stages.iter().map(|s| s.duration).sum();
            Some(sum)
        }
        _ => config.duration.filter(|d| !d.is_zero()),
    };

    let expected_secs = effective_duration.map_or(60, |d| d.as_secs() as usize);
    let metrics = Rc::new(RefCell::new(WorkerMetrics::new(
        worker_idx,
        enable_co,
        expected_secs,
    )));

    // Partition `-n <TOTAL>` evenly across workers (zero atomic counter contention on hot path).
    let worker_quota: Option<u64> = config.max_requests.map(|total| {
        let base = total / worker_count as u64;
        let rem = total % worker_count as u64;
        if (worker_idx as u64) < rem {
            base + 1
        } else {
            base
        }
    });

    // Dispatch cancellation token fires when duration expires or external Ctrl-C arrives.
    let dispatch_stop = CancellationToken::new();
    let stop_flag = Rc::new(std::cell::Cell::new(false));
    {
        let sf = stop_flag.clone();
        let ds = dispatch_stop.clone();
        tokio::task::spawn_local(async move {
            ds.cancelled().await;
            sf.set(true);
        });
    }
    let stop_for_ext = dispatch_stop.clone();
    let ext_clone = external_cancel.clone();
    tokio::task::spawn_local(async move {
        ext_clone.cancelled().await;
        stop_for_ext.cancel();
    });

    // Handle warmup phase boundary cleanly.
    let warmup_active = Rc::new(std::cell::Cell::new(!config.warmup.is_zero()));
    let measure_start_raw = Rc::new(std::cell::Cell::new(clock.raw()));
    let current_elapsed_secs = Rc::new(std::cell::Cell::new(0usize));

    // Spawn 100ms off-hot-path SPSC snapshot publisher for TUI/Prometheus.
    let snap_handle = {
        let m_snap = metrics.clone();
        let ms_snap = measure_start_raw.clone();
        let es_snap = current_elapsed_secs.clone();
        let clk_snap = clock.clone();
        let stop_snap = dispatch_stop.clone();
        tokio::task::spawn_local(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(250));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = stop_snap.cancelled() => break,
                    _ = ticker.tick() => {
                        let elapsed_ns = clk_snap.delta_as_nanos(ms_snap.get(), clk_snap.raw());
                        es_snap.set((elapsed_ns / 1_000_000_000) as usize);
                        m_snap.borrow_mut().publish_snapshot(&mut snap_tx, elapsed_ns, 1);
                    }
                }
            }
        })
    };

    let warmup_handle = if !config.warmup.is_zero() {
        let m_clone = metrics.clone();
        let wa_clone = warmup_active.clone();
        let ms_clone = measure_start_raw.clone();
        let es_clone = current_elapsed_secs.clone();
        let clk = clock.clone();
        let warmup_dur = config.warmup;
        let stop_tok = dispatch_stop.clone();
        Some(tokio::task::spawn_local(async move {
            tokio::select! {
                _ = stop_tok.cancelled() => return,
                _ = tokio::time::sleep(warmup_dur) => {}
            }
            m_clone.borrow_mut().reset();
            ms_clone.set(clk.raw());
            es_clone.set(0);
            wa_clone.set(false);
        }))
    } else {
        None
    };

    if let Some(dur) = effective_duration {
        let total_wait = config.warmup + dur;
        let stop_tok = dispatch_stop.clone();
        tokio::task::spawn_local(async move {
            tokio::select! {
                _ = stop_tok.cancelled() => {}
                _ = tokio::time::sleep(total_wait) => {
                    stop_tok.cancel();
                }
            }
        });
    }

    // Dispatch according to LoadModel.
    match &config.load_model {
        LoadModel::ClosedLoop {
            concurrency,
            think_time,
        } => {
            let base_vus = *concurrency / worker_count;
            let rem_vus = *concurrency % worker_count;
            let local_vus = if worker_idx < rem_vus {
                base_vus + 1
            } else {
                base_vus
            }
            .max(1);

            let shared_cfg = Rc::new(config.clone());
            let mut vu_handles = Vec::with_capacity(local_vus);
            for vu_idx in 0..local_vus {
                let vu_quota = worker_quota.map(|q| {
                    let b = q / local_vus as u64;
                    let r = q % local_vus as u64;
                    if (vu_idx as u64) < r { b + 1 } else { b }
                });
                let m = metrics.clone();
                let wa = warmup_active.clone();
                let ms = measure_start_raw.clone();
                let es = current_elapsed_secs.clone();
                let sf = stop_flag.clone();
                let cfg = shared_cfg.clone();
                let tgt = target.clone();
                let clk = clock.clone();
                let stop = dispatch_stop.clone();
                let wd = watchdog_counters.clone();
                let tt = *think_time;
                let stx = sample_tx.clone();
                let g_err = guardrail_err.clone();

                vu_handles.push(tokio::task::spawn_local(async move {
                    run_closed_loop_vu(
                        engine_used,
                        vu_quota,
                        tt,
                        cfg,
                        tgt,
                        clk,
                        stop,
                        sf,
                        wd,
                        m,
                        wa,
                        ms,
                        es,
                        stx,
                        g_err,
                    )
                    .await;
                }));
            }

            // Wait for VUs to finish, enforcing `--drain-timeout` after dispatch stops.
            drain_handles(vu_handles, &dispatch_stop, config.drain_timeout, &metrics).await;
        }
        LoadModel::OpenLoop {
            rate_rps,
            distribution,
            max_in_flight,
        } => {
            let local_max_inflight = ((*max_in_flight) / worker_count).max(1);
            run_open_loop_worker(
                worker_idx,
                worker_count,
                engine_used,
                *rate_rps,
                *distribution,
                local_max_inflight,
                None,
                worker_quota,
                &config,
                &target,
                &clock,
                &control,
                &dispatch_stop,
                &watchdog_counters,
                &metrics,
                &warmup_active,
                &measure_start_raw,
                &sample_tx,
                &guardrail_err,
            )
            .await;
        }
        LoadModel::Staged { stages, mode } => match mode {
            StageUnit::Rps => {
                let max_rps = stages.iter().map(|s| s.target).fold(1.0f64, f64::max);
                let local_max_inflight = ((max_rps as usize).max(64) / worker_count).max(16);
                run_open_loop_worker(
                    worker_idx,
                    worker_count,
                    engine_used,
                    max_rps,
                    ArrivalDistribution::Uniform,
                    local_max_inflight,
                    Some(stages.clone()),
                    worker_quota,
                    &config,
                    &target,
                    &clock,
                    &control,
                    &dispatch_stop,
                    &watchdog_counters,
                    &metrics,
                    &warmup_active,
                    &measure_start_raw,
                    &sample_tx,
                    &guardrail_err,
                )
                .await;
            }
            StageUnit::VirtualUsers => {
                let peak_vus = stages
                    .iter()
                    .map(|s| s.target as usize)
                    .max()
                    .unwrap_or(1)
                    .max(1);
                let local_vus = (peak_vus / worker_count).max(1);
                let shared_cfg = Rc::new(config.clone());
                let mut vu_handles = Vec::with_capacity(local_vus);
                for _ in 0..local_vus {
                    let m = metrics.clone();
                    let wa = warmup_active.clone();
                    let ms = measure_start_raw.clone();
                    let es = current_elapsed_secs.clone();
                    let sf = stop_flag.clone();
                    let cfg = shared_cfg.clone();
                    let tgt = target.clone();
                    let clk = clock.clone();
                    let stop = dispatch_stop.clone();
                    let wd = watchdog_counters.clone();
                    let stx = sample_tx.clone();
                    let g_err = guardrail_err.clone();
                    vu_handles.push(tokio::task::spawn_local(async move {
                        run_closed_loop_vu(
                            engine_used,
                            None,
                            None,
                            cfg,
                            tgt,
                            clk,
                            stop,
                            sf,
                            wd,
                            m,
                            wa,
                            ms,
                            es,
                            stx,
                            g_err,
                        )
                        .await;
                    }));
                }
                drain_handles(vu_handles, &dispatch_stop, config.drain_timeout, &metrics).await;
            }
        },
        LoadModel::CapacityRamp { start_rps, .. } => {
            let local_max_inflight = 256usize;
            run_open_loop_worker(
                worker_idx,
                worker_count,
                engine_used,
                *start_rps,
                ArrivalDistribution::Uniform,
                local_max_inflight,
                None,
                worker_quota,
                &config,
                &target,
                &clock,
                &control,
                &dispatch_stop,
                &watchdog_counters,
                &metrics,
                &warmup_active,
                &measure_start_raw,
                &sample_tx,
                &guardrail_err,
            )
            .await;
        }
    }

    snap_handle.abort();
    let _ = snap_handle.await;

    if let Some(wh) = warmup_handle {
        wh.abort();
        let _ = wh.await;
    }

    Rc::try_unwrap(metrics)
        .unwrap_or_else(|_| panic!("all local tasks drained before unwrapping WorkerMetrics"))
        .into_inner()
}

#[allow(clippy::too_many_arguments)]
async fn run_closed_loop_vu(
    engine_used: EngineMode,
    quota: Option<u64>,
    think_time: Option<celer_core::ThinkTime>,
    config: Rc<RunConfig>,
    target: Arc<PreparedTarget>,
    clock: Clock,
    stop: CancellationToken,
    stop_flag: Rc<std::cell::Cell<bool>>,
    watchdog_counters: Arc<WatchdogCounters>,
    metrics: Rc<RefCell<WorkerMetrics>>,
    warmup_active: Rc<std::cell::Cell<bool>>,
    measure_start_raw: Rc<std::cell::Cell<u64>>,
    current_elapsed_secs: Rc<std::cell::Cell<usize>>,
    sample_tx: Option<tokio::sync::mpsc::UnboundedSender<RequestSample>>,
    guardrail_err: Arc<Mutex<Option<String>>>,
) {
    let mut sent = 0u64;
    let pipeline = target.pipeline_depth;
    let mut pipe_out: Vec<Option<LeanResponse>> = if pipeline > 1 { vec![None; pipeline] } else { Vec::new() };

    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if config.worker_model == WorkerModel::IoUring
        && engine_used == EngineMode::LeanHttp1
        && target.tls.is_none()
        && io_uring_backend::linux::probe_io_uring_available()
        && let Ok(mut ring_conn) = io_uring_backend::linux::IoUringConnection::new()
    {
        if let Ok((addr, _)) = target.dns.resolve(&clock).await {
            let dur_ns = config
                .duration
                .filter(|d| !d.is_zero())
                .map(|d| (d + config.warmup).as_nanos() as u64);
            let loop_start_raw = clock.raw();
            loop {
                if stop_flag.get() {
                    break;
                }
                if let Some(limit_ns) = dur_ns
                    && clock.delta_as_nanos(loop_start_raw, clock.raw()) >= limit_ns
                {
                    stop_flag.set(true);
                    break;
                }
                if let Some(q) = quota
                    && sent >= q
                {
                    break;
                }
                match ring_conn.execute(addr, &target.wire_req, config.timeout, &clock) {
                    Ok((status, b_sent, b_recv, phases, lat_ns)) => {
                        sent += 1;
                        if !warmup_active.get() {
                            let completed_ns =
                                clock.delta_as_nanos(measure_start_raw.get(), clock.raw());
                            let elapsed_s = (completed_ns / 1_000_000_000) as usize;
                            metrics.borrow_mut().record_success(
                                status,
                                lat_ns,
                                None,
                                None,
                                &phases,
                                b_sent,
                                b_recv,
                                elapsed_s,
                                config.record_phase_timings,
                            );
                        }
                    }
                    Err((kind, phases, elapsed_ns)) => {
                        sent += 1;
                        if !warmup_active.get() {
                            metrics
                                .borrow_mut()
                                .record_error(sent, kind, elapsed_ns, &phases);
                        }
                    }
                }
                // Yield periodically so LocalSet timers, snapshots, and sibling VUs never starve.
                if (sent & 63) == 0 {
                    tokio::task::yield_now().await;
                }
            }
            return;
        }
    }

    match engine_used {
        EngineMode::LeanHttp1 => {
            let mut conn = LeanConnection::new(
                target.dns.clone(),
                target.tls.clone(),
                config.protocol.local_addrs.clone(),
                watchdog_counters.clone(),
                config.protocol.keep_alive,
                config.record_phase_timings,
            );
            let follow_redirects = config.protocol.follow_redirects;
            if follow_redirects > 0 {
                conn.set_capture_redirect(true);
            }
            if config.protocol.decompress {
                conn.set_decompress(true);
            }
            let mut redir_wire_cache: Vec<CachedRedirectHop> = Vec::new();

            loop {
                if stop_flag.get() {
                    break;
                }
                if let Some(q) = quota
                    && sent >= q
                {
                    break;
                }

                if pipeline > 1 {
                    let rem = quota.map_or(pipeline, |q| (q - sent).min(pipeline as u64) as usize);
                    if rem == pipeline {
                        pipe_out.fill(None);
                        match conn
                            .execute_pipeline(
                                &target.pipelined_wire,
                                target.wire_req.len() as u64,
                                pipeline,
                                config.timeout,
                                &clock,
                                &mut pipe_out,
                            )
                            .await
                        {
                            Ok(count) => {
                                sent += count as u64;
                                if !warmup_active.get() {
                                    let batch_end_raw = pipe_out
                                        .iter()
                                        .take(count)
                                        .flatten()
                                        .last()
                                        .map_or_else(|| clock.raw(), |r| r.completed_raw);
                                    let elapsed_s = (clock
                                        .delta_as_nanos(measure_start_raw.get(), batch_end_raw)
                                        / 1_000_000_000)
                                        as usize;
                                    let mut m = metrics.borrow_mut();
                                    for resp in pipe_out.iter().take(count).flatten() {
                                        m.record_success(
                                            resp.status_code,
                                            resp.raw_latency_ns,
                                            None,
                                            None,
                                            &resp.phases,
                                            resp.bytes_sent,
                                            resp.bytes_received,
                                            elapsed_s,
                                            config.record_phase_timings,
                                        );
                                    }
                                }
                            }
                            Err((kind, phases, elapsed_ns)) => {
                                sent += 1;
                                if !warmup_active.get() {
                                    metrics
                                        .borrow_mut()
                                        .record_error(sent, kind, elapsed_ns, &phases);
                                }
                            }
                        }
                        continue;
                    }
                }

                let lean_outcome = if follow_redirects > 0 {
                    execute_lean_with_redirects(
                        &mut conn,
                        &target,
                        &config,
                        &watchdog_counters,
                        &clock,
                        &mut redir_wire_cache,
                    )
                    .await
                } else {
                    conn.execute(&target.wire_req, config.timeout, &clock)
                        .await
                        .map_err(RedirectExecError::Transport)
                };
                match lean_outcome {
                    Ok(resp) => {
                        sent += 1;
                        if !warmup_active.get() {
                            let elapsed_s = current_elapsed_secs.get();
                            metrics.borrow_mut().record_success(
                                resp.status_code,
                                resp.raw_latency_ns,
                                None,
                                None,
                                &resp.phases,
                                resp.bytes_sent,
                                resp.bytes_received,
                                elapsed_s,
                                config.record_phase_timings,
                            );
                            if let Some(ref tx) = sample_tx {
                                let completed_ns = clock
                                    .delta_as_nanos(measure_start_raw.get(), resp.completed_raw);
                                let _ = tx.send(RequestSample {
                                    request_id: sent,
                                    step_name: None,
                                    scheduled_at_ns: completed_ns
                                        .saturating_sub(resp.raw_latency_ns),
                                    sent_at_ns: completed_ns.saturating_sub(resp.raw_latency_ns),
                                    completed_at_ns: completed_ns,
                                    phases: resp.phases,
                                    status_code: Some(resp.status_code),
                                    bytes_sent: resp.bytes_sent,
                                    bytes_received: resp.bytes_received,
                                    error: None,
                                    assertions_passed: true,
                                    failed_assertions: Vec::new(),
                                });
                            }
                        }
                    }
                    Err(RedirectExecError::GuardrailViolation(msg)) => {
                        if let Ok(mut g) = guardrail_err.lock() {
                            *g = Some(format!("redirect blocked: {msg}"));
                        }
                        stop.cancel();
                        break;
                    }
                    Err(RedirectExecError::Transport((kind, phases, elapsed_ns))) => {
                        sent += 1;
                        if !warmup_active.get() {
                            metrics
                                .borrow_mut()
                                .record_error(sent, kind, elapsed_ns, &phases);
                        }
                    }
                }

                if let Some(tt) = think_time
                    && !tt.min.is_zero()
                {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep(tt.min) => {}
                    }
                }
            }
        }
        _ if config.protocol.http2 => {
            let h2_streams = config.protocol.h2_max_concurrent_streams.max(1);
            let conn = Rc::new(SharedH2Connection::new(
                target.dns.clone(),
                target.tls.clone(),
                config.protocol.clone(),
                config.protocol.local_addrs.clone(),
                watchdog_counters,
                config.record_phase_timings,
            ));

            // Fast single-task batched multiplexer when no per-request think_time is configured.
            if think_time.is_none_or(|tt| tt.min.is_zero()) {
                conn.run_batched_closed_loop(
                    h2_streams,
                    quota,
                    &target.method,
                    &target.uri,
                    &target.headers,
                    &target.body,
                    config.timeout,
                    &clock,
                    &stop,
                    |evt| match evt {
                        BatchedH2Event::Ok {
                            req_id,
                            resp,
                            redirect_location,
                        } => {
                            if let Some(loc) = redirect_location
                                && let Ok(next_url) = target.base_url.join(&loc)
                                && let Err(CelerError::GuardrailViolation(msg)) =
                                    config.guardrails.validate_url(&next_url)
                            {
                                if let Ok(mut g) = guardrail_err.lock() {
                                    *g = Some(format!("redirect blocked: {msg}"));
                                }
                                stop.cancel();
                                return false;
                            }
                            if !warmup_active.get() {
                                let elapsed_s = current_elapsed_secs.get();
                                metrics.borrow_mut().record_success(
                                    resp.status_code,
                                    resp.raw_latency_ns,
                                    None,
                                    None,
                                    &resp.phases,
                                    resp.bytes_sent,
                                    resp.bytes_received,
                                    elapsed_s,
                                    config.record_phase_timings,
                                );
                                if let Some(ref tx) = sample_tx {
                                    let completed_ns = clock.delta_as_nanos(
                                        measure_start_raw.get(),
                                        resp.completed_raw,
                                    );
                                    let _ = tx.send(RequestSample {
                                        request_id: req_id,
                                        step_name: None,
                                        scheduled_at_ns: completed_ns
                                            .saturating_sub(resp.raw_latency_ns),
                                        sent_at_ns: completed_ns
                                            .saturating_sub(resp.raw_latency_ns),
                                        completed_at_ns: completed_ns,
                                        phases: resp.phases,
                                        status_code: Some(resp.status_code),
                                        bytes_sent: resp.bytes_sent,
                                        bytes_received: resp.bytes_received,
                                        error: None,
                                        assertions_passed: true,
                                        failed_assertions: Vec::new(),
                                    });
                                }
                            }
                            true
                        }
                        BatchedH2Event::Err {
                            req_id,
                            kind,
                            phases,
                            elapsed_ns,
                        } => {
                            if !warmup_active.get() {
                                metrics
                                    .borrow_mut()
                                    .record_error(req_id, kind, elapsed_ns, &phases);
                            }
                            true
                        }
                    },
                )
                .await;
                return;
            }

            let shared_sent = Rc::new(std::cell::Cell::new(0u64));
            let cfg_rc = config;
            let mut stream_handles = Vec::with_capacity(h2_streams);

            for _ in 0..h2_streams {
                let conn = conn.clone();
                let sent_counter = shared_sent.clone();
                let cfg = cfg_rc.clone();
                let tgt = target.clone();
                let clk = clock.clone();
                let stop_tok = stop.clone();
                let m = metrics.clone();
                let wa = warmup_active.clone();
                let ms = measure_start_raw.clone();
                let stx = sample_tx.clone();
                let g_err = guardrail_err.clone();

                stream_handles.push(tokio::task::spawn_local(async move {
                    let mut cached_sender: Option<CachedH2Sender> = None;
                    let mut timer = LazyTimeout::new();
                    loop {
                        if stop_tok.is_cancelled() {
                            break;
                        }
                        let req_id = if let Some(q) = quota {
                            let cur = sent_counter.get();
                            if cur >= q {
                                break;
                            }
                            sent_counter.set(cur + 1);
                            cur + 1
                        } else {
                            let cur = sent_counter.get() + 1;
                            sent_counter.set(cur);
                            cur
                        };

                        match conn
                            .execute_cached(
                                &mut cached_sender,
                                &mut timer,
                                &tgt.method,
                                &tgt.uri,
                                &tgt.headers,
                                &tgt.body,
                                cfg.timeout,
                                &clk,
                            )
                            .await
                        {
                            Ok((resp, redirect_loc)) => {
                                if let Some(loc) = redirect_loc
                                    && let Ok(next_url) = tgt.base_url.join(&loc)
                                    && let Err(CelerError::GuardrailViolation(msg)) =
                                        cfg.guardrails.validate_url(&next_url)
                                {
                                    if let Ok(mut g) = g_err.lock() {
                                        *g = Some(format!("redirect blocked: {msg}"));
                                    }
                                    stop_tok.cancel();
                                    break;
                                }
                                if !wa.get() {
                                    let completed_ns =
                                        clk.delta_as_nanos(ms.get(), resp.completed_raw);
                                    let elapsed_s = (completed_ns / 1_000_000_000) as usize;
                                    m.borrow_mut().record_success(
                                        resp.status_code,
                                        resp.raw_latency_ns,
                                        None,
                                        None,
                                        &resp.phases,
                                        resp.bytes_sent,
                                        resp.bytes_received,
                                        elapsed_s,
                                        cfg.record_phase_timings,
                                    );
                                    if let Some(ref tx) = stx {
                                        let _ = tx.send(RequestSample {
                                            request_id: req_id,
                                            step_name: None,
                                            scheduled_at_ns: completed_ns
                                                .saturating_sub(resp.raw_latency_ns),
                                            sent_at_ns: completed_ns
                                                .saturating_sub(resp.raw_latency_ns),
                                            completed_at_ns: completed_ns,
                                            phases: resp.phases,
                                            status_code: Some(resp.status_code),
                                            bytes_sent: resp.bytes_sent,
                                            bytes_received: resp.bytes_received,
                                            error: None,
                                            assertions_passed: true,
                                            failed_assertions: Vec::new(),
                                        });
                                    }
                                }
                            }
                            Err((kind, phases, elapsed_ns)) => {
                                if !wa.get() {
                                    m.borrow_mut()
                                        .record_error(req_id, kind, elapsed_ns, &phases);
                                }
                            }
                        }

                        if let Some(tt) = think_time
                            && !tt.min.is_zero()
                        {
                            tokio::select! {
                                _ = stop_tok.cancelled() => break,
                                _ = tokio::time::sleep(tt.min) => {}
                            }
                        }
                    }
                }));
            }

            for h in stream_handles {
                let _ = h.await;
            }
        }
        #[cfg(feature = "http3")]
        EngineMode::Http3 => {
            let Some(h3_cfg) = target.h3_client_cfg.clone() else {
                return;
            };
            let mut conn = http3_client::quic::H3Connection::new(
                target.dns.clone(),
                target.h3_server_name.clone(),
                h3_cfg,
                config.protocol.keep_alive,
            );
            loop {
                if stop_flag.get() {
                    break;
                }
                if let Some(q) = quota
                    && sent >= q
                {
                    break;
                }
                match conn
                    .execute(
                        &target.method,
                        &target.uri,
                        &target.headers,
                        &target.body,
                        config.timeout,
                        &clock,
                    )
                    .await
                {
                    Ok(resp) => {
                        sent += 1;
                        if !warmup_active.get() {
                            let elapsed_s = current_elapsed_secs.get();
                            metrics.borrow_mut().record_success(
                                resp.status_code,
                                resp.raw_latency_ns,
                                None,
                                None,
                                &resp.phases,
                                resp.bytes_sent,
                                resp.bytes_received,
                                elapsed_s,
                                config.record_phase_timings,
                            );
                        }
                    }
                    Err((kind, phases, lat_ns)) => {
                        sent += 1;
                        if !warmup_active.get() {
                            metrics.borrow_mut().record_error(sent, kind, lat_ns, &phases);
                        }
                    }
                }
                if let Some(tt) = think_time
                    && !tt.min.is_zero()
                {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep(tt.min) => {}
                    }
                }
            }
        }
        _ => {
            let mut conn = HyperConnection::new(
                target.dns.clone(),
                target.tls.clone(),
                config.protocol.clone(),
                config.protocol.local_addrs.clone(),
                watchdog_counters.clone(),
                config.record_phase_timings,
            );
            loop {
                if stop_flag.get() {
                    break;
                }
                if let Some(q) = quota
                    && sent >= q
                {
                    break;
                }
                let exec_res = if config.protocol.follow_redirects > 0 {
                    execute_hyper_with_redirects(
                        &mut conn,
                        &target,
                        &config,
                        &watchdog_counters,
                        &clock,
                    )
                    .await
                } else {
                    conn.execute(
                        &target.method,
                        &target.uri,
                        &target.headers,
                        &target.body,
                        config.timeout,
                        &clock,
                    )
                    .await
                    .map_err(RedirectExecError::Transport)
                };
                match exec_res {
                    Ok(resp) => {
                        sent += 1;
                        if !warmup_active.get() {
                            let elapsed_s = current_elapsed_secs.get();
                            metrics.borrow_mut().record_success(
                                resp.status_code,
                                resp.raw_latency_ns,
                                None,
                                None,
                                &resp.phases,
                                resp.bytes_sent,
                                resp.bytes_received,
                                elapsed_s,
                                config.record_phase_timings,
                            );
                            if let Some(ref tx) = sample_tx {
                                let completed_ns = clock
                                    .delta_as_nanos(measure_start_raw.get(), resp.completed_raw);
                                let _ = tx.send(RequestSample {
                                    request_id: sent,
                                    step_name: None,
                                    scheduled_at_ns: completed_ns
                                        .saturating_sub(resp.raw_latency_ns),
                                    sent_at_ns: completed_ns.saturating_sub(resp.raw_latency_ns),
                                    completed_at_ns: completed_ns,
                                    phases: resp.phases,
                                    status_code: Some(resp.status_code),
                                    bytes_sent: resp.bytes_sent,
                                    bytes_received: resp.bytes_received,
                                    error: None,
                                    assertions_passed: true,
                                    failed_assertions: Vec::new(),
                                });
                            }
                        }
                    }
                    Err(RedirectExecError::GuardrailViolation(msg)) => {
                        if let Ok(mut g) = guardrail_err.lock() {
                            *g = Some(format!("redirect blocked: {msg}"));
                        }
                        stop.cancel();
                        break;
                    }
                    Err(RedirectExecError::Transport((kind, phases, elapsed_ns))) => {
                        sent += 1;
                        if !warmup_active.get() {
                            metrics
                                .borrow_mut()
                                .record_error(sent, kind, elapsed_ns, &phases);
                        }
                    }
                }

                if let Some(tt) = think_time
                    && !tt.min.is_zero()
                {
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep(tt.min) => {}
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct OpenLoopJob {
    req_id: u64,
    scheduled_at_ns: u64,
}

#[allow(clippy::too_many_arguments)]
async fn run_open_loop_worker(
    worker_idx: usize,
    worker_count: usize,
    engine_used: EngineMode,
    rate_rps: f64,
    distribution: ArrivalDistribution,
    max_in_flight: usize,
    stages: Option<Vec<celer_core::LoadStage>>,
    quota: Option<u64>,
    config: &RunConfig,
    target: &Arc<PreparedTarget>,
    clock: &Clock,
    control: &LiveControl,
    dispatch_stop: &CancellationToken,
    watchdog_counters: &Arc<WatchdogCounters>,
    metrics: &Rc<RefCell<WorkerMetrics>>,
    warmup_active: &Rc<std::cell::Cell<bool>>,
    measure_start_raw: &Rc<std::cell::Cell<u64>>,
    sample_tx: &Option<tokio::sync::mpsc::UnboundedSender<RequestSample>>,
    guardrail_err: &Arc<Mutex<Option<String>>>,
) {
    let pacer_origin_raw = clock.raw();
    let mut pacer = Pacer::new(
        clock.clone(),
        rate_rps,
        worker_idx,
        worker_count,
        distribution,
        config.seed,
        stages,
    );

    let h2_conns: Vec<Rc<SharedH2Connection>> =
        if engine_used == EngineMode::Hyper && config.protocol.http2 {
            let h2_streams = config.protocol.h2_max_concurrent_streams.max(1);
            let conn_count = max_in_flight.div_ceil(h2_streams).max(1);
            (0..conn_count)
                .map(|_| {
                    Rc::new(SharedH2Connection::new(
                        target.dns.clone(),
                        target.tls.clone(),
                        config.protocol.clone(),
                        config.protocol.local_addrs.clone(),
                        watchdog_counters.clone(),
                        config.record_phase_timings,
                    ))
                })
                .collect()
        } else {
            Vec::new()
        };

    // Lazy pool of reusable local worker tasks (zero per-request spawn_local / JoinHandle / Semaphore).
    let shared_config = Rc::new(config.clone());
    let idle_workers: Rc<RefCell<Vec<usize>>> =
        Rc::new(RefCell::new(Vec::with_capacity(max_in_flight.min(256))));
    let idle_notify = Rc::new(tokio::sync::Notify::new());
    let mut worker_txs: Vec<tokio::sync::mpsc::Sender<OpenLoopJob>> =
        Vec::with_capacity(max_in_flight.min(256));
    let mut worker_handles: Vec<tokio::task::JoinHandle<()>> =
        Vec::with_capacity(max_in_flight.min(256));
    let mut dispatched = 0u64;

    loop {
        if let Some(q) = quota
            && dispatched >= q
        {
            break;
        }
        let Some(tick) = pacer.next_tick(control, dispatch_stop).await else {
            break;
        };

        // Acquire an idle reusable worker task, lazily spawning up to `max_in_flight`.
        let slot = loop {
            if let Some(idx) = idle_workers.borrow_mut().pop() {
                break idx;
            }
            if worker_txs.len() < max_in_flight {
                let idx = worker_txs.len();
                let (tx, mut rx) = tokio::sync::mpsc::channel::<OpenLoopJob>(1);
                let idle_ref = idle_workers.clone();
                let notify_ref = idle_notify.clone();
                let m = metrics.clone();
                let wa = warmup_active.clone();
                let ms = measure_start_raw.clone();
                let cfg = shared_config.clone();
                let tgt = target.clone();
                let clk = clock.clone();
                let wd = watchdog_counters.clone();
                let stx = sample_tx.clone();
                let g_err = guardrail_err.clone();
                let stop_tok = dispatch_stop.clone();
                let h2_conn = if !h2_conns.is_empty() {
                    Some(h2_conns[idx % h2_conns.len()].clone())
                } else {
                    None
                };

                let handle = tokio::task::spawn_local(async move {
                    let mut lean_conn = if engine_used == EngineMode::LeanHttp1 {
                        {
                            let mut c = LeanConnection::new(
                            tgt.dns.clone(),
                            tgt.tls.clone(),
                            cfg.protocol.local_addrs.clone(),
                            wd.clone(),
                            cfg.protocol.keep_alive,
                            cfg.record_phase_timings,
                        );
                            if cfg.protocol.decompress {
                                c.set_decompress(true);
                            }
                            Some(c)
                        }
                    } else {
                        None
                    };
                    let mut cached_h2: Option<CachedH2Sender> = None;
                    let mut h2_timer = LazyTimeout::new();
                    let wd_redir = wd.clone();
                    #[cfg(feature = "http3")]
                    let mut h3_conn = if engine_used == EngineMode::Http3 {
                        tgt.h3_client_cfg.clone().map(|h3_cfg| {
                            http3_client::quic::H3Connection::new(
                                tgt.dns.clone(),
                                tgt.h3_server_name.clone(),
                                h3_cfg,
                                cfg.protocol.keep_alive,
                            )
                        })
                    } else {
                        None
                    };
                    let mut hyper_conn = if engine_used != EngineMode::LeanHttp1
                        && engine_used != EngineMode::Http3
                        && h2_conn.is_none()
                    {
                        Some(HyperConnection::new(
                            tgt.dns.clone(),
                            tgt.tls.clone(),
                            cfg.protocol.clone(),
                            cfg.protocol.local_addrs.clone(),
                            wd,
                            cfg.record_phase_timings,
                        ))
                    } else {
                        None
                    };

                    while let Some(job) = rx.recv().await {
                        let sent_raw = clk.raw();
                        let sent_at_ns = clk.delta_as_nanos(pacer_origin_raw, sent_raw);

                        let res = if let Some(ref mut conn) = lean_conn {
                            conn.execute(&tgt.wire_req, cfg.timeout, &clk).await
                        } else if let Some(ref conn) = h2_conn {
                            match conn
                                .execute_cached(
                                    &mut cached_h2,
                                    &mut h2_timer,
                                    &tgt.method,
                                    &tgt.uri,
                                    &tgt.headers,
                                    &tgt.body,
                                    cfg.timeout,
                                    &clk,
                                )
                                .await
                            {
                                Ok((resp, redirect_loc)) => {
                                    if let Some(loc) = redirect_loc
                                        && let Ok(next_url) = tgt.base_url.join(&loc)
                                        && let Err(CelerError::GuardrailViolation(msg)) =
                                            cfg.guardrails.validate_url(&next_url)
                                    {
                                        if let Ok(mut g) = g_err.lock() {
                                            *g = Some(format!("redirect blocked: {msg}"));
                                        }
                                        stop_tok.cancel();
                                    }
                                    Ok(resp)
                                }
                                Err(e) => Err(e),
                            }
                        } else if cfg!(feature = "http3") && engine_used == EngineMode::Http3 {
                            #[cfg(feature = "http3")]
                            {
                                if let Some(ref mut conn) = h3_conn {
                                    conn.execute(
                                        &tgt.method,
                                        &tgt.uri,
                                        &tgt.headers,
                                        &tgt.body,
                                        cfg.timeout,
                                        &clk,
                                    )
                                    .await
                                } else {
                                    Err((TransportErrorKind::ProtocolError, PhaseTimings::default(), 0))
                                }
                            }
                            #[cfg(not(feature = "http3"))]
                            {
                                Err((TransportErrorKind::ProtocolError, PhaseTimings::default(), 0))
                            }
                        } else {
                            let conn = hyper_conn.as_mut().unwrap();
                            if cfg.protocol.follow_redirects > 0 {
                                match execute_hyper_with_redirects(
                                    conn, &tgt, &cfg, &wd_redir, &clk,
                                )
                                .await
                                {
                                    Ok(r) => Ok(r),
                                    Err(RedirectExecError::GuardrailViolation(msg)) => {
                                        if let Ok(mut g) = g_err.lock() {
                                            *g = Some(format!("redirect blocked: {msg}"));
                                        }
                                        stop_tok.cancel();
                                        Err((
                                            TransportErrorKind::ProtocolError,
                                            PhaseTimings::default(),
                                            0,
                                        ))
                                    }
                                    Err(RedirectExecError::Transport(e)) => Err(e),
                                }
                            } else {
                                conn.execute(
                                    &tgt.method,
                                    &tgt.uri,
                                    &tgt.headers,
                                    &tgt.body,
                                    cfg.timeout,
                                    &clk,
                                )
                                .await
                            }
                        };

                        if !wa.get() {
                            match res {
                                Ok(resp) => {
                                    let completed_at_ns =
                                        clk.delta_as_nanos(ms.get(), resp.completed_raw);
                                    let elapsed_s = (completed_at_ns / 1_000_000_000) as usize;
                                    // In open-loop mode, `raw_latency_ns + queue_delay_ns` is
                                    // already the exact true response time (wait + service) for
                                    // every scheduled arrival; do NOT also pass `expected_interval_ns`
                                    // to `record_correct` (which is for closed-loop backfill and
                                    // would double-count queued requests by thousands of iterations).
                                    let co_latency_ns = if cfg.co_correction {
                                        let queue_delay_ns =
                                            sent_at_ns.saturating_sub(job.scheduled_at_ns);
                                        Some(resp.raw_latency_ns.saturating_add(queue_delay_ns))
                                    } else {
                                        None
                                    };
                                    let expected = None;
                                    m.borrow_mut().record_success(
                                        resp.status_code,
                                        resp.raw_latency_ns,
                                        co_latency_ns,
                                        expected,
                                        &resp.phases,
                                        resp.bytes_sent,
                                        resp.bytes_received,
                                        elapsed_s,
                                        cfg.record_phase_timings,
                                    );
                                    if let Some(ref tx) = stx {
                                        let _ = tx.send(RequestSample {
                                            request_id: job.req_id,
                                            step_name: None,
                                            scheduled_at_ns: job.scheduled_at_ns,
                                            sent_at_ns,
                                            completed_at_ns: sent_at_ns
                                                .saturating_add(resp.raw_latency_ns),
                                            phases: resp.phases,
                                            status_code: Some(resp.status_code),
                                            bytes_sent: resp.bytes_sent,
                                            bytes_received: resp.bytes_received,
                                            error: None,
                                            assertions_passed: true,
                                            failed_assertions: Vec::new(),
                                        });
                                    }
                                }
                                Err((kind, phases, elapsed_ns)) => {
                                    m.borrow_mut()
                                        .record_error(job.req_id, kind, elapsed_ns, &phases);
                                }
                            }
                        }

                        idle_ref.borrow_mut().push(idx);
                        notify_ref.notify_one();
                    }
                });

                worker_txs.push(tx);
                worker_handles.push(handle);
                break idx;
            }

            tokio::select! {
                biased;
                _ = dispatch_stop.cancelled() => {
                    metrics.borrow_mut().delayed_pacing_ticks = pacer.delayed_ticks;
                    drop(worker_txs);
                    drain_handles(
                        worker_handles,
                        dispatch_stop,
                        config.drain_timeout,
                        metrics,
                    )
                    .await;
                    return;
                }
                _ = idle_notify.notified() => {}
            }
        };

        dispatched += 1;
        let _ = worker_txs[slot].try_send(OpenLoopJob {
            req_id: dispatched,
            scheduled_at_ns: tick.scheduled_at_ns,
        });
    }

    metrics.borrow_mut().delayed_pacing_ticks = pacer.delayed_ticks;
    // Close all worker channels so idle workers exit immediately while in-flight requests drain.
    drop(worker_txs);
    drain_handles(worker_handles, dispatch_stop, config.drain_timeout, metrics).await;
}

/// Drains in-flight task handles up to `drain_timeout`, forcefully aborting stuck sockets
/// past the deadline and recording them as `CancelledOnDrain`.
async fn drain_handles(
    mut handles: Vec<tokio::task::JoinHandle<()>>,
    dispatch_stop: &CancellationToken,
    drain_timeout: Duration,
    metrics: &Rc<RefCell<WorkerMetrics>>,
) {
    // Wait until either all handles finish naturally OR dispatch_stop fires.
    let mut all_done = true;
    for h in &handles {
        if !h.is_finished() {
            all_done = false;
            break;
        }
    }
    if all_done {
        return;
    }

    // If dispatch_stop hasn't fired yet (e.g. `-n` quota completed), wait for remaining handles up to drain_timeout.
    let drain_fut = async {
        for h in handles.iter_mut() {
            let _ = h.await;
        }
    };

    if !dispatch_stop.is_cancelled() {
        tokio::select! {
            _ = drain_fut => return,
            _ = dispatch_stop.cancelled() => {}
        }
    }

    // Now dispatch has stopped: give remaining in-flight requests up to `drain_timeout`.
    let remaining_drain = async {
        for h in handles.iter_mut() {
            if !h.is_finished() {
                let _ = h.await;
            }
        }
    };

    if tokio::time::timeout(drain_timeout, remaining_drain)
        .await
        .is_err()
    {
        let mut aborted = 0u64;
        for h in handles.iter_mut() {
            if !h.is_finished() {
                h.abort();
                let _ = h.await;
                aborted += 1;
            }
        }
        if aborted > 0 {
            let mut m = metrics.borrow_mut();
            let phases = PhaseTimings::default();
            for i in 0..aborted {
                m.record_error(i, TransportErrorKind::CancelledOnDrain, 0, &phases);
            }
        }
    }
}

enum RedirectExecError {
    GuardrailViolation(String),
    Transport((TransportErrorKind, PhaseTimings, u64)),
}

#[inline]
fn same_origin(a: &url::Url, b: &url::Url) -> bool {
    a.scheme().eq_ignore_ascii_case(b.scheme())
        && a.host_str()
            .zip(b.host_str())
            .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
        && a.port_or_known_default() == b.port_or_known_default()
}

fn url_to_request_uri(url: &url::Url, http2: bool) -> Option<Uri> {
    if http2 {
        url.as_str().parse().ok()
    } else {
        match url.query() {
            Some(q) => format!("{}?{q}", url.path()).parse().ok(),
            None => {
                if url.path().is_empty() {
                    "/".parse().ok()
                } else {
                    url.path().parse().ok()
                }
            }
        }
    }
}

/// Executes a request on `conn` and follows up to `config.protocol.follow_redirects` HTTP
/// redirect hops (301/302/303/307/308), re-validating guardrails on every `Location` and
/// reusing the existing keep-alive connection for same-origin redirects.
async fn execute_hyper_with_redirects(
    conn: &mut HyperConnection,
    target: &PreparedTarget,
    config: &RunConfig,
    watchdog_counters: &Arc<WatchdogCounters>,
    clock: &Clock,
) -> Result<LeanResponse, RedirectExecError> {
    let chain_start_raw = clock.raw();
    let max_hops = config.protocol.follow_redirects;
    let mut resp = conn
        .execute(
            &target.method,
            &target.uri,
            &target.headers,
            &target.body,
            config.timeout,
            clock,
        )
        .await
        .map_err(RedirectExecError::Transport)?;

    let mut current_url = target.base_url.clone();
    let mut current_method = target.method.clone();
    let mut current_body = target.body.clone();
    let mut total_sent = resp.bytes_sent;
    let mut total_recv = resp.bytes_received;
    let first_phases = resp.phases;
    let mut cross_origin_conn: Option<(url::Url, HyperConnection)> = None;

    for _hop in 0..max_hops {
        let loc_opt = if let Some((_, ref mut xconn)) = cross_origin_conn {
            xconn.take_redirect_location()
        } else {
            conn.take_redirect_location()
        };
        let Some(loc) = loc_opt else {
            break;
        };
        let Ok(next_url) = current_url.join(&loc) else {
            break;
        };
        if let Err(CelerError::GuardrailViolation(msg)) = config.guardrails.validate_url(&next_url) {
            return Err(RedirectExecError::GuardrailViolation(msg));
        }

        // RFC 9110: 301/302/303 switch non-GET/HEAD methods to GET with empty body; 307/308 preserve.
        if matches!(resp.status_code, 301..=303)
            && current_method != Method::GET
            && current_method != Method::HEAD
        {
            current_method = Method::GET;
            current_body = Bytes::new();
        }

        let Some(next_uri) = url_to_request_uri(&next_url, config.protocol.http2) else {
            break;
        };

        let hop_res = if same_origin(&next_url, &target.base_url) {
            cross_origin_conn = None;
            conn.execute(
                &current_method,
                &next_uri,
                &target.headers,
                &current_body,
                config.timeout,
                clock,
            )
            .await
        } else {
            let need_new = cross_origin_conn
                .as_ref()
                .is_none_or(|(orig, _)| !same_origin(orig, &next_url));
            if need_new {
                let dns = DnsCache::new(&next_url, &config.dns, &config.guardrails)
                    .await
                    .map_err(|_| {
                        let elapsed = clock.delta_as_nanos(chain_start_raw, clock.raw());
                        RedirectExecError::Transport((
                            TransportErrorKind::DnsError,
                            first_phases,
                            elapsed,
                        ))
                    })?;
                let tls = if next_url.scheme().eq_ignore_ascii_case("https") {
                    let alpn = if config.protocol.http2 {
                        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                    } else {
                        vec![b"http/1.1".to_vec()]
                    };
                    Some(TlsContext::build(&next_url, &config.tls, alpn).map_err(|_| {
                        let elapsed = clock.delta_as_nanos(chain_start_raw, clock.raw());
                        RedirectExecError::Transport((
                            TransportErrorKind::TlsError,
                            first_phases,
                            elapsed,
                        ))
                    })?)
                } else {
                    None
                };
                let xconn = HyperConnection::new(
                    dns,
                    tls,
                    config.protocol.clone(),
                    config.protocol.local_addrs.clone(),
                    watchdog_counters.clone(),
                    config.record_phase_timings,
                );
                cross_origin_conn = Some((next_url.clone(), xconn));
            }
            let mut hop_headers = target.headers.clone();
            if !config.protocol.http2
                && let Some(host) = next_url.host_str()
            {
                let hval = match next_url.port() {
                    Some(p) => format!("{host}:{p}"),
                    None => host.to_string(),
                };
                if let Ok(hv) = HeaderValue::from_str(&hval) {
                    hop_headers.insert(http::header::HOST, hv);
                }
            }
            let (_, xconn) = cross_origin_conn.as_mut().unwrap();
            xconn
                .execute(
                    &current_method,
                    &next_uri,
                    &hop_headers,
                    &current_body,
                    config.timeout,
                    clock,
                )
                .await
        };

        resp = hop_res.map_err(RedirectExecError::Transport)?;
        total_sent += resp.bytes_sent;
        total_recv += resp.bytes_received;
        current_url = next_url;
    }

    let end_raw = resp.completed_raw;
    resp.bytes_sent = total_sent;
    resp.bytes_received = total_recv;
    resp.raw_latency_ns = clock.delta_as_nanos(chain_start_raw, end_raw);
    resp.phases = first_phases;
    Ok(resp)
}

struct CachedRedirectHop {
    from_url: String,
    raw_location: String,
    method: Method,
    body_empty: bool,
    next_url: url::Url,
    wire_req: Bytes,
}

/// Executes a request on `LeanConnection` and follows up to `config.protocol.follow_redirects`
/// HTTP redirect hops, re-validating guardrails on every `Location`, caching pre-validated
/// same-origin wire requests, and reusing the persistent keep-alive socket on same-origin hops.
async fn execute_lean_with_redirects(
    conn: &mut LeanConnection,
    target: &PreparedTarget,
    config: &RunConfig,
    watchdog_counters: &Arc<WatchdogCounters>,
    clock: &Clock,
    wire_cache: &mut Vec<CachedRedirectHop>,
) -> Result<LeanResponse, RedirectExecError> {
    let chain_start_raw = clock.raw();
    let max_hops = config.protocol.follow_redirects;
    let mut resp = conn
        .execute(&target.wire_req, config.timeout, clock)
        .await
        .map_err(RedirectExecError::Transport)?;

    // Fast path: non-redirect response incurs zero URL/method/body clones.
    if max_hops == 0 || conn.redirect_location().is_none() {
        return Ok(resp);
    }

    let mut current_url_ref: Option<url::Url> = None;
    let mut current_url_cache_idx: Option<usize> = None;
    let mut current_method_is_get = target.method == Method::GET;
    let mut current_method_override: Option<Method> = None;
    let mut current_body_empty = target.body.is_empty();
    let mut total_sent = resp.bytes_sent;
    let mut total_recv = resp.bytes_received;
    let first_phases = resp.phases;
    let mut cross_origin_conn: Option<(url::Url, LeanConnection)> = None;

    for _hop in 0..max_hops {
        let cur_method: &Method = if let Some(ref m) = current_method_override {
            m
        } else if current_method_is_get {
            &Method::GET
        } else {
            &target.method
        };
        let next_is_get = if matches!(resp.status_code, 301..=303)
            && *cur_method != Method::GET
            && *cur_method != Method::HEAD
        {
            current_method_is_get = true;
            current_method_override = None;
            current_body_empty = true;
            true
        } else {
            current_method_is_get
        };
        let effective_method: &Method = if let Some(ref m) = current_method_override {
            m
        } else if next_is_get {
            &Method::GET
        } else {
            &target.method
        };

        // Zero-allocation fast path for cached, already-guardrail-validated same-origin hops.
        if cross_origin_conn.is_none() {
            let Some(loc_str) = conn.redirect_location() else {
                break;
            };
            let cur_url_str: &str = if let Some(idx) = current_url_cache_idx {
                wire_cache[idx].next_url.as_str()
            } else if let Some(ref u) = current_url_ref {
                u.as_str()
            } else {
                target.base_url.as_str()
            };
            if let Some(hit_idx) = wire_cache.iter().position(|e| {
                e.raw_location == loc_str
                    && e.from_url == cur_url_str
                    && e.method == *effective_method
                    && e.body_empty == current_body_empty
            }) {
                conn.clear_redirect_location();
                let hop_wire = wire_cache[hit_idx].wire_req.clone();
                resp = conn
                    .execute(&hop_wire, config.timeout, clock)
                    .await
                    .map_err(RedirectExecError::Transport)?;
                total_sent += resp.bytes_sent;
                total_recv += resp.bytes_received;
                current_url_cache_idx = Some(hit_idx);
                continue;
            }
        }

        let loc_opt = if let Some((_, ref mut xconn)) = cross_origin_conn {
            xconn.take_redirect_location()
        } else {
            conn.take_redirect_location()
        };
        let Some(loc) = loc_opt else {
            break;
        };
        let base_for_join: &url::Url = if let Some(idx) = current_url_cache_idx {
            &wire_cache[idx].next_url
        } else if let Some(ref u) = current_url_ref {
            u
        } else {
            &target.base_url
        };
        let Ok(next_url) = base_for_join.join(&loc) else {
            break;
        };
        if let Err(CelerError::GuardrailViolation(msg)) = config.guardrails.validate_url(&next_url) {
            return Err(RedirectExecError::GuardrailViolation(msg));
        }

        let effective_body: &Bytes = if current_body_empty {
            &Bytes::new()
        } else {
            &target.body
        };

        let hop_res = if same_origin(&next_url, &target.base_url) {
            let from_url_owned = base_for_join.as_str().to_string();
            cross_origin_conn = None;
            let empty_hdrs: Vec<(String, String)> = target
                .headers
                .iter()
                .filter(|(k, _)| *k != http::header::HOST && *k != http::header::CONNECTION)
                .filter_map(|(k, v)| v.to_str().ok().map(|vs| (k.to_string(), vs.to_string())))
                .collect();
            let built = celer_core::build_http1_wire_request(
                effective_method,
                &next_url,
                &empty_hdrs,
                effective_body,
                config.protocol.keep_alive,
            )
            .map_err(|_| {
                let elapsed = clock.delta_as_nanos(chain_start_raw, clock.raw());
                RedirectExecError::Transport((
                    TransportErrorKind::ProtocolError,
                    first_phases,
                    elapsed,
                ))
            })?;
            if wire_cache.len() < 64 {
                wire_cache.push(CachedRedirectHop {
                    from_url: from_url_owned,
                    raw_location: loc,
                    method: effective_method.clone(),
                    body_empty: current_body_empty,
                    next_url: next_url.clone(),
                    wire_req: built.clone(),
                });
                current_url_cache_idx = Some(wire_cache.len() - 1);
            } else {
                current_url_cache_idx = None;
            }
            conn.execute(&built, config.timeout, clock).await
        } else {
            current_url_cache_idx = None;
            let need_new = cross_origin_conn
                .as_ref()
                .is_none_or(|(orig, _)| !same_origin(orig, &next_url));
            if need_new {
                let dns = DnsCache::new(&next_url, &config.dns, &config.guardrails)
                    .await
                    .map_err(|_| {
                        let elapsed = clock.delta_as_nanos(chain_start_raw, clock.raw());
                        RedirectExecError::Transport((
                            TransportErrorKind::DnsError,
                            first_phases,
                            elapsed,
                        ))
                    })?;
                let tls = if next_url.scheme().eq_ignore_ascii_case("https") {
                    Some(
                        TlsContext::build(&next_url, &config.tls, vec![b"http/1.1".to_vec()])
                            .map_err(|_| {
                                let elapsed = clock.delta_as_nanos(chain_start_raw, clock.raw());
                                RedirectExecError::Transport((
                                    TransportErrorKind::TlsError,
                                    first_phases,
                                    elapsed,
                                ))
                            })?,
                    )
                } else {
                    None
                };
                let mut xconn = LeanConnection::new(
                    dns,
                    tls,
                    config.protocol.local_addrs.clone(),
                    watchdog_counters.clone(),
                    config.protocol.keep_alive,
                    config.record_phase_timings,
                );
                xconn.set_capture_redirect(true);
                cross_origin_conn = Some((next_url.clone(), xconn));
            }
            let empty_hdrs: Vec<(String, String)> = target
                .headers
                .iter()
                .filter(|(k, _)| *k != http::header::HOST && *k != http::header::CONNECTION)
                .filter_map(|(k, v)| v.to_str().ok().map(|vs| (k.to_string(), vs.to_string())))
                .collect();
            let hop_wire = celer_core::build_http1_wire_request(
                effective_method,
                &next_url,
                &empty_hdrs,
                effective_body,
                config.protocol.keep_alive,
            )
            .map_err(|_| {
                let elapsed = clock.delta_as_nanos(chain_start_raw, clock.raw());
                RedirectExecError::Transport((
                    TransportErrorKind::ProtocolError,
                    first_phases,
                    elapsed,
                ))
            })?;
            let (_, xconn) = cross_origin_conn.as_mut().unwrap();
            xconn.execute(&hop_wire, config.timeout, clock).await
        };

        resp = hop_res.map_err(RedirectExecError::Transport)?;
        total_sent += resp.bytes_sent;
        total_recv += resp.bytes_received;
        if current_url_cache_idx.is_none() {
            current_url_ref = Some(next_url);
        }
    }

    let end_raw = resp.completed_raw;
    resp.bytes_sent = total_sent;
    resp.bytes_received = total_recv;
    resp.raw_latency_ns = clock.delta_as_nanos(chain_start_raw, end_raw);
    resp.phases = first_phases;
    Ok(resp)
}
