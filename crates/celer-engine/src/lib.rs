pub mod dns;
pub mod hyper_client;
pub mod lean_http1;
pub mod pacer;
pub mod timed_io;
pub mod tls;
pub mod watchdog;

use crate::dns::DnsCache;
use crate::hyper_client::HyperConnection;
use crate::lean_http1::{LeanConnection, LeanResponse};
use crate::pacer::Pacer;
use crate::tls::TlsContext;
use crate::watchdog::{SaturationWatchdog, WatchdogCounters};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use celer_core::{
    ArrivalDistribution, CelerError, CompiledRequest, EngineMode, LiveControl, LoadEngine,
    LoadModel, MetricsSink, PhaseTimings, RequestSample, RunConfig, RunMetadata, RunReport,
    ScenarioPlan, StageUnit, TransportErrorKind, WorkerModel, redact_url,
};
use celer_metrics::{MetricsAggregator, WorkerMetrics};
use chrono::Utc;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Uri};
use quanta::Clock;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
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

/// Resolves `EngineMode::Auto` to a concrete transport engine per spec 03-transport-engine.md.
pub fn resolve_engine_mode(
    config: &RunConfig,
    plan: &ScenarioPlan,
) -> Result<EngineMode, CelerError> {
    if config.protocol.http3 || config.engine_mode == EngineMode::Http3 {
        return Err(CelerError::InvalidConfig(
            "HTTP/3 (QUIC) is scheduled for Phase 3 (--features http3)".into(),
        ));
    }
    if config.worker_model == WorkerModel::IoUring {
        return Err(CelerError::InvalidConfig(
            "Linux io_uring backend is scheduled for Phase 3 (--features io-uring)".into(),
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
                || config.protocol.follow_redirects > 0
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
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    wire_req: Bytes,
    pipelined_wire: Bytes,
    pipeline_depth: usize,
    dns: Arc<DnsCache>,
    tls: Option<TlsContext>,
}

#[async_trait]
impl LoadEngine for CelerEngine {
    async fn run(
        &self,
        config: &RunConfig,
        plan: &ScenarioPlan,
        _sink: &dyn MetricsSink,
        control: &LiveControl,
        cancel: CancellationToken,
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

        // 2. Resolve concrete engine mode.
        let engine_used = resolve_engine_mode(config, plan)?;

        // 3. Prepare static step & lock-free DNS + TLS contexts.
        let step = &plan.scenarios[0].steps[0];
        let url = step.url.clone();
        let method = Method::from_bytes(step.method.as_bytes()).map_err(|e| {
            CelerError::InvalidConfig(format!("invalid HTTP method '{}': {e}", step.method))
        })?;

        let wire_req = match &step.compiled {
            CompiledRequest::StaticWire(b) => b.clone(),
            _ => celer_core::build_http1_wire_request(
                &method,
                &url,
                &step.headers,
                &step.body,
                config.protocol.keep_alive,
            )?,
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

        let uri_str = if config.protocol.http2 {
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
        if let Some(host) = url.host_str() {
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

        let target = Arc::new(PreparedTarget {
            method,
            uri,
            headers,
            body: step.body.clone(),
            wire_req,
            pipelined_wire,
            pipeline_depth,
            dns,
            tls,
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
        let mut handles = Vec::with_capacity(worker_count);
        for worker_idx in 0..worker_count {
            let core_id =
                if config.worker_model == WorkerModel::ThreadPerCore && !core_ids.is_empty() {
                    Some(core_ids[worker_idx % core_ids.len()])
                } else {
                    None
                };
            let cfg = config.clone();
            let tgt = target.clone();
            let ctrl = control.clone();
            let tok = cancel.clone();
            let wd_counters = watchdog_counters.clone();

            let handle = std::thread::Builder::new()
                .name(format!("celer-w{worker_idx}"))
                .spawn(move || {
                    if let Some(cid) = core_id {
                        let _ = core_affinity::set_for_current(cid);
                    }
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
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
                        )
                        .await
                    })
                })
                .map_err(|e| {
                    CelerError::RuntimeFailure(format!("failed to spawn worker thread: {e}"))
                })?;
            handles.push(handle);
        }

        // Wait for all pinned worker threads off the caller's async executor.
        let worker_metrics: Vec<WorkerMetrics> = tokio::task::spawn_blocking(move || {
            let mut results = Vec::with_capacity(handles.len());
            for h in handles {
                if let Ok(m) = h.join() {
                    results.push(m);
                }
            }
            results
        })
        .await
        .map_err(|e| CelerError::RuntimeFailure(format!("worker join error: {e}")))?;

        watchdog_cancel.cancel();
        let wd_report = watchdog.finish().await;

        let total_elapsed_secs =
            run_clock.delta_as_nanos(run_start_raw, run_clock.raw()) as f64 / 1_000_000_000.0;
        let measured_secs = (total_elapsed_secs - config.warmup.as_secs_f64()).max(1e-6);
        let finished_at = Utc::now();

        let protocol_label = if config.protocol.http2 {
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
        let report = MetricsAggregator::aggregate(
            &worker_metrics,
            metadata,
            measured_secs,
            wd_report.telemetry,
            Vec::new(),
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

        Ok(report)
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
    let stop_for_ext = dispatch_stop.clone();
    let ext_clone = external_cancel.clone();
    tokio::task::spawn_local(async move {
        ext_clone.cancelled().await;
        stop_for_ext.cancel();
    });

    // Handle warmup phase boundary cleanly.
    let warmup_active = Rc::new(std::cell::Cell::new(!config.warmup.is_zero()));
    let measure_start_raw = Rc::new(std::cell::Cell::new(clock.raw()));

    let warmup_handle = if !config.warmup.is_zero() {
        let m_clone = metrics.clone();
        let wa_clone = warmup_active.clone();
        let ms_clone = measure_start_raw.clone();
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
                let cfg = config.clone();
                let tgt = target.clone();
                let clk = clock.clone();
                let stop = dispatch_stop.clone();
                let wd = watchdog_counters.clone();
                let tt = *think_time;

                vu_handles.push(tokio::task::spawn_local(async move {
                    run_closed_loop_vu(
                        engine_used,
                        vu_quota,
                        tt,
                        cfg,
                        tgt,
                        clk,
                        stop,
                        wd,
                        m,
                        wa,
                        ms,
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
                let mut vu_handles = Vec::with_capacity(local_vus);
                for _ in 0..local_vus {
                    let m = metrics.clone();
                    let wa = warmup_active.clone();
                    let ms = measure_start_raw.clone();
                    let cfg = config.clone();
                    let tgt = target.clone();
                    let clk = clock.clone();
                    let stop = dispatch_stop.clone();
                    let wd = watchdog_counters.clone();
                    vu_handles.push(tokio::task::spawn_local(async move {
                        run_closed_loop_vu(
                            engine_used,
                            None,
                            None,
                            cfg,
                            tgt,
                            clk,
                            stop,
                            wd,
                            m,
                            wa,
                            ms,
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
            )
            .await;
        }
    }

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
    config: RunConfig,
    target: Arc<PreparedTarget>,
    clock: Clock,
    stop: CancellationToken,
    watchdog_counters: Arc<WatchdogCounters>,
    metrics: Rc<RefCell<WorkerMetrics>>,
    warmup_active: Rc<std::cell::Cell<bool>>,
    measure_start_raw: Rc<std::cell::Cell<u64>>,
) {
    let mut sent = 0u64;
    let pipeline = target.pipeline_depth;
    let mut pipe_out: Vec<Option<LeanResponse>> = vec![None; pipeline];

    match engine_used {
        EngineMode::LeanHttp1 => {
            let mut conn = LeanConnection::new(
                target.dns.clone(),
                target.tls.clone(),
                config.protocol.local_addrs.clone(),
                watchdog_counters,
                config.protocol.keep_alive,
                config.record_phase_timings,
            );

            loop {
                if stop.is_cancelled() {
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
                                    let elapsed_s = (clock
                                        .delta_as_nanos(measure_start_raw.get(), clock.raw())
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

                match conn.execute(&target.wire_req, config.timeout, &clock).await {
                    Ok(resp) => {
                        sent += 1;
                        if !warmup_active.get() {
                            let elapsed_s =
                                (clock.delta_as_nanos(measure_start_raw.get(), clock.raw())
                                    / 1_000_000_000) as usize;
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
                    Err((kind, phases, elapsed_ns)) => {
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
        _ => {
            let mut conn = HyperConnection::new(
                target.dns.clone(),
                target.tls.clone(),
                config.protocol.clone(),
                config.protocol.local_addrs.clone(),
                watchdog_counters,
                config.record_phase_timings,
            );
            loop {
                if stop.is_cancelled() {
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
                            let elapsed_s =
                                (clock.delta_as_nanos(measure_start_raw.get(), clock.raw())
                                    / 1_000_000_000) as usize;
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
                    Err((kind, phases, elapsed_ns)) => {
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

    // Local connection pool of `max_in_flight` reusable connections (zero Mutex, single-core Rc<RefCell>).
    let sem = Arc::new(tokio::sync::Semaphore::new(max_in_flight));
    let lean_pool: Rc<RefCell<Vec<LeanConnection>>> =
        Rc::new(RefCell::new(Vec::with_capacity(max_in_flight.min(256))));
    let hyper_pool: Rc<RefCell<Vec<HyperConnection>>> =
        Rc::new(RefCell::new(Vec::with_capacity(max_in_flight.min(256))));

    let mut in_flight_handles = Vec::new();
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

        // Acquire an in-flight permit (if exhausted during a target stall, wait without allocating queued structs;
        // `sent_at_ns - scheduled_at_ns` captures exact queueing delay for CO correction!).
        let permit = tokio::select! {
            biased;
            _ = dispatch_stop.cancelled() => break,
            p = sem.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            }
        };

        dispatched += 1;
        let req_id = dispatched;
        let m = metrics.clone();
        let wa = warmup_active.clone();
        let ms = measure_start_raw.clone();
        let cfg = config.clone();
        let tgt = target.clone();
        let clk = clock.clone();
        let wd = watchdog_counters.clone();
        let lp = lean_pool.clone();
        let hp = hyper_pool.clone();
        let scheduled_at_ns = tick.scheduled_at_ns;
        let expected_interval_ns = tick.expected_interval_ns;

        let handle = tokio::task::spawn_local(async move {
            let _permit = permit;
            let sent_raw = clk.raw();
            let sent_at_ns = clk.delta_as_nanos(pacer_origin_raw, sent_raw);

            let res = match engine_used {
                EngineMode::LeanHttp1 => {
                    let mut conn = lp.borrow_mut().pop().unwrap_or_else(|| {
                        LeanConnection::new(
                            tgt.dns.clone(),
                            tgt.tls.clone(),
                            cfg.protocol.local_addrs.clone(),
                            wd,
                            cfg.protocol.keep_alive,
                            cfg.record_phase_timings,
                        )
                    });
                    let r = conn.execute(&tgt.wire_req, cfg.timeout, &clk).await;
                    if r.as_ref().is_ok_and(|ok| ok.keep_alive) {
                        lp.borrow_mut().push(conn);
                    }
                    r
                }
                _ => {
                    let mut conn = hp.borrow_mut().pop().unwrap_or_else(|| {
                        HyperConnection::new(
                            tgt.dns.clone(),
                            tgt.tls.clone(),
                            cfg.protocol.clone(),
                            cfg.protocol.local_addrs.clone(),
                            wd,
                            cfg.record_phase_timings,
                        )
                    });
                    let r = conn
                        .execute(
                            &tgt.method,
                            &tgt.uri,
                            &tgt.headers,
                            &tgt.body,
                            cfg.timeout,
                            &clk,
                        )
                        .await;
                    if r.as_ref().is_ok_and(|ok| ok.keep_alive) {
                        hp.borrow_mut().push(conn);
                    }
                    r
                }
            };

            if !wa.get() {
                let completed_at_ns = clk.delta_as_nanos(ms.get(), clk.raw());
                let elapsed_s = (completed_at_ns / 1_000_000_000) as usize;
                match res {
                    Ok(resp) => {
                        let co_latency_ns = if cfg.co_correction {
                            // `completed_at - scheduled_at` captures queueing delay under server stalls.
                            let queue_delay_ns = sent_at_ns.saturating_sub(scheduled_at_ns);
                            Some(resp.raw_latency_ns.saturating_add(queue_delay_ns))
                        } else {
                            None
                        };
                        let expected = if cfg.co_correction {
                            Some(expected_interval_ns)
                        } else {
                            None
                        };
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
                    }
                    Err((kind, phases, elapsed_ns)) => {
                        m.borrow_mut()
                            .record_error(req_id, kind, elapsed_ns, &phases);
                    }
                }
            }
        });

        // Periodically prune finished handles to keep memory bounded on long soak tests.
        if in_flight_handles.len() >= max_in_flight.saturating_mul(2).max(64) {
            in_flight_handles.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());
        }
        in_flight_handles.push(handle);
    }

    metrics.borrow_mut().delayed_pacing_ticks = pacer.delayed_ticks;
    drain_handles(
        in_flight_handles,
        dispatch_stop,
        config.drain_timeout,
        metrics,
    )
    .await;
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
