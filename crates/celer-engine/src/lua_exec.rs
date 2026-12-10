//! Thread-per-core Lua 5.4 script executor (backed by `celer_scenarios::lua_script`).
//!
//! Each worker OS thread instantiates its own isolated `LuaWorkerVm` (zero cross-worker locking)
//! and drives reusable `LeanConnection`s using `setup(worker_id)`, `request()`, and `done(summary)`.

use crate::dns::DnsCache;
use crate::lean_http1::LeanConnection;
use crate::tls::TlsContext;
use crate::watchdog::{SaturationWatchdog, WatchdogCounters};
use bytes::Bytes;
use celer_core::{
    CelerError, EngineMode, LiveControl, LoadModel, MetricsSink, RunConfig, RunMetadata, RunReport,
    ScenarioPlan,
};
use celer_metrics::{MetricsAggregator, WorkerMetrics};
use celer_scenarios::lua_script::vm::LuaWorkerVm;
use chrono::Utc;
use http::Method;
use quanta::Clock;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Executes a Lua 5.4 scripted load plan across isolated per-worker VMs (one `LuaWorkerVm`
/// per worker OS thread) and aggregates per-worker metrics into a [`RunReport`].
///
/// Supports bounded duration runs (`config.duration`), fixed request quotas (`config.max_requests`
/// with `config.duration == None`), and unbounded soak runs (`Duration::ZERO`, stopped by `cancel`).
pub async fn run_lua_plan(
    config: &RunConfig,
    plan: &ScenarioPlan,
    _sink: &dyn MetricsSink,
    control: &LiveControl,
    cancel: CancellationToken,
) -> Result<RunReport, CelerError> {
    let script_src = plan.lua_script.as_deref().ok_or_else(|| {
        CelerError::InvalidConfig("run_lua_plan called without lua_script".into())
    })?;
    let base_url = plan
        .base_url
        .clone()
        .or_else(|| {
            plan.scenarios
                .first()
                .and_then(|s| s.steps.first())
                .map(|st| st.url.clone())
        })
        .ok_or_else(|| CelerError::InvalidConfig("Lua run requires a target base URL".into()))?;

    // Validate Lua script syntax up front before spawning workers.
    let _ = LuaWorkerVm::new(script_src, 0)?;

    let dns = DnsCache::new(&base_url, &config.dns, &config.guardrails).await?;
    let tls = if base_url.scheme().eq_ignore_ascii_case("https") {
        Some(TlsContext::build(
            &base_url,
            &config.tls,
            vec![b"http/1.1".to_vec()],
        )?)
    } else {
        None
    };

    let worker_count = config
        .threads
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from))
        .max(1);

    let concurrency = match &config.load_model {
        LoadModel::ClosedLoop { concurrency, .. } => (*concurrency).max(1),
        LoadModel::OpenLoop { max_in_flight, .. } => (*max_in_flight).max(1),
        _ => 50,
    };
    let effective_workers = worker_count.min(concurrency);
    // Treat `None` (`-n` quota runs) and `Some(Duration::ZERO)` (soak mode) as having no duration deadline.
    let run_duration = config.duration.filter(|d| !d.is_zero());
    let expected_secs = run_duration.map_or(60, |d| d.as_secs().max(1) as usize);
    let started_at = Utc::now();
    let clock = Clock::new();

    let watchdog_counters = Arc::new(WatchdogCounters::default());
    let watchdog_stop = CancellationToken::new();
    let watchdog = SaturationWatchdog::spawn(
        effective_workers,
        watchdog_counters.clone(),
        watchdog_stop.clone(),
    );

    let script_arc = Arc::new(script_src.to_string());
    let config_arc = Arc::new(config.clone());
    let core_ids = core_affinity::get_core_ids().unwrap_or_default();
    let pin_cores =
        config.worker_model == celer_core::WorkerModel::ThreadPerCore && core_ids.len() > 2;

    let mut handles = Vec::with_capacity(effective_workers);
    for worker_idx in 0..effective_workers {
        let vus_for_worker = concurrency / effective_workers
            + usize::from(worker_idx < (concurrency % effective_workers));
        let worker_quota = config.max_requests.map(|total| {
            let b = total / effective_workers as u64;
            let r = total % effective_workers as u64;
            if (worker_idx as u64) < r { b + 1 } else { b }
        });
        let core_id = if pin_cores {
            core_ids.get(worker_idx % core_ids.len()).copied()
        } else {
            None
        };
        let script_c = script_arc.clone();
        let cfg_c = config_arc.clone();
        let url_c = base_url.clone();
        let dns_c = dns.clone();
        let tls_c = tls.clone();
        let wd_c = watchdog_counters.clone();
        let cancel_c = cancel.clone();
        let clk_c = clock.clone();

        let h = std::thread::Builder::new()
            .name(format!("celer-lua-{worker_idx}"))
            .spawn(move || -> Result<WorkerMetrics, CelerError> {
                if let Some(cid) = core_id {
                    let _ = core_affinity::set_for_current(cid);
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .max_io_events_per_tick(4096)
                    .build()
                    .map_err(|e| CelerError::RuntimeFailure(format!("tokio rt error: {e}")))?;
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    let vm = Rc::new(LuaWorkerVm::new(&script_c, worker_idx)?);
                    let metrics = Rc::new(RefCell::new(WorkerMetrics::new(
                        worker_idx,
                        false,
                        expected_secs,
                    )));
                    let sent_counter = Rc::new(Cell::new(0u64));
                    let stop_flag = Rc::new(Cell::new(false));
                    let elapsed_secs = Rc::new(Cell::new(0usize));
                    let run_start = clk_c.raw();

                    // Duration + Ctrl-C timer task
                    let stop_c = stop_flag.clone();
                    let cancel_t = cancel_c.clone();
                    let elapsed_c = elapsed_secs.clone();
                    let clk_t = clk_c.clone();
                    let timer_task = tokio::task::spawn_local(async move {
                        let deadline = run_duration.map(|d| tokio::time::Instant::now() + d);
                        loop {
                            let now = tokio::time::Instant::now();
                            if deadline.is_some_and(|dl| now >= dl) || cancel_t.is_cancelled() {
                                stop_c.set(true);
                                break;
                            }
                            let secs = (clk_t.delta_as_nanos(run_start, clk_t.raw())
                                / 1_000_000_000) as usize;
                            elapsed_c.set(secs);
                            let next = match deadline {
                                Some(dl) => (now + Duration::from_millis(50)).min(dl),
                                None => now + Duration::from_millis(50),
                            };
                            tokio::select! {
                                _ = cancel_t.cancelled() => {
                                    stop_c.set(true);
                                    break;
                                }
                                _ = tokio::time::sleep_until(next) => {}
                            }
                        }
                    });

                    let mut vu_tasks = Vec::with_capacity(vus_for_worker);
                    for _ in 0..vus_for_worker {
                        let vm_v = vm.clone();
                        let m_v = metrics.clone();
                        let stop_v = stop_flag.clone();
                        let el_v = elapsed_secs.clone();
                        let url_v = url_c.clone();
                        let cfg_v = cfg_c.clone();
                        let dns_v = dns_c.clone();
                        let tls_v = tls_c.clone();
                        let wd_v = wd_c.clone();
                        let clk_v = clk_c.clone();
                        let sent_v = sent_counter.clone();

                        vu_tasks.push(tokio::task::spawn_local(async move {
                            let mut conn = LeanConnection::new(
                                dns_v,
                                tls_v,
                                cfg_v.protocol.local_addrs.clone(),
                                wd_v,
                                cfg_v.protocol.keep_alive,
                                cfg_v.record_phase_timings,
                            );
                            if cfg_v.protocol.decompress {
                                conn.set_decompress(true);
                            }

                            while !stop_v.get() {
                                if let Some(q) = worker_quota {
                                    let prev = sent_v.get();
                                    if prev >= q {
                                        break;
                                    }
                                    sent_v.set(prev + 1);
                                }
                                let req_spec = match vm_v.call_request() {
                                    Ok(Some(r)) => r,
                                    Ok(None) => celer_scenarios::lua_script::vm::LuaRequest {
                                        method: "GET".to_string(),
                                        path: url_v.path().to_string(),
                                        headers: Vec::new(),
                                        body: Vec::new(),
                                    },
                                    Err(_) => {
                                        m_v.borrow_mut().record_error(
                                            0,
                                            celer_core::TransportErrorKind::ProtocolError,
                                            0,
                                            &celer_core::PhaseTimings::default(),
                                        );
                                        continue;
                                    }
                                };

                                let method = Method::from_bytes(req_spec.method.as_bytes())
                                    .unwrap_or(Method::GET);
                                let req_url = if req_spec.path.starts_with("http://")
                                    || req_spec.path.starts_with("https://")
                                {
                                    match url::Url::parse(&req_spec.path) {
                                        Ok(u) => u,
                                        Err(_) => url_v.clone(),
                                    }
                                } else {
                                    url_v.join(&req_spec.path).unwrap_or_else(|_| url_v.clone())
                                };
                                // Enforce pre-socket guardrails and prevent cross-origin host spoofing on base_url's socket.
                                if cfg_v.guardrails.validate_url(&req_url).is_err()
                                    || req_url.host_str() != url_v.host_str()
                                    || req_url.port_or_known_default()
                                        != url_v.port_or_known_default()
                                {
                                    m_v.borrow_mut().record_error(
                                        0,
                                        celer_core::TransportErrorKind::ProtocolError,
                                        0,
                                        &celer_core::PhaseTimings::default(),
                                    );
                                    continue;
                                }

                                let body = Bytes::from(req_spec.body);
                                let Ok(wire) = celer_core::build_http1_wire_request(
                                    &method,
                                    &req_url,
                                    &req_spec.headers,
                                    &body,
                                    cfg_v.protocol.keep_alive,
                                ) else {
                                    m_v.borrow_mut().record_error(
                                        0,
                                        celer_core::TransportErrorKind::ProtocolError,
                                        0,
                                        &celer_core::PhaseTimings::default(),
                                    );
                                    continue;
                                };

                                match conn.execute(&wire, cfg_v.timeout, &clk_v).await {
                                    Ok(resp) => {
                                        m_v.borrow_mut().record_success(
                                            resp.status_code,
                                            resp.raw_latency_ns,
                                            None,
                                            None,
                                            &resp.phases,
                                            resp.bytes_sent,
                                            resp.bytes_received,
                                            el_v.get(),
                                            cfg_v.record_phase_timings,
                                        );
                                    }
                                    Err((kind, phases, lat_ns)) => {
                                        m_v.borrow_mut().record_error(0, kind, lat_ns, &phases);
                                    }
                                }
                            }
                        }));
                    }

                    for t in vu_tasks {
                        let _ = t.await;
                    }
                    // Abort timer once all VU tasks finish (e.g. `-n` quota reached before duration).
                    timer_task.abort();
                    let _ = timer_task.await;

                    let elapsed_s =
                        (clk_c.delta_as_nanos(run_start, clk_c.raw()) as f64 / 1e9).max(1e-6);
                    let final_m = Rc::try_unwrap(metrics)
                        .map_err(|_| CelerError::RuntimeFailure("metrics still borrowed".into()))?
                        .into_inner();
                    let rps = final_m.completed as f64 / elapsed_s;
                    let _ = vm.call_done(final_m.completed, rps);
                    Ok(final_m)
                })
            })
            .map_err(|e| CelerError::RuntimeFailure(format!("failed to spawn lua worker: {e}")))?;
        handles.push(h);
    }

    let worker_metrics =
        tokio::task::spawn_blocking(move || -> Result<Vec<WorkerMetrics>, CelerError> {
            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                let m = h
                    .join()
                    .map_err(|_| CelerError::RuntimeFailure("lua worker panicked".into()))??;
                out.push(m);
            }
            Ok(out)
        })
        .await
        .map_err(|e| CelerError::RuntimeFailure(format!("lua worker join error: {e}")))??;

    watchdog_stop.cancel();
    let wd_report = watchdog.finish().await;
    let (telemetry, saturation_reasons) = (wd_report.telemetry, wd_report.saturation_reasons);
    let finished_at = Utc::now();
    let actual_dur = (finished_at - started_at)
        .to_std()
        .unwrap_or_else(|_| run_duration.unwrap_or(Duration::from_millis(1)))
        .max(Duration::from_millis(1));

    let metadata = RunMetadata {
        celer_version: env!("CARGO_PKG_VERSION").to_string(),
        started_at,
        finished_at,
        target: celer_core::redact_url(&base_url, config.redact_secrets),
        method: "LUA".to_string(),
        protocol: if tls.is_some() {
            "HTTPS/1.1 (Lua)".to_string()
        } else {
            "HTTP/1.1 (Lua)".to_string()
        },
        engine_used: EngineMode::LeanHttp1,
        worker_model: config.worker_model,
        workers: effective_workers,
        load_model: config.load_model.clone(),
        interrupted: cancel.is_cancelled(),
    };

    Ok(MetricsAggregator::aggregate(
        &worker_metrics,
        metadata,
        actual_dur.as_secs_f64(),
        telemetry,
        control.bookmarks(),
        &config.thresholds,
        config.fail_on_saturation,
        saturation_reasons,
    ))
}
