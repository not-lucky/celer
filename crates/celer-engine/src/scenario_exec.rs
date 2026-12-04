use crate::dns::DnsCache;
use crate::hyper_client::HyperConnection;
use crate::lean_http1::LeanConnection;
use crate::tls::TlsContext;
use crate::watchdog::{SaturationWatchdog, WatchdogCounters};
use bytes::{Bytes, BytesMut};
use celer_core::{
    CelerError, CompiledRequest, EngineMode, LiveControl, LoadModel, MetricsSink, PhaseTimings,
    RunConfig, RunMetadata, RunReport, ScenarioPlan, ScenarioStep, ThinkTime, TransportErrorKind,
    WorkerModel, redact_url,
};
use celer_metrics::{MetricsAggregator, WorkerMetrics};
use celer_scenarios::{
    AliasTable, CompiledAssertion, CompiledCapture, FeederStrategy, MmapFeeder, ResponseView,
    VarTable, compile_template, has_placeholders, render_template,
};
use chrono::Utc;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Uri};
use quanta::Clock;
use rand::SeedableRng;
use rand::rngs::SmallRng;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use tokio::task::LocalSet;
use tokio_util::sync::CancellationToken;
use url::Url;

struct CompiledStepRuntime {
    step: ScenarioStep,
    captures: Vec<CompiledCapture>,
    assertions: Vec<CompiledAssertion>,
}

struct CompiledScenarioRuntime {
    steps: Vec<CompiledStepRuntime>,
}

struct PreparedScenarioBundle {
    scenarios: Vec<CompiledScenarioRuntime>,
    alias: AliasTable,
    vars: VarTable,
    feeders: Vec<Arc<MmapFeeder>>,
}

struct PreparedOrigin {
    dns: Arc<DnsCache>,
    tls: Option<TlsContext>,
}

struct StaticStepRuntime {
    origin_idx: usize,
    wire_req: Bytes,
    think_time: Option<ThinkTime>,
}

struct StaticScenarioRuntime {
    steps: Vec<StaticStepRuntime>,
}

struct PreparedStaticBundle {
    origins: Vec<PreparedOrigin>,
    scenarios: Vec<StaticScenarioRuntime>,
    alias: AliasTable,
}

enum ExecutionBundle {
    StaticLean(Arc<PreparedStaticBundle>),
    DynamicHyper(Arc<PreparedScenarioBundle>),
}

fn is_static_lean_eligible(config: &RunConfig, plan: &ScenarioPlan) -> bool {
    if config.protocol.http2
        || config.protocol.proxy.is_some()
        || config.protocol.follow_redirects > 0
        || config.engine_mode == EngineMode::Hyper
        || !plan.feeders.is_empty()
    {
        return false;
    }

    plan.scenarios.iter().all(|sc| {
        sc.steps.iter().all(|st| {
            if !st.captures.is_empty()
                || !st.assertions.is_empty()
                || matches!(st.compiled, CompiledRequest::BytecodeTemplate(_))
                || has_placeholders(st.url.as_str())
                || st
                    .headers
                    .iter()
                    .any(|(k, v)| has_placeholders(k) || has_placeholders(v))
            {
                return false;
            }
            if !st.body.is_empty()
                && let Ok(body_str) = std::str::from_utf8(&st.body)
                && has_placeholders(body_str)
            {
                return false;
            }
            true
        })
    })
}

async fn build_static_lean_bundle(
    config: &RunConfig,
    plan: &ScenarioPlan,
) -> Result<PreparedStaticBundle, CelerError> {
    let mut origin_map: HashMap<(String, String, u16), usize> = HashMap::new();
    let mut origins: Vec<PreparedOrigin> = Vec::new();
    let mut scenarios = Vec::with_capacity(plan.scenarios.len());
    let mut weights = Vec::with_capacity(plan.scenarios.len());

    for sc in &plan.scenarios {
        weights.push(sc.weight.max(0.0001));
        let mut steps = Vec::with_capacity(sc.steps.len());
        for st in &sc.steps {
            let key = (
                st.url.scheme().to_ascii_lowercase(),
                st.url.host_str().unwrap_or("").to_ascii_lowercase(),
                st.url.port_or_known_default().unwrap_or(80),
            );
            let origin_idx = if let Some(&idx) = origin_map.get(&key) {
                idx
            } else {
                let dns = DnsCache::new(&st.url, &config.dns, &config.guardrails).await?;
                let tls = if st.url.scheme().eq_ignore_ascii_case("https") {
                    Some(TlsContext::build(
                        &st.url,
                        &config.tls,
                        vec![b"http/1.1".to_vec()],
                    )?)
                } else {
                    None
                };
                let idx = origins.len();
                origins.push(PreparedOrigin { dns, tls });
                origin_map.insert(key, idx);
                idx
            };

            let method = Method::from_bytes(st.method.as_bytes()).map_err(|e| {
                CelerError::InvalidConfig(format!("invalid HTTP method '{}': {e}", st.method))
            })?;
            let wire_req = celer_core::build_http1_wire_request(
                &method,
                &st.url,
                &st.headers,
                &st.body,
                config.protocol.keep_alive,
            )?;

            steps.push(StaticStepRuntime {
                origin_idx,
                wire_req,
                think_time: st.think_time,
            });
        }
        scenarios.push(StaticScenarioRuntime { steps });
    }

    let alias = AliasTable::build(&weights);
    Ok(PreparedStaticBundle {
        origins,
        scenarios,
        alias,
    })
}

/// Executes multi-step, dynamic-template, feeder-backed, capture/assertion, or weighted scenarios.
///
/// Static HTTP/1.1 multi-URL plans (such as `--urls`) execute on a zero-allocation `LeanConnection`
/// fast path with pre-compiled wire requests and pre-resolved per-origin `DnsCache`/`TlsContext`.
pub async fn run_scenario_plan(
    config: &RunConfig,
    plan: &ScenarioPlan,
    _sink: &dyn MetricsSink,
    control: &LiveControl,
    cancel: CancellationToken,
) -> Result<RunReport, CelerError> {
    let target_urls = plan.target_urls();
    if target_urls.is_empty() {
        return Err(CelerError::InvalidConfig(
            "scenario plan contains no target requests".into(),
        ));
    }
    config
        .guardrails
        .validate_pre_flight(config, &target_urls)?;

    let (exec_bundle, engine_used) = if is_static_lean_eligible(config, plan) {
        let static_bundle = build_static_lean_bundle(config, plan).await?;
        (
            ExecutionBundle::StaticLean(Arc::new(static_bundle)),
            EngineMode::LeanHttp1,
        )
    } else {
        // Build shared VarTable, compiled captures/assertions, O(1) Vose AliasTable, and mmap feeders.
        let mut vars = VarTable::new();
        let mut compiled_scenarios = Vec::with_capacity(plan.scenarios.len());
        let mut weights = Vec::with_capacity(plan.scenarios.len());

        for sc in &plan.scenarios {
            weights.push(sc.weight.max(0.0001));
            let mut steps = Vec::with_capacity(sc.steps.len());
            for st in &sc.steps {
                let mut step_clone = st.clone();
                let raw_url = step_clone.url.as_str().to_string();
                let body_str = String::from_utf8_lossy(&step_clone.body).into_owned();
                let has_dyn = matches!(step_clone.compiled, CompiledRequest::BytecodeTemplate(_))
                    || has_placeholders(&raw_url)
                    || has_placeholders(&body_str)
                    || step_clone
                        .headers
                        .iter()
                        .any(|(k, v)| has_placeholders(k) || has_placeholders(v));
                if has_dyn && !matches!(step_clone.compiled, CompiledRequest::BytecodeTemplate(_)) {
                    let mut tmpl = format!("{} {}\n", step_clone.method, raw_url);
                    for (k, v) in &step_clone.headers {
                        tmpl.push_str(k);
                        tmpl.push_str(": ");
                        tmpl.push_str(v);
                        tmpl.push('\n');
                    }
                    tmpl.push('\n');
                    tmpl.push_str(&body_str);
                    step_clone.compiled =
                        CompiledRequest::BytecodeTemplate(compile_template(&tmpl, &mut vars));
                }

                let mut caps = Vec::with_capacity(step_clone.captures.len());
                for c in &step_clone.captures {
                    caps.push(CompiledCapture::compile(c, &mut vars)?);
                }
                let mut asserts = Vec::with_capacity(step_clone.assertions.len());
                for a in &step_clone.assertions {
                    asserts.push(CompiledAssertion::compile(a)?);
                }

                if matches!(step_clone.compiled, CompiledRequest::BytecodeTemplate(_)) {
                    let mut tmpl = format!("{} {}\n", step_clone.method, step_clone.url.as_str());
                    let any_in_fields = has_placeholders(step_clone.url.as_str())
                        || has_placeholders(&body_str)
                        || step_clone
                            .headers
                            .iter()
                            .any(|(k, v)| has_placeholders(k) || has_placeholders(v));
                    if any_in_fields {
                        for (k, v) in &step_clone.headers {
                            tmpl.push_str(k);
                            tmpl.push_str(": ");
                            tmpl.push_str(v);
                            tmpl.push('\n');
                        }
                        tmpl.push('\n');
                        tmpl.push_str(&body_str);
                        step_clone.compiled =
                            CompiledRequest::BytecodeTemplate(compile_template(&tmpl, &mut vars));
                    }
                }

                steps.push(CompiledStepRuntime {
                    step: step_clone,
                    captures: caps,
                    assertions: asserts,
                });
            }
            compiled_scenarios.push(CompiledScenarioRuntime { steps });
        }

        let alias = AliasTable::build(&weights);
        let mut feeders = Vec::with_capacity(plan.feeders.len());
        for df in &plan.feeders {
            let strat = FeederStrategy::parse(&df.strategy)?;
            feeders.push(MmapFeeder::open(&df.name, Path::new(&df.path), strat)?);
        }

        let bundle = Arc::new(PreparedScenarioBundle {
            scenarios: compiled_scenarios,
            alias,
            vars,
            feeders,
        });
        (ExecutionBundle::DynamicHyper(bundle), EngineMode::Hyper)
    };

    // Determine worker count & concurrency
    let concurrency = match &config.load_model {
        LoadModel::ClosedLoop { concurrency, .. } => (*concurrency).max(1),
        LoadModel::OpenLoop { max_in_flight, .. } => (*max_in_flight).clamp(1, 64),
        _ => 4,
    };
    let core_ids = core_affinity::get_core_ids().unwrap_or_default();
    let default_workers = core_ids
        .len()
        .max(std::thread::available_parallelism().map_or(1, |n| n.get()));
    let worker_count = config
        .threads
        .unwrap_or(default_workers)
        .max(1)
        .min(concurrency);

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

    let mut handles = Vec::with_capacity(worker_count);
    for worker_idx in 0..worker_count {
        let core_id = if config.worker_model == WorkerModel::ThreadPerCore && !core_ids.is_empty() {
            Some(core_ids[worker_idx % core_ids.len()])
        } else {
            None
        };
        let cfg = config.clone();
        let bnd = match &exec_bundle {
            ExecutionBundle::StaticLean(b) => ExecutionBundle::StaticLean(b.clone()),
            ExecutionBundle::DynamicHyper(b) => ExecutionBundle::DynamicHyper(b.clone()),
        };
        let tok = cancel.clone();
        let wd = watchdog_counters.clone();
        let base_vus = concurrency / worker_count;
        let rem_vus = concurrency % worker_count;
        let local_vus = if worker_idx < rem_vus {
            base_vus + 1
        } else {
            base_vus
        }
        .max(1);
        let worker_quota = config.max_requests.map(|total| {
            let b = total / worker_count as u64;
            let r = total % worker_count as u64;
            if (worker_idx as u64) < r { b + 1 } else { b }
        });

        let handle = std::thread::Builder::new()
            .name(format!("celer-sc-w{worker_idx}"))
            .spawn(move || {
                if let Some(cid) = core_id {
                    let _ = core_affinity::set_for_current(cid);
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("failed to build scenario worker runtime");
                let local = LocalSet::new();
                local.block_on(&rt, async move {
                    run_scenario_worker(worker_idx, local_vus, worker_quota, cfg, bnd, tok, wd)
                        .await
                })
            })
            .map_err(|e| {
                CelerError::RuntimeFailure(format!("failed to spawn scenario worker: {e}"))
            })?;
        handles.push(handle);
    }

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
    .map_err(|e| CelerError::RuntimeFailure(format!("scenario worker join error: {e}")))?;

    watchdog_cancel.cancel();
    let wd_report = watchdog.finish().await;

    let measured_secs = (run_clock.delta_as_nanos(run_start_raw, run_clock.raw()) as f64
        / 1_000_000_000.0)
        .max(1e-6);
    let finished_at = Utc::now();

    let first_url = plan.base_url.as_ref().or_else(|| {
        plan.scenarios
            .first()
            .and_then(|s| s.steps.first())
            .map(|st| &st.url)
    });
    let target_label = first_url
        .map(|u| redact_url(u, config.redact_secrets))
        .unwrap_or_else(|| plan.name.clone());

    let metadata = RunMetadata {
        celer_version: env!("CARGO_PKG_VERSION").to_string(),
        started_at,
        finished_at,
        target: target_label,
        method: "SCENARIO".to_string(),
        protocol: if config.protocol.http2 {
            "HTTP/2".into()
        } else {
            "HTTP/1.1".into()
        },
        engine_used,
        worker_model: config.worker_model,
        workers: worker_count,
        load_model: config.load_model.clone(),
        interrupted: cancel.is_cancelled(),
    };

    Ok(MetricsAggregator::aggregate(
        &worker_metrics,
        metadata,
        measured_secs,
        wd_report.telemetry,
        control.bookmarks(),
        &config.thresholds,
        config.fail_on_saturation,
        wd_report.saturation_reasons,
    ))
}

async fn run_scenario_worker(
    worker_idx: usize,
    local_vus: usize,
    worker_quota: Option<u64>,
    config: RunConfig,
    bundle: ExecutionBundle,
    external_cancel: CancellationToken,
    watchdog_counters: Arc<WatchdogCounters>,
) -> WorkerMetrics {
    let clock = Clock::new();
    let expected_secs = config.duration.map_or(60, |d| d.as_secs() as usize);
    let metrics = Rc::new(RefCell::new(WorkerMetrics::new(
        worker_idx,
        false,
        expected_secs,
    )));

    let stop = CancellationToken::new();
    let stop_ext = stop.clone();
    tokio::task::spawn_local(async move {
        external_cancel.cancelled().await;
        stop_ext.cancel();
    });

    if let Some(dur) = config.duration.filter(|d| !d.is_zero()) {
        let stop_dur = stop.clone();
        tokio::task::spawn_local(async move {
            tokio::select! {
                _ = stop_dur.cancelled() => {}
                _ = tokio::time::sleep(dur) => stop_dur.cancel(),
            }
        });
    }

    let shared_cfg = Rc::new(config);
    let start_raw = clock.raw();
    let mut vu_handles = Vec::with_capacity(local_vus);

    match bundle {
        ExecutionBundle::StaticLean(static_bundle) => {
            for vu_idx in 0..local_vus {
                let vu_quota = worker_quota.map(|q| {
                    let b = q / local_vus as u64;
                    let r = q % local_vus as u64;
                    if (vu_idx as u64) < r { b + 1 } else { b }
                });
                let cfg = shared_cfg.clone();
                let bnd = static_bundle.clone();
                let clk = clock.clone();
                let stop_tok = stop.clone();
                let wd = watchdog_counters.clone();
                let m = metrics.clone();
                let seed = shared_cfg
                    .seed
                    .unwrap_or(0xCE1E_0003)
                    .wrapping_add((worker_idx as u64) * 1024 + vu_idx as u64);

                vu_handles.push(tokio::task::spawn_local(async move {
                    run_static_scenario_vu(
                        vu_quota,
                        cfg,
                        bnd,
                        clk,
                        start_raw,
                        stop_tok,
                        wd,
                        m,
                        SmallRng::seed_from_u64(seed),
                    )
                    .await;
                }));
            }
        }
        ExecutionBundle::DynamicHyper(dyn_bundle) => {
            for vu_idx in 0..local_vus {
                let vu_quota = worker_quota.map(|q| {
                    let b = q / local_vus as u64;
                    let r = q % local_vus as u64;
                    if (vu_idx as u64) < r { b + 1 } else { b }
                });
                let cfg = shared_cfg.clone();
                let bnd = dyn_bundle.clone();
                let clk = clock.clone();
                let stop_tok = stop.clone();
                let wd = watchdog_counters.clone();
                let m = metrics.clone();
                let seed = shared_cfg
                    .seed
                    .unwrap_or(0xCE1E_0003)
                    .wrapping_add((worker_idx as u64) * 1024 + vu_idx as u64);

                vu_handles.push(tokio::task::spawn_local(async move {
                    run_scenario_vu(
                        vu_quota,
                        cfg,
                        bnd,
                        clk,
                        start_raw,
                        stop_tok,
                        wd,
                        m,
                        SmallRng::seed_from_u64(seed),
                    )
                    .await;
                }));
            }
        }
    }

    for h in vu_handles {
        let _ = h.await;
    }

    Rc::try_unwrap(metrics)
        .unwrap_or_else(|_| panic!("all scenario VU tasks completed"))
        .into_inner()
}

#[allow(clippy::too_many_arguments)]
async fn run_static_scenario_vu(
    quota: Option<u64>,
    config: Rc<RunConfig>,
    bundle: Arc<PreparedStaticBundle>,
    clock: Clock,
    start_raw: u64,
    stop: CancellationToken,
    watchdog_counters: Arc<WatchdogCounters>,
    metrics: Rc<RefCell<WorkerMetrics>>,
    mut rng: SmallRng,
) {
    let mut conns: Vec<LeanConnection> = bundle
        .origins
        .iter()
        .map(|origin| {
            LeanConnection::new(
                origin.dns.clone(),
                origin.tls.clone(),
                config.protocol.local_addrs.clone(),
                watchdog_counters.clone(),
                config.protocol.keep_alive,
                config.record_phase_timings,
            )
        })
        .collect();

    let mut iterations = 0u64;
    let mut req_id = 0u64;

    loop {
        if stop.is_cancelled() {
            break;
        }
        if let Some(q) = quota
            && iterations >= q
        {
            break;
        }
        iterations += 1;

        let sc_idx = bundle.alias.sample(&mut rng);
        let scenario = &bundle.scenarios[sc_idx];

        let mut aborted = false;
        for step in &scenario.steps {
            if stop.is_cancelled() {
                break;
            }
            req_id += 1;

            match conns[step.origin_idx]
                .execute(&step.wire_req, config.timeout, &clock)
                .await
            {
                Ok(resp) => {
                    let elapsed_s = (clock.delta_as_nanos(start_raw, resp.completed_raw)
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
                Err((kind, phases, elapsed_ns)) => {
                    metrics
                        .borrow_mut()
                        .record_error(req_id, kind, elapsed_ns, &phases);
                    aborted = true;
                    break;
                }
            }

            if let Some(tt) = step.think_time
                && !tt.min.is_zero()
            {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = tokio::time::sleep(tt.min) => {}
                }
            }
        }

        if aborted {
            metrics.borrow_mut().scenario_aborts += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_scenario_vu(
    quota: Option<u64>,
    config: Rc<RunConfig>,
    bundle: Arc<PreparedScenarioBundle>,
    clock: Clock,
    start_raw: u64,
    stop: CancellationToken,
    watchdog_counters: Arc<WatchdogCounters>,
    metrics: Rc<RefCell<WorkerMetrics>>,
    mut rng: SmallRng,
) {
    let mut conns: HashMap<String, HyperConnection> = HashMap::new();
    let mut slots: Vec<Option<String>> = vec![None; bundle.vars.len()];
    let mut scratch = BytesMut::with_capacity(1024);
    let mut iterations = 0u64;
    let mut req_id = 0u64;

    loop {
        if stop.is_cancelled() {
            break;
        }
        if let Some(q) = quota
            && iterations >= q
        {
            break;
        }
        iterations += 1;

        // Clear per-iteration variable slots and pull fresh rows from mmap feeders.
        slots.fill(None);
        let mut feeder_ok = true;
        for feeder in &bundle.feeders {
            if !feeder.next_into_slots(&bundle.vars, &mut slots, &mut rng) {
                feeder_ok = false;
                break;
            }
        }
        if !feeder_ok {
            break; // Unique feeder exhausted
        }

        let sc_idx = bundle.alias.sample(&mut rng);
        let scenario = &bundle.scenarios[sc_idx];

        let mut aborted = false;
        for compiled_step in &scenario.steps {
            if stop.is_cancelled() {
                break;
            }
            req_id += 1;

            // Render dynamic bytecode template OR use static step fields.
            let (method, url, headers, body) = match &compiled_step.step.compiled {
                CompiledRequest::BytecodeTemplate(segs) => {
                    render_template(segs, &slots, &mut rng, &mut scratch);
                    match parse_rendered_request(&scratch) {
                        Ok(parts) => parts,
                        Err(_) => {
                            aborted = true;
                            break;
                        }
                    }
                }
                _ => {
                    let m = Method::from_bytes(compiled_step.step.method.as_bytes())
                        .unwrap_or(Method::GET);
                    (
                        m,
                        compiled_step.step.url.clone(),
                        compiled_step.step.headers.clone(),
                        compiled_step.step.body.clone(),
                    )
                }
            };

            if config.guardrails.validate_url(&url).is_err() {
                aborted = true;
                break;
            }

            let origin_key = format!(
                "{}://{}:{}",
                url.scheme(),
                url.host_str().unwrap_or(""),
                url.port_or_known_default().unwrap_or(80)
            );

            if !conns.contains_key(&origin_key) {
                let Ok(dns) = DnsCache::new(&url, &config.dns, &config.guardrails).await else {
                    metrics.borrow_mut().record_error(
                        req_id,
                        TransportErrorKind::DnsError,
                        0,
                        &PhaseTimings::default(),
                    );
                    aborted = true;
                    break;
                };
                let tls = if url.scheme().eq_ignore_ascii_case("https") {
                    let alpn = if config.protocol.http2 {
                        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                    } else {
                        vec![b"http/1.1".to_vec()]
                    };
                    TlsContext::build(&url, &config.tls, alpn).ok()
                } else {
                    None
                };
                conns.insert(
                    origin_key.clone(),
                    HyperConnection::new(
                        dns,
                        tls,
                        config.protocol.clone(),
                        config.protocol.local_addrs.clone(),
                        watchdog_counters.clone(),
                        config.record_phase_timings,
                    ),
                );
            }

            let conn = conns.get_mut(&origin_key).unwrap();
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
            let Ok(uri) = uri_str.parse::<Uri>() else {
                aborted = true;
                break;
            };

            let mut hmap = HeaderMap::new();
            if let Some(host) = url.host_str() {
                let hval = match url.port() {
                    Some(p) => format!("{host}:{p}"),
                    None => host.to_string(),
                };
                if let Ok(hv) = HeaderValue::from_str(&hval) {
                    hmap.insert(http::header::HOST, hv);
                }
            }
            for (k, v) in &headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    hmap.append(hn, hv);
                }
            }

            let need_body =
                !compiled_step.captures.is_empty() || !compiled_step.assertions.is_empty();
            let res = if need_body {
                conn.execute_with_body(&method, &uri, &hmap, &body, config.timeout, &clock)
                    .await
            } else {
                conn.execute(&method, &uri, &hmap, &body, config.timeout, &clock)
                    .await
                    .map(|r| (r, Vec::new(), Bytes::new()))
            };

            match res {
                Ok((resp, resp_headers, resp_body)) => {
                    let elapsed_s = (clock.delta_as_nanos(start_raw, resp.completed_raw)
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

                    if need_body {
                        let parsed_json: Option<serde_json::Value> =
                            serde_json::from_slice(&resp_body).ok();
                        let view = ResponseView {
                            status: resp.status_code,
                            duration_ms: resp.raw_latency_ns as f64 / 1_000_000.0,
                            headers: &resp_headers,
                            body: &resp_body,
                        };

                        // Evaluate captures first so downstream steps can reference them.
                        for cap in &compiled_step.captures {
                            match cap.extract(&view, parsed_json.as_ref()) {
                                Some(val) => {
                                    if cap.slot_id < slots.len() {
                                        slots[cap.slot_id] = Some(val);
                                    }
                                }
                                None => {
                                    // Required capture missing -> abort remainder of this iteration.
                                    metrics.borrow_mut().assertion_failures += 1;
                                    aborted = true;
                                }
                            }
                        }

                        // Evaluate assertions.
                        for assert_rule in &compiled_step.assertions {
                            if !assert_rule.evaluate(&view, parsed_json.as_ref()) {
                                metrics.borrow_mut().assertion_failures += 1;
                                aborted = true;
                            }
                        }

                        if aborted {
                            break;
                        }
                    }
                }
                Err((kind, phases, elapsed_ns)) => {
                    metrics
                        .borrow_mut()
                        .record_error(req_id, kind, elapsed_ns, &phases);
                    aborted = true;
                    break;
                }
            }

            if let Some(tt) = compiled_step.step.think_time
                && !tt.min.is_zero()
            {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = tokio::time::sleep(tt.min) => {}
                }
            }
        }

        if aborted {
            metrics.borrow_mut().scenario_aborts += 1;
        }
    }
}

/// Parses a rendered template buffer (`METHOD URL\nHeader: Val\n\n<body>`) back into HTTP parts.
type RenderedRequestParts = (Method, Url, Vec<(String, String)>, Bytes);

fn parse_rendered_request(buf: &[u8]) -> Result<RenderedRequestParts, CelerError> {
    let text = std::str::from_utf8(buf)
        .map_err(|e| CelerError::ParseError(format!("non-UTF-8 rendered request: {e}")))?;
    let (head, body) = text.split_once("\n\n").unwrap_or((text, ""));
    let mut lines = head.lines();
    let req_line = lines
        .next()
        .ok_or_else(|| CelerError::ParseError("empty rendered request".into()))?;
    let (m_str, u_str) = req_line
        .split_once(' ')
        .ok_or_else(|| CelerError::ParseError(format!("malformed request line '{req_line}'")))?;
    let method = Method::from_bytes(m_str.trim().as_bytes())
        .map_err(|e| CelerError::ParseError(format!("invalid method '{m_str}': {e}")))?;
    let url = Url::parse(u_str.trim())
        .map_err(|e| CelerError::ParseError(format!("invalid rendered URL '{u_str}': {e}")))?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok((
        method,
        url,
        headers,
        Bytes::copy_from_slice(body.as_bytes()),
    ))
}
