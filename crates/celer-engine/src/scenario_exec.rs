use crate::dns::DnsCache;
use crate::hyper_client::HyperConnection;
use crate::lean_http1::LeanConnection;
use crate::tls::TlsContext;
use crate::watchdog::{SaturationWatchdog, WatchdogCounters};
use bytes::{Bytes, BytesMut};
use celer_core::TemplateSegment;
use celer_core::{
    CelerError, CompiledRequest, EngineMode, LiveControl, LoadModel, MetricsSink, PhaseTimings,
    RunConfig, RunMetadata, RunReport, ScenarioPlan, ScenarioStep, ThinkTime, TransportErrorKind,
    WorkerModel, redact_url,
};
use celer_metrics::{MetricsAggregator, WorkerMetrics};
use celer_scenarios::{
    AliasTable, AssertionKind, CaptureKind, CompiledAssertion, CompiledCapture, FeederBinding,
    FeederStrategy, MmapFeeder, ResponseView, SlotValue, VarTable, compile_template,
    has_placeholders, render_template_slots,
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
    needs_body: bool,
    needs_headers: bool,
    needs_json: bool,
    /// Pre-resolved origin index when this step's URL has no placeholders.
    static_origin_idx: Option<usize>,
    /// Pre-compiled HTTP/1.1 wire bytes when this step is static and Lean HTTP/1.1 is eligible.
    static_wire: Option<Bytes>,
    /// Pre-compiled HTTP/1.1 wire template (headers + static-length body) for zero-parse dynamic Lean HTTP/1.1.
    lean_wire_template: Option<Vec<TemplateSegment>>,
}

struct CompiledScenarioRuntime {
    steps: Vec<CompiledStepRuntime>,
}

struct PreparedScenarioBundle {
    scenarios: Vec<CompiledScenarioRuntime>,
    alias: AliasTable,
    vars: VarTable,
    feeders: Vec<(Arc<MmapFeeder>, FeederBinding)>,
    static_origins: Vec<PreparedOrigin>,
    can_use_lean_http1: bool,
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
    /// When all scenarios have equal weight, 1 step each, no think time, and share 1 origin
    /// (e.g. `--urls` pointing at one host), cycle pre-compiled wire requests in O(1) round-robin.
    uniform_single_origin_reqs: Option<Vec<Bytes>>,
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
                || st.url_template.is_some()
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

    let all_equal_weight = weights
        .first()
        .is_some_and(|&w0| weights.iter().all(|&w| (w - w0).abs() <= 1e-9));
    let uniform_single_origin_reqs = if origins.len() == 1
        && all_equal_weight
        && !scenarios.is_empty()
        && scenarios
            .iter()
            .all(|sc| sc.steps.len() == 1 && sc.steps[0].think_time.is_none())
    {
        Some(
            scenarios
                .iter()
                .map(|sc| sc.steps[0].wire_req.clone())
                .collect(),
        )
    } else {
        None
    };

    let alias = AliasTable::build(&weights);
    Ok(PreparedStaticBundle {
        origins,
        scenarios,
        alias,
        uniform_single_origin_reqs,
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
        let can_use_lean_http1 = !config.protocol.http2
            && config.protocol.proxy.is_none()
            && config.protocol.follow_redirects == 0
            && config.engine_mode != EngineMode::Hyper;
        let mut vars = VarTable::new();
        let mut compiled_scenarios = Vec::with_capacity(plan.scenarios.len());
        let mut weights = Vec::with_capacity(plan.scenarios.len());
        let mut origin_map: HashMap<(String, String, u16), usize> = HashMap::new();
        let mut static_origins: Vec<PreparedOrigin> = Vec::new();

        for sc in &plan.scenarios {
            weights.push(sc.weight.max(0.0001));
            let mut steps = Vec::with_capacity(sc.steps.len());
            for st in &sc.steps {
                let mut step_clone = st.clone();
                // Prefer the original un-sanitized URL template so `{{...}}` placeholders in YAML/Hurl
                // URLs are preserved for bytecode compilation rather than replaced by `placeholder`.
                let raw_url = step_clone
                    .url_template
                    .clone()
                    .unwrap_or_else(|| step_clone.url.as_str().to_string());
                let body_str = String::from_utf8_lossy(&step_clone.body).into_owned();
                let url_has_dyn = step_clone.url_template.is_some() || has_placeholders(&raw_url);
                let body_has_dyn = has_placeholders(&body_str);
                let hdrs_have_dyn = step_clone
                    .headers
                    .iter()
                    .any(|(k, v)| has_placeholders(k) || has_placeholders(v));
                let has_dyn = matches!(step_clone.compiled, CompiledRequest::BytecodeTemplate(_))
                    || url_has_dyn
                    || body_has_dyn
                    || hdrs_have_dyn;

                let mut caps = Vec::with_capacity(step_clone.captures.len());
                for c in &step_clone.captures {
                    caps.push(CompiledCapture::compile(c, &mut vars)?);
                }
                let mut asserts = Vec::with_capacity(step_clone.assertions.len());
                for a in &step_clone.assertions {
                    asserts.push(CompiledAssertion::compile(a)?);
                }

                if has_dyn {
                    let mut tmpl = format!("{} {}\n", step_clone.method, raw_url);
                    let any_in_fields = url_has_dyn || body_has_dyn || hdrs_have_dyn;
                    if any_in_fields
                        || !matches!(step_clone.compiled, CompiledRequest::BytecodeTemplate(_))
                    {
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

                let needs_json = caps
                    .iter()
                    .any(|c| matches!(c.kind, CaptureKind::JsonPath(_)))
                    || asserts.iter().any(|a| {
                        matches!(
                            a.kind,
                            AssertionKind::JsonPathEq(_, _) | AssertionKind::JsonPathExists(_)
                        )
                    });
                let needs_body = needs_json
                    || caps
                        .iter()
                        .any(|c| matches!(c.kind, CaptureKind::Regex(_) | CaptureKind::XPath(_)))
                    || asserts.iter().any(|a| {
                        matches!(
                            a.kind,
                            AssertionKind::BodyContains(_) | AssertionKind::BodyRegex(_)
                        )
                    });
                let needs_headers = caps
                    .iter()
                    .any(|c| matches!(c.kind, CaptureKind::Header(_)))
                    || asserts
                        .iter()
                        .any(|a| matches!(a.kind, AssertionKind::HeaderEq(_, _)));

                let static_origin_idx = if !url_has_dyn {
                    let key = (
                        step_clone.url.scheme().to_ascii_lowercase(),
                        step_clone.url.host_str().unwrap_or("").to_ascii_lowercase(),
                        step_clone.url.port_or_known_default().unwrap_or(80),
                    );
                    if let Some(&idx) = origin_map.get(&key) {
                        Some(idx)
                    } else if let Ok(dns) =
                        DnsCache::new(&step_clone.url, &config.dns, &config.guardrails).await
                    {
                        let tls = if step_clone.url.scheme().eq_ignore_ascii_case("https") {
                            let alpn = if config.protocol.http2 {
                                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                            } else {
                                vec![b"http/1.1".to_vec()]
                            };
                            TlsContext::build(&step_clone.url, &config.tls, alpn).ok()
                        } else {
                            None
                        };
                        let idx = static_origins.len();
                        static_origins.push(PreparedOrigin { dns, tls });
                        origin_map.insert(key, idx);
                        Some(idx)
                    } else {
                        None
                    }
                } else {
                    None
                };

                let (static_wire, lean_wire_template) =
                    if can_use_lean_http1 && static_origin_idx.is_some() {
                        if !has_dyn {
                            let m = Method::from_bytes(step_clone.method.as_bytes())
                                .unwrap_or(Method::GET);
                            let w = celer_core::build_http1_wire_request(
                                &m,
                                &step_clone.url,
                                &step_clone.headers,
                                &step_clone.body,
                                config.protocol.keep_alive,
                            )
                            .ok();
                            (w, None)
                        } else if !url_has_dyn && !body_has_dyn {
                            // Dynamic headers with static URL & body -> compile direct HTTP/1.1 wire template!
                            let m = Method::from_bytes(step_clone.method.as_bytes())
                                .unwrap_or(Method::GET);
                            if let Ok(raw_wire) = celer_core::build_http1_wire_request(
                                &m,
                                &step_clone.url,
                                &step_clone.headers,
                                &step_clone.body,
                                config.protocol.keep_alive,
                            ) && let Ok(wire_str) = std::str::from_utf8(&raw_wire)
                            {
                                (None, Some(compile_template(wire_str, &mut vars)))
                            } else {
                                (None, None)
                            }
                        } else {
                            (None, None)
                        }
                    } else {
                        (None, None)
                    };

                steps.push(CompiledStepRuntime {
                    step: step_clone,
                    captures: caps,
                    assertions: asserts,
                    needs_body,
                    needs_headers,
                    needs_json,
                    static_origin_idx,
                    static_wire,
                    lean_wire_template,
                });
            }
            compiled_scenarios.push(CompiledScenarioRuntime { steps });
        }

        let alias = AliasTable::build(&weights);
        let mut feeders = Vec::with_capacity(plan.feeders.len());
        for df in &plan.feeders {
            let strat = FeederStrategy::parse(&df.strategy)?;
            let feeder = MmapFeeder::open(&df.name, Path::new(&df.path), strat)?;
            let binding = feeder.bind(&vars);
            feeders.push((feeder, binding));
        }

        let bundle = Arc::new(PreparedScenarioBundle {
            scenarios: compiled_scenarios,
            alias,
            vars,
            feeders,
            static_origins,
            can_use_lean_http1,
        });
        let mode = if can_use_lean_http1 {
            EngineMode::LeanHttp1
        } else {
            EngineMode::Hyper
        };
        (ExecutionBundle::DynamicHyper(bundle), mode)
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
        let core_id = if config.worker_model == WorkerModel::ThreadPerCore && core_ids.len() > 2 {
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

        #[cfg(target_os = "linux")]
        if let ExecutionBundle::StaticLean(ref sb) = bnd
            && matches!(
                cfg.load_model,
                LoadModel::ClosedLoop {
                    think_time: None,
                    ..
                }
            )
            && let Some(ref reqs) = sb.uniform_single_origin_reqs
            && sb.origins.len() == 1
            && sb.origins[0].tls.is_none()
            && cfg.worker_model != WorkerModel::IoUring
            && let Some(addrs) = sb.origins[0].dns.cached_addrs()
        {
            let epoll_cfg = crate::epoll_http1::EpollHttp1Config {
                worker_idx,
                local_vus,
                worker_quota,
                addrs,
                local_addrs: cfg.protocol.local_addrs.clone(),
                wire_reqs: reqs.clone(),
                pipelined_wire: reqs[0].clone(),
                pipeline_depth: 1,
                keep_alive: cfg.protocol.keep_alive,
                decompress: cfg.protocol.decompress,
                record_phase_timings: cfg.record_phase_timings,
                timeout: cfg.timeout,
                warmup: cfg.warmup,
                duration: cfg.duration.filter(|d| !d.is_zero()),
                drain_timeout: cfg.drain_timeout,
            };
            let handle = std::thread::Builder::new()
                .name(format!("celer-sc-ep{worker_idx}"))
                .spawn(move || {
                    if let Some(cid) = core_id {
                        let _ = core_affinity::set_for_current(cid);
                    }
                    crate::epoll_http1::run_epoll_http1_worker(epoll_cfg, wd, tok, None)
                })
                .map_err(|e| {
                    CelerError::RuntimeFailure(format!("failed to spawn scenario worker: {e}"))
                })?;
            handles.push(handle);
            continue;
        }

        let handle = std::thread::Builder::new()
            .name(format!("celer-sc-w{worker_idx}"))
            .spawn(move || {
                if let Some(cid) = core_id {
                    let _ = core_affinity::set_for_current(cid);
                }
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .max_io_events_per_tick(4096)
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
    let stop_flag = Rc::new(std::cell::Cell::new(false));
    {
        let sf = stop_flag.clone();
        let st = stop.clone();
        tokio::task::spawn_local(async move {
            st.cancelled().await;
            sf.set(true);
        });
    }
    let stop_ext = stop.clone();
    let ext_cancel_task = tokio::task::spawn_local(async move {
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
    let current_elapsed_secs = Rc::new(std::cell::Cell::new(0usize));
    let elapsed_ticker = {
        let es = current_elapsed_secs.clone();
        let clk_t = clock.clone();
        let st_t = stop.clone();
        tokio::task::spawn_local(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_millis(100));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = st_t.cancelled() => break,
                    _ = ticker.tick() => {
                        let ns = clk_t.delta_as_nanos(start_raw, clk_t.raw());
                        es.set((ns / 1_000_000_000) as usize);
                    }
                }
            }
        })
    };
    let mut vu_handles = Vec::with_capacity(local_vus);
    let remaining_vus = Rc::new(std::cell::Cell::new(local_vus));
    let all_vus_done = Rc::new(tokio::sync::Notify::new());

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
                let sf = stop_flag.clone();
                let es = current_elapsed_secs.clone();
                let wd = watchdog_counters.clone();
                let m = metrics.clone();
                let rem = remaining_vus.clone();
                let done_notify = all_vus_done.clone();
                let seed = shared_cfg
                    .seed
                    .unwrap_or(0xCE1E_0003)
                    .wrapping_add((worker_idx as u64) * 1024 + vu_idx as u64);

                vu_handles.push(tokio::task::spawn_local(async move {
                    run_static_scenario_vu(
                        vu_idx,
                        vu_quota,
                        cfg,
                        bnd,
                        clk,
                        es,
                        stop_tok,
                        sf,
                        wd,
                        m,
                        SmallRng::seed_from_u64(seed),
                    )
                    .await;
                    let left = rem.get().saturating_sub(1);
                    rem.set(left);
                    if left == 0 {
                        done_notify.notify_one();
                    }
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
                let sf = stop_flag.clone();
                let es = current_elapsed_secs.clone();
                let wd = watchdog_counters.clone();
                let m = metrics.clone();
                let rem = remaining_vus.clone();
                let done_notify = all_vus_done.clone();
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
                        es,
                        stop_tok,
                        sf,
                        wd,
                        m,
                        SmallRng::seed_from_u64(seed),
                    )
                    .await;
                    let left = rem.get().saturating_sub(1);
                    rem.set(left);
                    if left == 0 {
                        done_notify.notify_one();
                    }
                }));
            }
        }
    }

    // Wait for either the run duration/cancel token (`stop`) or natural VU completion (e.g. `-n`
    // quota or unique feeder exhaustion) BEFORE starting the post-stop `drain_timeout`.
    if remaining_vus.get() > 0 {
        tokio::select! {
            _ = stop.cancelled() => {}
            _ = all_vus_done.notified() => {
                stop.cancel();
            }
        }
    } else {
        stop.cancel();
    }

    let drain_deadline = tokio::time::Instant::now() + shared_cfg.drain_timeout;
    let mut idx = 0usize;
    while idx < vu_handles.len() {
        if tokio::time::timeout_at(drain_deadline, &mut vu_handles[idx])
            .await
            .is_err()
        {
            // Drain deadline expired: abort and await all remaining stragglers so every
            // `Rc<RefCell<WorkerMetrics>>` clone is dropped before `Rc::try_unwrap`.
            for straggler in &mut vu_handles[idx..] {
                straggler.abort();
            }
            for straggler in &mut vu_handles[idx..] {
                let _ = straggler.await;
            }
            break;
        }
        idx += 1;
    }
    ext_cancel_task.abort();
    let _ = ext_cancel_task.await;
    elapsed_ticker.abort();
    let _ = elapsed_ticker.await;

    Rc::try_unwrap(metrics)
        .unwrap_or_else(|_| panic!("all scenario VU tasks completed"))
        .into_inner()
}

#[allow(clippy::too_many_arguments)]
async fn run_static_scenario_vu(
    vu_idx: usize,
    quota: Option<u64>,
    config: Rc<RunConfig>,
    bundle: Arc<PreparedStaticBundle>,
    clock: Clock,
    current_elapsed_secs: Rc<std::cell::Cell<usize>>,
    stop: CancellationToken,
    stop_flag: Rc<std::cell::Cell<bool>>,
    watchdog_counters: Arc<WatchdogCounters>,
    metrics: Rc<RefCell<WorkerMetrics>>,
    mut rng: SmallRng,
) {
    // Ultra-fast single-origin round-robin path for uniform multi-URL workloads (`--urls`).
    if let Some(reqs) = &bundle.uniform_single_origin_reqs {
        let origin = &bundle.origins[0];
        let mut conn = LeanConnection::new(
            origin.dns.clone(),
            origin.tls.clone(),
            config.protocol.local_addrs.clone(),
            watchdog_counters,
            config.protocol.keep_alive,
            config.record_phase_timings,
        );
        if config.protocol.decompress {
            conn.set_decompress(true);
        }
        let len = reqs.len();
        let mut idx = vu_idx % len;
        let mut sent = 0u64;
        loop {
            if stop_flag.get() {
                break;
            }
            if let Some(q) = quota
                && sent >= q
            {
                break;
            }
            let wire_req = &reqs[idx];
            idx += 1;
            if idx == len {
                idx = 0;
            }
            sent += 1;
            match conn.execute(wire_req, config.timeout, &clock).await {
                Ok(resp) => {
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
                Err((kind, phases, elapsed_ns)) => {
                    metrics
                        .borrow_mut()
                        .record_error(sent, kind, elapsed_ns, &phases);
                }
            }
        }
        return;
    }

    let mut conns: Vec<LeanConnection> = bundle
        .origins
        .iter()
        .map(|origin| {
            let mut conn = LeanConnection::new(
                origin.dns.clone(),
                origin.tls.clone(),
                config.protocol.local_addrs.clone(),
                watchdog_counters.clone(),
                config.protocol.keep_alive,
                config.record_phase_timings,
            );
            if config.protocol.decompress {
                conn.set_decompress(true);
            }
            conn
        })
        .collect();

    let mut iterations = 0u64;
    let mut req_id = 0u64;

    loop {
        if stop_flag.get() {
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
            if stop_flag.get() {
                break;
            }
            req_id += 1;

            match conns[step.origin_idx]
                .execute(&step.wire_req, config.timeout, &clock)
                .await
            {
                Ok(resp) => {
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
    current_elapsed_secs: Rc<std::cell::Cell<usize>>,
    stop: CancellationToken,
    stop_flag: Rc<std::cell::Cell<bool>>,
    watchdog_counters: Arc<WatchdogCounters>,
    metrics: Rc<RefCell<WorkerMetrics>>,
    mut rng: SmallRng,
) {
    let mut lean_conns: Vec<LeanConnection> = if bundle.can_use_lean_http1 {
        bundle
            .static_origins
            .iter()
            .map(|origin| {
                let mut conn = LeanConnection::new(
                    origin.dns.clone(),
                    origin.tls.clone(),
                    config.protocol.local_addrs.clone(),
                    watchdog_counters.clone(),
                    config.protocol.keep_alive,
                    config.record_phase_timings,
                );
                if config.protocol.decompress {
                    conn.set_decompress(true);
                }
                conn
            })
            .collect()
    } else {
        Vec::new()
    };
    let mut conns: HashMap<String, HyperConnection> = HashMap::new();
    let mut slots: Vec<SlotValue> = vec![SlotValue::default(); bundle.vars.len()];
    let mut scratch = BytesMut::with_capacity(1024);
    let mut resp_hdrs_buf: Vec<(String, String)> = Vec::new();
    let mut resp_body_buf: Vec<u8> = Vec::with_capacity(512);
    let mut iterations = 0u64;
    let mut req_id = 0u64;

    loop {
        if stop_flag.get() {
            break;
        }
        if let Some(q) = quota
            && iterations >= q
        {
            break;
        }
        iterations += 1;

        // Reset per-iteration variable slots while retaining String heap capacity.
        for s in &mut slots {
            s.unset();
        }
        let mut feeder_ok = true;
        for (feeder, binding) in &bundle.feeders {
            if !feeder.next_into_bound_slots(binding, &bundle.vars, &mut slots, &mut rng) {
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
            if stop_flag.get() {
                break;
            }
            req_id += 1;

            // Fast Lean HTTP/1.1 path for pre-compiled static or direct wire-template steps
            // (eliminates Url::parse, HeaderMap, HashMap origin lookup, and Hyper overhead).
            if bundle.can_use_lean_http1
                && let Some(origin_idx) = compiled_step.static_origin_idx
                && (compiled_step.static_wire.is_some()
                    || compiled_step.lean_wire_template.is_some())
            {
                let wire_slice: &[u8] = if let Some(ref w) = compiled_step.static_wire {
                    w.as_ref()
                } else {
                    let segs = compiled_step.lean_wire_template.as_ref().unwrap();
                    render_template_slots(segs, &slots, &mut rng, &mut scratch);
                    &scratch
                };
                let lean_res = lean_conns[origin_idx]
                    .execute_with_body(
                        wire_slice,
                        config.timeout,
                        &clock,
                        compiled_step.needs_headers,
                        compiled_step.needs_body,
                        &mut resp_hdrs_buf,
                        &mut resp_body_buf,
                    )
                    .await;
                match lean_res {
                    Ok(resp) => {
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
                        if !compiled_step.captures.is_empty()
                            || !compiled_step.assertions.is_empty()
                        {
                            let parsed_json: Option<serde_json::Value> = if compiled_step.needs_json
                            {
                                serde_json::from_slice(&resp_body_buf).ok()
                            } else {
                                None
                            };
                            let view = ResponseView {
                                status: resp.status_code,
                                duration_ms: resp.raw_latency_ns as f64 / 1_000_000.0,
                                headers: &resp_hdrs_buf,
                                body: &resp_body_buf,
                            };
                            for cap in &compiled_step.captures {
                                match cap.extract(&view, parsed_json.as_ref()) {
                                    Some(val) => {
                                        if cap.slot_id < slots.len() {
                                            slots[cap.slot_id].assign(&val);
                                        }
                                    }
                                    None => {
                                        metrics.borrow_mut().assertion_failures += 1;
                                        aborted = true;
                                    }
                                }
                            }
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
                continue;
            }

            // Render dynamic bytecode template OR use static step fields.
            let (method, url, headers, body) = match &compiled_step.step.compiled {
                CompiledRequest::BytecodeTemplate(segs) => {
                    render_template_slots(segs, &slots, &mut rng, &mut scratch);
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
            if !config.protocol.http2
                && let Some(host) = url.host_str()
            {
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

                    if need_body {
                        let parsed_json: Option<serde_json::Value> = if compiled_step.needs_json {
                            serde_json::from_slice(&resp_body).ok()
                        } else {
                            None
                        };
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
                                        slots[cap.slot_id].assign(&val);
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
