use crate::protocol::{CoordinatorMsg, WorkerMsg, now_utc_ns, recv_frame, send_frame};
use celer_core::{
    CelerError, Guardrails, LiveControl, LiveSnapshot, LoadEngine, MetricsSink, RequestSample,
    RunBookmark,
};
use celer_engine::CelerEngine;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

/// Configuration for a distributed worker daemon (`celer cluster worker`).
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub coordinator: SocketAddr,
    pub worker_id: String,
    pub token: Option<String>,
    pub threads: Option<usize>,
    pub local_guardrails: Guardrails,
}

struct ClusterLiveSink {
    worker_id: String,
    tx: tokio::sync::mpsc::UnboundedSender<WorkerMsg>,
}

impl MetricsSink for ClusterLiveSink {
    fn on_snapshot(&self, snapshot: &LiveSnapshot) {
        let _ = self.tx.send(WorkerMsg::LiveUpdate {
            worker_id: self.worker_id.clone(),
            snapshot: snapshot.clone(),
        });
    }

    fn on_sample(&self, _sample: &RequestSample) {}
    fn on_bookmark(&self, _bookmark: &RunBookmark) {}
}

/// Connects to the coordinator, executes one complete distributed run lifecycle, and returns cleanly.
pub async fn run_worker_once(
    cfg: &WorkerConfig,
    cancel: CancellationToken,
) -> Result<(), CelerError> {
    let mut stream = {
        let mut last_err = None;
        let mut connected = None;
        for attempt in 0..20 {
            match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(cfg.coordinator))
                .await
            {
                Ok(Ok(s)) => {
                    connected = Some(s);
                    break;
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused && attempt < 19 => {
                    last_err = Some(e);
                    tokio::select! {
                        _ = cancel.cancelled() => return Err(CelerError::Interrupted),
                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                }
                Ok(Err(e)) => {
                    last_err = Some(e);
                    break;
                }
                Err(_) => {
                    last_err = Some(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "connect timed out",
                    ));
                    break;
                }
            }
        }
        match connected {
            Some(s) => s,
            None => {
                return Err(CelerError::RuntimeFailure(format!(
                    "failed to connect to cluster coordinator {}: {}",
                    cfg.coordinator,
                    last_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "unknown error".into())
                )));
            }
        }
    };
    let _ = stream.set_nodelay(true);

    let physical_cores = cfg.threads.unwrap_or_else(|| {
        core_affinity::get_core_ids()
            .map(|c| c.len())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
    });

    // Phase 1: Registration
    send_frame(
        &mut stream,
        &WorkerMsg::Hello {
            worker_id: cfg.worker_id.clone(),
            hostname: std::env::var("HOSTNAME").unwrap_or_else(|_| "worker".into()),
            physical_cores,
            supports_io_uring: celer_engine::io_uring_backend::is_io_uring_supported(),
            local_ips: Vec::new(),
            memory_bytes: 0,
            celer_version: env!("CARGO_PKG_VERSION").to_string(),
            token: cfg.token.clone(),
        },
    )
    .await?;

    match recv_frame::<_, CoordinatorMsg>(&mut stream).await? {
        Some(CoordinatorMsg::Welcome { .. }) => {}
        Some(CoordinatorMsg::Reject { reason }) => {
            return Err(CelerError::GuardrailViolation(format!(
                "coordinator rejected worker: {reason}"
            )));
        }
        other => {
            return Err(CelerError::RuntimeFailure(format!(
                "unexpected coordinator handshake response: {other:?}"
            )));
        }
    }

    // Phase 2 & 3: Clock sync pings followed by StartPlan
    let mut clock_offset_ns = 0i64;
    let (mut run_cfg, mut plan) = loop {
        match recv_frame::<_, CoordinatorMsg>(&mut stream).await? {
            Some(CoordinatorMsg::ClockPing { seq, sent_utc_ns }) => {
                let local_ns = now_utc_ns();
                clock_offset_ns = local_ns - sent_utc_ns;
                send_frame(
                    &mut stream,
                    &WorkerMsg::ClockPong {
                        seq,
                        sent_utc_ns,
                        worker_utc_ns: local_ns,
                    },
                )
                .await?;
            }
            Some(CoordinatorMsg::StartPlan {
                config,
                mut plan,
                step_bodies,
                ..
            }) => {
                for (sc, sc_bodies) in plan.scenarios.iter_mut().zip(step_bodies) {
                    for (step, body) in sc.steps.iter_mut().zip(sc_bodies) {
                        if !body.is_empty() {
                            step.body = body.into();
                        }
                    }
                }
                break (*config, *plan);
            }
            Some(CoordinatorMsg::Abort { reason }) => {
                return Err(CelerError::RuntimeFailure(format!(
                    "aborted by coordinator: {reason}"
                )));
            }
            None => {
                return Err(CelerError::RuntimeFailure(
                    "coordinator closed connection before StartPlan".into(),
                ));
            }
            _ => {}
        }
    };

    // Recompile static wire slabs after JSON deserialization (skipping templated steps with `{{...}}`).
    for sc in &mut plan.scenarios {
        for step in &mut sc.steps {
            let has_tpl = step.url_template.is_some()
                || step.url.as_str().contains("{{")
                || step
                    .headers
                    .iter()
                    .any(|(k, v)| k.contains("{{") || v.contains("{{"))
                || std::str::from_utf8(&step.body).is_ok_and(|b| b.contains("{{"));
            if !has_tpl
                && matches!(step.compiled, celer_core::CompiledRequest::Empty)
                && let Ok(m) = http::Method::from_bytes(step.method.as_bytes())
                && let Ok(wire) = celer_core::build_http1_wire_request(
                    &m,
                    &step.url,
                    &step.headers,
                    &step.body,
                    run_cfg.protocol.keep_alive,
                )
            {
                step.compiled = celer_core::CompiledRequest::StaticWire(wire);
            }
        }
    }

    // Enforce local worker guardrails (never widen!)
    run_cfg.guardrails.tighten_with(&cfg.local_guardrails);
    if let Some(t) = cfg.threads {
        run_cfg.threads = Some(t);
    }
    let urls = plan.target_urls();
    if let Err(err) = run_cfg.guardrails.validate_pre_flight(&run_cfg, &urls) {
        let _ = send_frame(
            &mut stream,
            &WorkerMsg::Rejected {
                worker_id: cfg.worker_id.clone(),
                reason: err.to_string(),
            },
        )
        .await;
        return Err(err);
    }

    send_frame(
        &mut stream,
        &WorkerMsg::Ready {
            worker_id: cfg.worker_id.clone(),
        },
    )
    .await?;

    // Phase 4: Synchronized Start Barrier (`Go`)
    let start_at_utc_ns = match recv_frame::<_, CoordinatorMsg>(&mut stream).await? {
        Some(CoordinatorMsg::Go { start_at_utc_ns }) => start_at_utc_ns,
        Some(CoordinatorMsg::Abort { reason }) => {
            return Err(CelerError::RuntimeFailure(format!(
                "aborted at start barrier: {reason}"
            )));
        }
        other => {
            return Err(CelerError::RuntimeFailure(format!(
                "expected Go at start barrier, got {other:?}"
            )));
        }
    };

    let target_local_ns = start_at_utc_ns + clock_offset_ns;
    let wait_ns = target_local_ns - now_utc_ns();
    if wait_ns > 0 {
        let wait_dur = Duration::from_nanos((wait_ns as u64).min(5_000_000_000));
        tokio::select! {
            _ = cancel.cancelled() => return Err(CelerError::Interrupted),
            _ = tokio::time::sleep(wait_dur) => {}
        }
    }

    // Phase 5: Execute local CelerEngine while streaming live snapshots + heartbeats + receiving AdjustLoad/Abort
    let (mut r_half, mut w_half) = stream.into_split();
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<WorkerMsg>();

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if send_frame(&mut w_half, &msg).await.is_err() {
                break;
            }
        }
        w_half
    });

    let run_cancel = cancel.child_token();
    let control = LiveControl::default();

    let ctrl_clone = control.clone();
    let rc_clone = run_cancel.clone();
    let max_rate_ceiling = run_cfg.guardrails.max_rate;
    let max_conc_ceiling = run_cfg.guardrails.max_concurrency;
    let reader_task = tokio::spawn(async move {
        loop {
            match recv_frame::<_, CoordinatorMsg>(&mut r_half).await {
                Ok(Some(CoordinatorMsg::AdjustLoad {
                    target_rps,
                    target_vus,
                })) => {
                    if target_rps.is_finite() && target_rps > 0.0 {
                        let clamped_rps = match max_rate_ceiling {
                            Some(ceil) => target_rps.min(ceil),
                            None => target_rps,
                        };
                        ctrl_clone.set_target_rps(clamped_rps);
                    }
                    let clamped_vus = match max_conc_ceiling {
                        Some(ceil) => target_vus.max(1).min(ceil.max(1)),
                        None => target_vus.max(1),
                    };
                    ctrl_clone.set_target_vus(clamped_vus);
                }
                Ok(Some(CoordinatorMsg::Abort { .. })) | Ok(None) | Err(_) => {
                    rc_clone.cancel();
                    break;
                }
                Ok(Some(_)) => {}
            }
        }
    });

    let hb_tx = out_tx.clone();
    let hb_wid = cfg.worker_id.clone();
    let hb_cancel = run_cancel.clone();
    let hb_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                _ = hb_cancel.cancelled() => break,
                _ = tick.tick() => {
                    let _ = hb_tx.send(WorkerMsg::Heartbeat {
                        worker_id: hb_wid.clone(),
                        utc_ns: now_utc_ns(),
                    });
                }
            }
        }
    });

    let sink = ClusterLiveSink {
        worker_id: cfg.worker_id.clone(),
        tx: out_tx.clone(),
    };
    let engine = CelerEngine::new();
    let run_res = engine
        .run(&run_cfg, &plan, &sink, &control, run_cancel.clone())
        .await;

    hb_task.abort();
    let _ = hb_task.await;
    reader_task.abort();
    let _ = reader_task.await;
    drop(sink);

    // Phase 6: Send FinalReport (or Error)
    match run_res {
        Ok(report) => {
            let _ = out_tx.send(WorkerMsg::FinalReport {
                worker_id: cfg.worker_id.clone(),
                report: Box::new(report),
            });
            drop(out_tx);
            let _ = writer_task.await;
            Ok(())
        }
        Err(err) => {
            let _ = out_tx.send(WorkerMsg::Error {
                worker_id: cfg.worker_id.clone(),
                message: err.to_string(),
            });
            drop(out_tx);
            let _ = writer_task.await;
            Err(err)
        }
    }
}
