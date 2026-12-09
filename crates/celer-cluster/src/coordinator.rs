use crate::merge::merge_worker_reports;
use crate::partition::{
    OnWorkerLoss, PartitionStrategy, compute_worker_weights, partition_config_for_worker,
};
use crate::protocol::{
    CoordinatorMsg, WorkerMsg, now_utc_ns, recv_frame, send_frame, tokens_match,
    versions_compatible,
};
use celer_core::{
    CelerError, LiveControl, LiveSnapshot, MetricsSink, RunConfig, RunReport, ScenarioPlan,
};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

/// Configuration for the distributed cluster coordinator (`celer cluster run`).
#[derive(Debug, Clone)]
pub struct CoordinatorConfig {
    pub listen: SocketAddr,
    pub expected_workers: usize,
    pub token: Option<String>,
    pub partition: PartitionStrategy,
    pub on_worker_loss: OnWorkerLoss,
    pub wait_timeout: Duration,
    pub start_barrier_delay: Duration,
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 7777)),
            expected_workers: 1,
            token: None,
            partition: PartitionStrategy::CoreWeighted,
            on_worker_loss: OnWorkerLoss::Abort,
            wait_timeout: Duration::from_secs(60),
            start_barrier_delay: Duration::from_millis(200),
        }
    }
}

struct ConnectedWorker {
    worker_id: String,
    physical_cores: usize,
    rtt_ns: i64,
    stream: TcpStream,
}

/// Runs the distributed coordinator lifecycle on an already-bound `TcpListener` (enabling
/// ephemeral port `0` binding in tests as well as explicit `--listen` in production).
pub async fn run_coordinator_on_listener(
    listener: TcpListener,
    coord_cfg: &CoordinatorConfig,
    run_cfg: &RunConfig,
    plan: &ScenarioPlan,
    sink: &dyn MetricsSink,
    control: &LiveControl,
    cancel: CancellationToken,
) -> Result<RunReport, CelerError> {
    // Pre-flight guardrail validation on coordinator BEFORE dispatching anything to workers.
    let urls = plan.target_urls();
    run_cfg.guardrails.validate_pre_flight(run_cfg, &urls)?;

    let expected = coord_cfg.expected_workers.max(1);
    let coord_ver = env!("CARGO_PKG_VERSION");

    // Phase 1: Registration
    let mut workers: Vec<ConnectedWorker> = Vec::with_capacity(expected);
    let accept_deadline = tokio::time::Instant::now() + coord_cfg.wait_timeout;

    while workers.len() < expected {
        let rem = accept_deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(CelerError::RuntimeFailure(format!(
                "timed out waiting for {expected} cluster workers (only {} connected)",
                workers.len()
            )));
        }

        let (mut stream, _peer) = tokio::select! {
            _ = cancel.cancelled() => return Err(CelerError::Interrupted),
            res = tokio::time::timeout(rem, listener.accept()) => {
                match res {
                    Ok(Ok(pair)) => pair,
                    Ok(Err(e)) => return Err(CelerError::Io(e)),
                    Err(_) => return Err(CelerError::RuntimeFailure(format!(
                        "timed out waiting for {expected} workers"
                    ))),
                }
            }
        };
        let _ = stream.set_nodelay(true);

        let Some(WorkerMsg::Hello {
            worker_id,
            physical_cores,
            celer_version,
            token,
            ..
        }) = recv_frame(&mut stream).await?
        else {
            let _ = send_frame(
                &mut stream,
                &CoordinatorMsg::Reject {
                    reason: "expected WorkerHello as first message".into(),
                },
            )
            .await;
            continue;
        };

        if !tokens_match(coord_cfg.token.as_deref(), token.as_deref()) {
            let _ = send_frame(
                &mut stream,
                &CoordinatorMsg::Reject {
                    reason: "authentication token mismatch".into(),
                },
            )
            .await;
            continue;
        }

        if !versions_compatible(coord_ver, &celer_version) {
            let _ = send_frame(
                &mut stream,
                &CoordinatorMsg::Reject {
                    reason: format!(
                        "version mismatch: coordinator={coord_ver}, worker={celer_version}"
                    ),
                },
            )
            .await;
            continue;
        }

        let worker_index = workers.len();
        send_frame(
            &mut stream,
            &CoordinatorMsg::Welcome {
                worker_index,
                total_workers: expected,
            },
        )
        .await?;

        // Phase 2: 5-round Clock Sync
        let mut min_rtt = i64::MAX;
        for seq in 0..5u32 {
            let t0 = now_utc_ns();
            send_frame(
                &mut stream,
                &CoordinatorMsg::ClockPing {
                    seq,
                    sent_utc_ns: t0,
                },
            )
            .await?;
            if let Some(WorkerMsg::ClockPong { .. }) = recv_frame(&mut stream).await? {
                let rtt = (now_utc_ns() - t0).max(0);
                min_rtt = min_rtt.min(rtt);
            }
        }
        let rtt_ns = if min_rtt == i64::MAX { 0 } else { min_rtt };

        workers.push(ConnectedWorker {
            worker_id,
            physical_cores: physical_cores.max(1),
            rtt_ns,
            stream,
        });
    }

    // Phase 3: Topology-aware Partitioning & Plan Dispatch
    let cores: Vec<usize> = workers.iter().map(|w| w.physical_cores).collect();
    let weights = compute_worker_weights(&cores, coord_cfg.partition);
    let total_workers = workers.len();

    let step_bodies: Vec<Vec<Vec<u8>>> = plan
        .scenarios
        .iter()
        .map(|sc| sc.steps.iter().map(|st| st.body.to_vec()).collect())
        .collect();

    for (idx, w) in workers.iter_mut().enumerate() {
        let part_cfg = partition_config_for_worker(run_cfg, idx, &weights);
        send_frame(
            &mut w.stream,
            &CoordinatorMsg::StartPlan {
                config: Box::new(part_cfg),
                plan: Box::new(plan.clone()),
                step_bodies: step_bodies.clone(),
                worker_index: idx,
                total_workers,
            },
        )
        .await?;
    }

    // Wait for all workers to reply `WorkerReady` (bounded by explicit 15s timeout).
    for w in &mut workers {
        let ready_frame = tokio::time::timeout(
            Duration::from_secs(15),
            recv_frame::<_, WorkerMsg>(&mut w.stream),
        )
        .await
        .map_err(|_| {
            CelerError::RuntimeFailure(format!(
                "timed out waiting for worker '{}' Ready response",
                w.worker_id
            ))
        })??;
        match ready_frame {
            Some(WorkerMsg::Ready { .. }) => {}
            Some(WorkerMsg::Rejected { worker_id, reason }) => {
                return Err(CelerError::GuardrailViolation(format!(
                    "worker '{worker_id}' rejected plan: {reason}"
                )));
            }
            other => {
                return Err(CelerError::RuntimeFailure(format!(
                    "unexpected response during plan ready barrier from '{}': {other:?}",
                    w.worker_id
                )));
            }
        }
    }

    // Phase 4: Synchronized Start Barrier
    let max_rtt_ns = workers.iter().map(|w| w.rtt_ns).max().unwrap_or(0);
    let start_at_utc_ns =
        now_utc_ns() + max_rtt_ns + coord_cfg.start_barrier_delay.as_nanos() as i64;
    for w in &mut workers {
        send_frame(&mut w.stream, &CoordinatorMsg::Go { start_at_utc_ns }).await?;
    }

    // Phase 5 & 6: Concurrent worker streaming, live control relay, fault handling, and final merge
    let (event_tx, mut event_rx) =
        tokio::sync::mpsc::unbounded_channel::<(usize, String, WorkerEvent)>();
    let mut abort_txs = Vec::with_capacity(workers.len());
    let mut adjust_txs = Vec::with_capacity(workers.len());
    let mut writer_tasks = Vec::with_capacity(workers.len());
    let mut io_tasks = Vec::with_capacity(workers.len());

    for (idx, w) in workers.into_iter().enumerate() {
        let (mut r_half, mut w_half) = w.stream.into_split();
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel::<CoordinatorMsg>();
        abort_txs.push(cmd_tx.clone());
        adjust_txs.push((weights[idx], cmd_tx));

        let etx = event_tx.clone();
        let wid = w.worker_id;

        let writer_task = tokio::spawn(async move {
            while let Some(msg) = cmd_rx.recv().await {
                if send_frame(&mut w_half, &msg).await.is_err() {
                    break;
                }
            }
        });
        writer_tasks.push(writer_task);

        let reader_task = tokio::spawn(async move {
            loop {
                match recv_frame::<_, WorkerMsg>(&mut r_half).await {
                    Ok(Some(WorkerMsg::LiveUpdate { snapshot, .. })) => {
                        let _ = etx.send((idx, wid.clone(), WorkerEvent::Live(snapshot)));
                    }
                    Ok(Some(WorkerMsg::Heartbeat { .. })) => {}
                    Ok(Some(WorkerMsg::FinalReport { report, .. })) => {
                        let _ = etx.send((idx, wid.clone(), WorkerEvent::Final(report)));
                        break;
                    }
                    Ok(Some(WorkerMsg::Error { message, .. })) => {
                        let _ = etx.send((idx, wid.clone(), WorkerEvent::Lost(message)));
                        break;
                    }
                    Ok(None) => {
                        let _ =
                            etx.send((idx, wid.clone(), WorkerEvent::Lost("disconnected".into())));
                        break;
                    }
                    Ok(Some(_)) => {}
                    Err(e) => {
                        let _ = etx.send((idx, wid.clone(), WorkerEvent::Lost(e.to_string())));
                        break;
                    }
                }
            }
        });
        io_tasks.push(reader_task);
    }
    drop(event_tx);

    let mut final_reports: Vec<(String, RunReport)> = Vec::with_capacity(total_workers);
    let mut latest_snaps: Vec<Option<LiveSnapshot>> = vec![None; total_workers];
    let mut lost_workers = 0usize;
    let mut last_rps = control.target_rps();
    let mut last_vus = control.target_vus();
    let mut ctrl_tick = tokio::time::interval(Duration::from_millis(250));
    ctrl_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    while final_reports.len() + lost_workers < total_workers {
        tokio::select! {
            _ = cancel.cancelled() => {
                for tx in &abort_txs {
                    let _ = tx.send(CoordinatorMsg::Abort { reason: "coordinator cancelled".into() });
                }
                break;
            }
            _ = ctrl_tick.tick() => {
                let cur_rps = control.target_rps();
                let cur_vus = control.target_vus();
                if (cur_rps - last_rps).abs() > 0.01 || cur_vus != last_vus {
                    last_rps = cur_rps;
                    last_vus = cur_vus;
                    for (weight, tx) in &adjust_txs {
                        let _ = tx.send(CoordinatorMsg::AdjustLoad {
                            target_rps: cur_rps * *weight,
                            target_vus: ((cur_vus as f64) * *weight).round().max(1.0) as usize,
                        });
                    }
                }
            }
            maybe_ev = event_rx.recv() => {
                let Some((idx, wid, ev)) = maybe_ev else {
                    break;
                };
                match ev {
                    WorkerEvent::Live(snap) => {
                        latest_snaps[idx] = Some(snap);
                        let merged_snap = merge_live_snapshots(&latest_snaps);
                        sink.on_snapshot(&merged_snap);
                    }
                    WorkerEvent::Final(rep) => {
                        final_reports.push((wid, *rep));
                        if final_reports.len() == total_workers {
                            break;
                        }
                    }
                    WorkerEvent::Lost(reason) => {
                        match coord_cfg.on_worker_loss {
                            OnWorkerLoss::Abort => {
                                for tx in &abort_txs {
                                    let _ = tx.send(CoordinatorMsg::Abort {
                                        reason: format!("worker '{wid}' lost: {reason}"),
                                    });
                                }
                                // Close command channels so writer tasks flush queued Abort frames and exit.
                                drop(abort_txs);
                                drop(adjust_txs);
                                let flush_deadline =
                                    tokio::time::Instant::now() + Duration::from_millis(250);
                                for mut wt in writer_tasks {
                                    if tokio::time::timeout_at(flush_deadline, &mut wt)
                                        .await
                                        .is_err()
                                    {
                                        wt.abort();
                                        let _ = wt.await;
                                    }
                                }
                                for t in io_tasks {
                                    t.abort();
                                }
                                return Err(CelerError::RuntimeFailure(format!(
                                    "cluster worker '{wid}' lost mid-run ({reason}); aborting per --on-worker-loss abort"
                                )));
                            }
                            OnWorkerLoss::Continue => {
                                lost_workers += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    drop(abort_txs);
    drop(adjust_txs);
    for mut wt in writer_tasks {
        if tokio::time::timeout(Duration::from_secs(2), &mut wt)
            .await
            .is_err()
        {
            wt.abort();
            let _ = wt.await;
        }
    }
    for mut t in io_tasks {
        if tokio::time::timeout(Duration::from_secs(2), &mut t)
            .await
            .is_err()
        {
            t.abort();
            let _ = t.await;
        }
    }

    merge_worker_reports(&final_reports, run_cfg, lost_workers > 0)
}

enum WorkerEvent {
    Live(LiveSnapshot),
    Final(Box<RunReport>),
    Lost(String),
}

fn merge_live_snapshots(snaps: &[Option<LiveSnapshot>]) -> LiveSnapshot {
    let mut out = LiveSnapshot::default();
    for s in snaps.iter().flatten() {
        out.elapsed_secs = out.elapsed_secs.max(s.elapsed_secs);
        out.total_requests += s.total_requests;
        out.interval_rps += s.interval_rps;
        out.error_count += s.error_count;
        out.p50_ms = out.p50_ms.max(s.p50_ms);
        out.p95_ms = out.p95_ms.max(s.p95_ms);
        out.p99_ms = out.p99_ms.max(s.p99_ms);
        out.active_connections += s.active_connections;
        out.generator_saturated |= s.generator_saturated;
    }
    out
}

/// Convenience wrapper binding `coord_cfg.listen` and running the coordinator.
pub async fn run_coordinator(
    coord_cfg: &CoordinatorConfig,
    run_cfg: &RunConfig,
    plan: &ScenarioPlan,
    sink: &dyn MetricsSink,
    control: &LiveControl,
    cancel: CancellationToken,
) -> Result<RunReport, CelerError> {
    let listener = TcpListener::bind(coord_cfg.listen).await.map_err(|e| {
        CelerError::RuntimeFailure(format!(
            "failed to bind cluster coordinator on {}: {e}",
            coord_cfg.listen
        ))
    })?;
    run_coordinator_on_listener(listener, coord_cfg, run_cfg, plan, sink, control, cancel).await
}
