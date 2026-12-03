use bytes::Bytes;
use celer_cluster::{
    CoordinatorConfig, OnWorkerLoss, PartitionStrategy, WorkerConfig, compute_worker_weights,
    merge_worker_reports, partition_u64, run_coordinator_on_listener, run_worker_once,
    tokens_match, versions_compatible,
};
use celer_core::{
    ClientTelemetry, EngineMode, Guardrails, LiveControl, LoadModel, NoopMetricsSink, PhaseTimings,
    RunConfig, RunMetadata, ScenarioPlan, WorkerModel,
};
use celer_metrics::{MetricsAggregator, WorkerMetrics};
use celer_server::start_test_server;
use chrono::Utc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use url::Url;

#[test]
fn partitioning_auth_and_version_guards() {
    let weights = compute_worker_weights(&[8, 8, 16], PartitionStrategy::CoreWeighted);
    assert!((weights[0] - 0.25).abs() < 1e-9);
    assert!((weights[1] - 0.25).abs() < 1e-9);
    assert!((weights[2] - 0.50).abs() < 1e-9);

    let reqs = partition_u64(100, &weights);
    assert_eq!(reqs, vec![25, 25, 50]);
    assert_eq!(reqs.iter().sum::<u64>(), 100);

    let eq = compute_worker_weights(&[4, 16, 8], PartitionStrategy::Equal);
    let eq_reqs = partition_u64(100, &eq);
    assert_eq!(eq_reqs.iter().sum::<u64>(), 100);

    assert!(tokens_match(Some("abc123"), Some("abc123")));
    assert!(!tokens_match(Some("abc123"), Some("abc124")));
    assert!(!tokens_match(Some("abc123"), None));
    assert!(tokens_match(None, None));

    assert!(versions_compatible("0.1.0", "0.1.9"));
    assert!(!versions_compatible("0.1.0", "0.2.0"));
}

#[test]
fn lossless_v2_merge_matches_single_node_exact_percentiles_and_rolls_up_saturation() {
    let phases = PhaseTimings {
        ttfb_ns: 2_000_000,
        connection_reused: true,
        ..Default::default()
    };
    let make_meta = || RunMetadata {
        celer_version: "0.1.0".into(),
        started_at: Utc::now(),
        finished_at: Utc::now(),
        target: "http://127.0.0.1:8080/".into(),
        method: "GET".into(),
        protocol: "HTTP/1.1".into(),
        engine_used: EngineMode::LeanHttp1,
        worker_model: WorkerModel::ThreadPerCore,
        workers: 1,
        load_model: LoadModel::ClosedLoop {
            concurrency: 1,
            think_time: None,
        },
        interrupted: false,
    };

    // Single-node ground truth with 3 distinct latency bands (3000 samples total)
    let mut single = WorkerMetrics::new(0, false, 5);
    let mut workers = vec![
        WorkerMetrics::new(0, false, 5),
        WorkerMetrics::new(1, false, 5),
        WorkerMetrics::new(2, false, 5),
    ];

    for i in 0..3000u64 {
        let lat_ns = match i % 3 {
            0 => 1_000_000 + (i % 50) * 10_000,
            1 => 3_000_000 + (i % 50) * 20_000,
            _ => 8_000_000 + (i % 50) * 50_000,
        };
        single.record_success(200, lat_ns, None, None, &phases, 64, 128, 0, true);
        workers[(i % 3) as usize]
            .record_success(200, lat_ns, None, None, &phases, 64, 128, 0, true);
    }

    let single_report = MetricsAggregator::aggregate(
        &[single],
        make_meta(),
        1.0,
        ClientTelemetry::default(),
        Vec::new(),
        &[],
        false,
        Vec::new(),
    );

    let per_worker: Vec<(String, _)> = workers
        .into_iter()
        .enumerate()
        .map(|(idx, wm)| {
            let sat = if idx == 2 {
                vec!["CPU exceeded 85%".to_string()]
            } else {
                Vec::new()
            };
            let rep = MetricsAggregator::aggregate(
                &[wm],
                make_meta(),
                1.0,
                ClientTelemetry::default(),
                Vec::new(),
                &[],
                false,
                sat,
            );
            (format!("node-{idx}"), rep)
        })
        .collect();

    let merged = merge_worker_reports(&per_worker, &RunConfig::default(), false).unwrap();
    assert_eq!(merged.throughput.total_completed, 3000);
    // Exact lossless HdrHistogram V2 merge must match single-node p50 and p99 within 0.1% (<< 1% gate)!
    let p50_err = (merged.latency.raw.p50_ms - single_report.latency.raw.p50_ms).abs()
        / single_report.latency.raw.p50_ms;
    let p99_err = (merged.latency.raw.p99_ms - single_report.latency.raw.p99_ms).abs()
        / single_report.latency.raw.p99_ms;
    assert!(p50_err < 0.001, "p50 mismatch: {p50_err}");
    assert!(p99_err < 0.001, "p99 mismatch: {p99_err}");
    assert!(merged.verdict.generator_saturated);
    assert!(
        merged
            .verdict
            .saturation_reasons
            .iter()
            .any(|r| r.contains("node-2"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_local_workers_cluster_run_merges_losslessly() {
    let srv_cancel = CancellationToken::new();
    let (target_addr, srv_handle) = start_test_server(srv_cancel.clone()).await.unwrap();

    let coord_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let coord_addr = coord_listener.local_addr().unwrap();

    let url = Url::parse(&format!("http://{target_addr}/?delay=2ms")).unwrap();
    let plan = ScenarioPlan::single_request(http::Method::GET, url, Vec::new(), Bytes::new(), true)
        .unwrap();

    let run_cfg = RunConfig {
        max_requests: Some(150),
        duration: None,
        threads: Some(1),
        load_model: LoadModel::ClosedLoop {
            concurrency: 6,
            think_time: None,
        },
        ..Default::default()
    };

    let coord_cfg = CoordinatorConfig {
        listen: coord_addr,
        expected_workers: 3,
        token: Some("cluster-secret".into()),
        partition: PartitionStrategy::Equal,
        on_worker_loss: OnWorkerLoss::Abort,
        wait_timeout: Duration::from_secs(10),
        start_barrier_delay: Duration::from_millis(50),
    };

    let cancel = CancellationToken::new();
    let coord_task = {
        let cc = coord_cfg.clone();
        let rc = run_cfg.clone();
        let pl = plan.clone();
        let tok = cancel.clone();
        tokio::spawn(async move {
            let sink = NoopMetricsSink;
            let ctrl = LiveControl::default();
            run_coordinator_on_listener(coord_listener, &cc, &rc, &pl, &sink, &ctrl, tok).await
        })
    };

    // Spawn 3 local workers
    let mut worker_tasks = Vec::new();
    for i in 0..3 {
        let wcfg = WorkerConfig {
            coordinator: coord_addr,
            worker_id: format!("local-w{i}"),
            token: Some("cluster-secret".into()),
            threads: Some(1),
            local_guardrails: Guardrails::default(),
        };
        let tok = cancel.clone();
        worker_tasks.push(tokio::spawn(
            async move { run_worker_once(&wcfg, tok).await },
        ));
    }

    let merged = coord_task.await.unwrap().unwrap();
    for wt in worker_tasks {
        wt.await.unwrap().unwrap();
    }

    assert_eq!(merged.throughput.total_completed, 150);
    assert_eq!(merged.status_codes.get(&200), Some(&150));
    assert!(merged.latency.histogram_v2_b64.is_some());
    assert!(merged.latency.raw.p50_ms >= 1.5);
    assert!(merged.verdict.passed);

    srv_cancel.cancel();
    let _ = srv_handle.await;
}
