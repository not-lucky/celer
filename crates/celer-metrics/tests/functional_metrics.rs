use celer_core::{
    ClientTelemetry, EXIT_GATE_FAILED, EXIT_INTERRUPTED, EXIT_OK, EXIT_RUNTIME_ERROR, EngineMode,
    LoadModel, PhaseTimings, RunMetadata, ThresholdRule, TransportErrorKind, WorkerModel,
};
use celer_metrics::{
    DEFAULT_INSPECTOR_CAPACITY, MetricsAggregator, WorkerMetrics, decode_histogram_v2_b64,
    snapshot_channel,
};
use chrono::Utc;

fn sample_metadata(interrupted: bool) -> RunMetadata {
    RunMetadata {
        celer_version: "0.1.0".into(),
        started_at: Utc::now(),
        finished_at: Utc::now(),
        target: "http://127.0.0.1:8080/".into(),
        method: "GET".into(),
        protocol: "HTTP/1.1".into(),
        engine_used: EngineMode::LeanHttp1,
        worker_model: WorkerModel::ThreadPerCore,
        workers: 2,
        load_model: LoadModel::ClosedLoop {
            concurrency: 10,
            think_time: None,
        },
        interrupted,
    }
}

#[test]
fn worker_metrics_cache_line_alignment_and_reset() {
    assert!(std::mem::align_of::<WorkerMetrics>() >= 64);

    let mut w = WorkerMetrics::new(0, true, 10);
    let phases = PhaseTimings {
        dns_ns: 100_000,
        tcp_connect_ns: 200_000,
        ttfb_ns: 1_000_000,
        connection_reused: false,
        ..Default::default()
    };
    w.record_success(
        200,
        1_300_000,
        Some(1_300_000),
        Some(10_000_000),
        &phases,
        64,
        128,
        0,
        true,
    );
    w.record_success(
        777,
        1_300_000,
        Some(1_300_000),
        None,
        &phases,
        64,
        128,
        0,
        true,
    );
    w.record_error(1, TransportErrorKind::Timeout, 5_000_000, &phases);

    assert_eq!(w.completed, 3);
    assert_eq!(w.status_counts[200], 1);
    assert_eq!(w.other_status_counts.get(&777), Some(&1));

    w.reset();
    assert_eq!(w.attempted, 0);
    assert_eq!(w.completed, 0);
    assert_eq!(w.status_counts[200], 0);
    assert!(w.other_status_counts.is_empty());
    assert!(w.latency_raw.is_empty());
    assert!(w.latency_co.as_ref().unwrap().is_empty());
    assert!(w.recent_failures.is_empty());
}

#[test]
fn cancelled_on_drain_excluded_from_latency_histograms() {
    let mut w = WorkerMetrics::new(0, true, 10);
    let phases = PhaseTimings::default();

    w.record_error(
        1,
        TransportErrorKind::CancelledOnDrain,
        30_000_000_000,
        &phases,
    );
    assert_eq!(w.attempted, 1);
    assert_eq!(w.failed, 1);
    assert_eq!(w.completed, 0);
    assert!(w.latency_raw.is_empty());

    w.record_error(2, TransportErrorKind::Timeout, 5_000_000, &phases);
    assert_eq!(w.completed, 1);
    assert_eq!(w.latency_raw.len(), 1);
}

#[test]
fn inspector_ring_buffer_is_strictly_bounded() {
    let mut w = WorkerMetrics::new(0, false, 10);
    let phases = PhaseTimings::default();
    for i in 0..(DEFAULT_INSPECTOR_CAPACITY as u64 + 100) {
        w.record_error(i, TransportErrorKind::TcpReset, 1_000_000, &phases);
    }
    assert_eq!(w.recent_failures.len(), DEFAULT_INSPECTOR_CAPACITY);
    assert_eq!(w.recent_failures.front().unwrap().request_id, 100);
    assert_eq!(
        w.recent_failures.back().unwrap().request_id,
        DEFAULT_INSPECTOR_CAPACITY as u64 + 99
    );
}

#[test]
fn spsc_snapshot_channel_publishes_deltas_without_blocking() {
    let (mut prod, mut cons) = snapshot_channel(2);
    let mut w = WorkerMetrics::new(3, false, 10);
    let phases = PhaseTimings::default();

    for _ in 0..5 {
        w.record_success(200, 1_000_000, None, None, &phases, 32, 64, 0, false);
    }
    w.publish_snapshot(&mut prod, 100_000_000, 4);

    for _ in 0..3 {
        w.record_success(200, 2_000_000, None, None, &phases, 32, 64, 0, false);
    }
    w.publish_snapshot(&mut prod, 200_000_000, 4);

    // Third push drops silently when ring is full (wait-free, never blocks hot loop).
    w.publish_snapshot(&mut prod, 300_000_000, 4);

    let s1 = cons.pop().unwrap();
    assert_eq!(s1.worker_id, 3);
    assert_eq!(s1.delta_completed, 5);

    let s2 = cons.pop().unwrap();
    assert_eq!(s2.delta_completed, 3);
    assert!(cons.pop().is_err());
}

#[test]
fn lossless_merge_bucket_sum_and_co_blob_roundtrip() {
    let mut w0 = WorkerMetrics::new(0, true, 10);
    let mut w1 = WorkerMetrics::new(1, true, 10);
    let phases = PhaseTimings {
        ttfb_ns: 4_000_000,
        connection_reused: true,
        ..Default::default()
    };

    for i in 1..=200u64 {
        w0.record_success(
            200,
            i * 100_000,
            Some(i * 150_000),
            None,
            &phases,
            50,
            100,
            0,
            true,
        );
        w1.record_success(
            200,
            i * 200_000,
            Some(i * 250_000),
            None,
            &phases,
            50,
            100,
            1,
            true,
        );
    }

    let report = MetricsAggregator::aggregate(
        &[w0, w1],
        sample_metadata(false),
        2.0,
        ClientTelemetry::default(),
        Vec::new(),
        &[],
        false,
        Vec::new(),
    );

    assert_eq!(report.throughput.total_completed, 400);
    assert!((report.throughput.rps_mean - 200.0).abs() < 1e-6);
    assert_eq!(report.throughput.rps_series, vec![200, 200]);
    assert_eq!(report.latency.raw.buckets.len(), 10);
    let bucket_sum: u64 = report.latency.raw.buckets.iter().map(|b| b.count).sum();
    assert_eq!(bucket_sum, 400);

    let raw_hist =
        decode_histogram_v2_b64(report.latency.histogram_v2_b64.as_ref().unwrap()).unwrap();
    let co_hist =
        decode_histogram_v2_b64(report.latency.co_histogram_v2_b64.as_ref().unwrap()).unwrap();
    assert_eq!(raw_hist.len(), 400);
    assert_eq!(co_hist.len(), 400);
    assert!(report.latency.co_corrected.as_ref().unwrap().p99_ms > report.latency.raw.p99_ms);
}

#[test]
fn bottleneck_diagnosis_covers_all_root_cause_patterns() {
    // 1. Generator saturated
    let mut w = WorkerMetrics::new(0, false, 10);
    let p_ok = PhaseTimings {
        ttfb_ns: 1_000_000,
        connection_reused: true,
        ..Default::default()
    };
    w.record_success(200, 1_200_000, None, None, &p_ok, 50, 50, 0, true);
    let rep_sat = MetricsAggregator::aggregate(
        &[w],
        sample_metadata(false),
        1.0,
        ClientTelemetry {
            cpu_peak_pct: 94.0,
            ..Default::default()
        },
        Vec::new(),
        &[],
        true,
        vec!["CPU > 85%".into()],
    );
    assert!(rep_sat.verdict.generator_saturated);
    assert_eq!(rep_sat.verdict.exit_code, EXIT_RUNTIME_ERROR);
    assert!(
        rep_sat
            .verdict
            .bottleneck_hint
            .as_deref()
            .unwrap()
            .contains("saturated")
    );

    // 2. Severe target stalls (CO p99 > 3x raw p99)
    let mut w_stall = WorkerMetrics::new(0, true, 10);
    for _ in 0..50 {
        w_stall.record_success(
            200,
            10_000_000,
            Some(60_000_000),
            None,
            &p_ok,
            50,
            50,
            0,
            true,
        );
    }
    let rep_stall = MetricsAggregator::aggregate(
        &[w_stall],
        sample_metadata(false),
        1.0,
        ClientTelemetry::default(),
        Vec::new(),
        &[],
        false,
        Vec::new(),
    );
    assert!(
        rep_stall
            .verdict
            .bottleneck_hint
            .as_deref()
            .unwrap()
            .contains("Severe target stalls")
    );

    // 3. Low connection reuse + high handshake overhead
    let mut w_reuse = WorkerMetrics::new(0, false, 10);
    let p_hs = PhaseTimings {
        tcp_connect_ns: 30_000_000,
        tls_handshake_ns: 30_000_000,
        ttfb_ns: 10_000_000,
        connection_reused: false,
        ..Default::default()
    };
    for _ in 0..20 {
        w_reuse.record_success(200, 75_000_000, None, None, &p_hs, 50, 50, 0, true);
    }
    let rep_reuse = MetricsAggregator::aggregate(
        &[w_reuse],
        sample_metadata(false),
        1.0,
        ClientTelemetry::default(),
        Vec::new(),
        &[],
        false,
        Vec::new(),
    );
    assert!(
        rep_reuse
            .verdict
            .bottleneck_hint
            .as_deref()
            .unwrap()
            .contains("Low connection reuse")
    );

    // 4. Server TTFB bottleneck
    let mut w_ttfb = WorkerMetrics::new(0, false, 10);
    let p_ttfb = PhaseTimings {
        ttfb_ns: 90_000_000,
        body_read_ns: 5_000_000,
        connection_reused: true,
        ..Default::default()
    };
    for _ in 0..20 {
        w_ttfb.record_success(200, 100_000_000, None, None, &p_ttfb, 50, 50, 0, true);
    }
    let rep_ttfb = MetricsAggregator::aggregate(
        &[w_ttfb],
        sample_metadata(false),
        1.0,
        ClientTelemetry::default(),
        Vec::new(),
        &[ThresholdRule::parse("p99 > 50ms").unwrap()],
        false,
        Vec::new(),
    );
    assert_eq!(rep_ttfb.verdict.exit_code, EXIT_GATE_FAILED);
    assert!(!rep_ttfb.verdict.passed);
    assert!(
        rep_ttfb
            .verdict
            .bottleneck_hint
            .as_deref()
            .unwrap()
            .contains("TTFB")
    );

    // 5. Body transfer bottleneck
    let mut w_body = WorkerMetrics::new(0, false, 10);
    let p_body = PhaseTimings {
        ttfb_ns: 10_000_000,
        body_read_ns: 80_000_000,
        connection_reused: true,
        ..Default::default()
    };
    for _ in 0..20 {
        w_body.record_success(
            200,
            100_000_000,
            None,
            None,
            &p_body,
            50,
            1_000_000,
            0,
            true,
        );
    }
    let rep_body = MetricsAggregator::aggregate(
        &[w_body],
        sample_metadata(false),
        1.0,
        ClientTelemetry::default(),
        Vec::new(),
        &[],
        false,
        Vec::new(),
    );
    assert_eq!(rep_body.verdict.exit_code, EXIT_OK);
    assert!(
        rep_body
            .verdict
            .bottleneck_hint
            .as_deref()
            .unwrap()
            .contains("Response body transfer")
    );

    // 6. Interrupted partial run
    let w_int = WorkerMetrics::new(0, false, 10);
    let rep_int = MetricsAggregator::aggregate(
        &[w_int],
        sample_metadata(true),
        0.5,
        ClientTelemetry::default(),
        Vec::new(),
        &[],
        false,
        Vec::new(),
    );
    assert_eq!(rep_int.verdict.exit_code, EXIT_INTERRUPTED);
    assert!(rep_int.verdict.summary.starts_with("INTERRUPTED"));
}
