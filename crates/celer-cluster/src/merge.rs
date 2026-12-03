use celer_core::{
    CelerError, ClientTelemetry, LatencyReport, PhaseStat, PhaseSummary, REPORT_SCHEMA_VERSION,
    RunBookmark, RunConfig, RunMetadata, RunReport, ThroughputSummary, TransportErrorKind, Verdict,
};
use celer_metrics::{
    decode_histogram_v2_b64, encode_histogram_v2_b64, evaluate_verdict, new_latency_histogram,
    summarize_histogram,
};
use std::collections::BTreeMap;

/// Losslessly merges per-worker `RunReport`s into a single cluster-wide `RunReport`.
///
/// Percentiles are NEVER averaged: every worker's `HdrHistogram` V2 blob is decoded and merged
/// via `Histogram::add`, yielding mathematically exact cluster-wide `p50`–`p99.999`.
pub fn merge_worker_reports(
    worker_reports: &[(String, RunReport)],
    config: &RunConfig,
    partial_cluster_failure: bool,
) -> Result<RunReport, CelerError> {
    if worker_reports.is_empty() {
        return Err(CelerError::ZeroResponses);
    }

    let mut raw_hist = new_latency_histogram();
    let any_co = worker_reports
        .iter()
        .any(|(_, r)| r.latency.co_histogram_v2_b64.is_some());
    let mut co_hist = if any_co {
        Some(new_latency_histogram())
    } else {
        None
    };

    let mut total_attempted = 0u64;
    let mut total_completed = 0u64;
    let mut total_succeeded = 0u64;
    let mut total_failed = 0u64;
    let mut bytes_sent = 0u64;
    let mut bytes_received = 0u64;
    let mut assertion_failures = 0u64;
    let mut scenario_aborts = 0u64;
    let mut total_workers_threads = 0usize;
    let mut connections_created = 0u64;
    let mut connections_reused = 0u64;

    let mut status_codes: BTreeMap<u16, u64> = BTreeMap::new();
    let mut errors: BTreeMap<TransportErrorKind, u64> = BTreeMap::new();
    let mut bookmarks: Vec<RunBookmark> = Vec::new();
    let mut sampled_requests = Vec::new();
    let mut saturation_reasons: Vec<String> = Vec::new();

    let max_series_len = worker_reports
        .iter()
        .map(|(_, r)| r.throughput.rps_series.len())
        .max()
        .unwrap_or(0);
    let mut rps_series = vec![0u64; max_series_len];

    let mut min_started = worker_reports[0].1.metadata.started_at;
    let mut max_finished = worker_reports[0].1.metadata.finished_at;
    let mut max_duration = 0.0f64;
    let mut any_interrupted = false;

    let mut telemetry = ClientTelemetry::default();
    let mut cpu_mean_sum = 0.0f64;

    // Weighted phase means across workers
    let mut weight_sum = 0.0f64;
    let mut dns_sum = 0.0f64;
    let mut tcp_sum = 0.0f64;
    let mut tls_sum = 0.0f64;
    let mut write_sum = 0.0f64;
    let mut ttfb_sum = 0.0f64;
    let mut body_sum = 0.0f64;

    for (worker_id, rep) in worker_reports {
        if rep.metadata.started_at < min_started {
            min_started = rep.metadata.started_at;
        }
        if rep.metadata.finished_at > max_finished {
            max_finished = rep.metadata.finished_at;
        }
        max_duration = max_duration.max(rep.throughput.duration_secs);
        any_interrupted |= rep.metadata.interrupted;

        total_workers_threads += rep.metadata.workers;
        total_attempted += rep.throughput.total_attempted;
        total_completed += rep.throughput.total_completed;
        total_succeeded += rep.throughput.total_succeeded;
        total_failed += rep.throughput.total_failed;
        bytes_sent += rep.throughput.bytes_sent;
        bytes_received += rep.throughput.bytes_received;
        assertion_failures += rep.assertion_failures;
        scenario_aborts += rep.scenario_aborts;
        connections_created += rep.phases.connections_created;
        connections_reused += rep.phases.connections_reused;

        if let Some(ref b64) = rep.latency.histogram_v2_b64
            && let Some(h) = decode_histogram_v2_b64(b64)
        {
            let _ = raw_hist.add(&h);
        }
        if let (Some(dst), Some(b64)) = (&mut co_hist, &rep.latency.co_histogram_v2_b64)
            && let Some(h) = decode_histogram_v2_b64(b64)
        {
            let _ = dst.add(&h);
        }

        for (&code, &cnt) in &rep.status_codes {
            *status_codes.entry(code).or_insert(0) += cnt;
        }
        for (&kind, &cnt) in &rep.errors {
            *errors.entry(kind).or_insert(0) += cnt;
        }
        for (sec, &cnt) in rep.throughput.rps_series.iter().enumerate() {
            rps_series[sec] += cnt;
        }
        bookmarks.extend(rep.bookmarks.iter().cloned());
        for sr in &rep.sampled_requests {
            if sampled_requests.len() < 256 {
                sampled_requests.push(sr.clone());
            }
        }

        if rep.verdict.generator_saturated {
            if rep.verdict.saturation_reasons.is_empty() {
                saturation_reasons.push(format!("worker '{worker_id}' reported saturation"));
            } else {
                for reason in &rep.verdict.saturation_reasons {
                    saturation_reasons.push(format!("[worker {worker_id}] {reason}"));
                }
            }
        }

        let w = rep.throughput.total_completed.max(1) as f64;
        weight_sum += w;
        dns_sum += rep.phases.dns.mean_ms * w;
        tcp_sum += rep.phases.tcp_connect.mean_ms * w;
        tls_sum += rep.phases.tls_handshake.mean_ms * w;
        write_sum += rep.phases.req_write.mean_ms * w;
        ttfb_sum += rep.phases.ttfb.mean_ms * w;
        body_sum += rep.phases.body_read.mean_ms * w;

        cpu_mean_sum += rep.client_telemetry.cpu_mean_pct;
        telemetry.cpu_peak_pct = telemetry
            .cpu_peak_pct
            .max(rep.client_telemetry.cpu_peak_pct);
        telemetry.peak_rss_bytes += rep.client_telemetry.peak_rss_bytes;
        telemetry.scheduler_lag_p99_ms = telemetry
            .scheduler_lag_p99_ms
            .max(rep.client_telemetry.scheduler_lag_p99_ms);
        telemetry.fd_exhaustion_events += rep.client_telemetry.fd_exhaustion_events;
        telemetry.port_exhaustion_events += rep.client_telemetry.port_exhaustion_events;
        telemetry.delayed_pacing_ticks += rep.client_telemetry.delayed_pacing_ticks;
        telemetry.write_backpressure_ratio = telemetry
            .write_backpressure_ratio
            .max(rep.client_telemetry.write_backpressure_ratio);
    }

    if partial_cluster_failure {
        saturation_reasons
            .push("partial_cluster_failure: one or more workers disconnected mid-run".to_string());
    }

    telemetry.cpu_mean_pct = cpu_mean_sum / worker_reports.len() as f64;

    let wall_secs = max_duration.max(1e-6);
    let rps_mean = total_completed as f64 / wall_secs;
    let rps_peak_1s = rps_series.iter().copied().max().unwrap_or(0) as f64;
    let error_rate = if total_attempted > 0 {
        total_failed as f64 / total_attempted as f64
    } else {
        0.0
    };

    let throughput = ThroughputSummary {
        duration_secs: wall_secs,
        total_attempted,
        total_completed,
        total_succeeded,
        total_failed,
        error_rate,
        rps_mean,
        rps_peak_1s,
        rps_series,
        bytes_sent,
        bytes_received,
        tx_mb_per_sec: (bytes_sent as f64 / (1024.0 * 1024.0)) / wall_secs,
        rx_mb_per_sec: (bytes_received as f64 / (1024.0 * 1024.0)) / wall_secs,
    };

    let latency = LatencyReport {
        raw: summarize_histogram(&raw_hist),
        co_corrected: co_hist.as_ref().map(summarize_histogram),
        histogram_v2_b64: encode_histogram_v2_b64(&raw_hist),
        co_histogram_v2_b64: co_hist.as_ref().and_then(encode_histogram_v2_b64),
    };

    let total_conns = connections_created + connections_reused;
    let reuse_ratio = if total_conns > 0 {
        connections_reused as f64 / total_conns as f64
    } else {
        0.0
    };
    let inv_w = if weight_sum > 0.0 {
        1.0 / weight_sum
    } else {
        0.0
    };
    let mk_phase = |sum: f64| PhaseStat {
        mean_ms: sum * inv_w,
        p50_ms: sum * inv_w,
        p95_ms: sum * inv_w,
        p99_ms: sum * inv_w,
    };

    let phases = PhaseSummary {
        dns: mk_phase(dns_sum),
        tcp_connect: mk_phase(tcp_sum),
        tls_handshake: mk_phase(tls_sum),
        req_write: mk_phase(write_sum),
        ttfb: mk_phase(ttfb_sum),
        body_read: mk_phase(body_sum),
        connections_created,
        connections_reused,
        connection_reuse_ratio: reuse_ratio,
    };

    let first_meta = &worker_reports[0].1.metadata;
    let metadata = RunMetadata {
        celer_version: env!("CARGO_PKG_VERSION").to_string(),
        started_at: min_started,
        finished_at: max_finished,
        target: first_meta.target.clone(),
        method: first_meta.method.clone(),
        protocol: first_meta.protocol.clone(),
        engine_used: first_meta.engine_used,
        worker_model: first_meta.worker_model,
        workers: total_workers_threads,
        load_model: config.load_model.clone(),
        interrupted: any_interrupted,
    };

    let mut merged = RunReport {
        schema_version: REPORT_SCHEMA_VERSION,
        metadata,
        throughput,
        latency,
        phases,
        status_codes,
        errors,
        assertion_failures,
        scenario_aborts,
        bookmarks,
        client_telemetry: telemetry,
        verdict: Verdict::default(),
        sampled_requests,
    };

    merged.verdict = evaluate_verdict(
        &merged,
        &config.thresholds,
        config.fail_on_saturation,
        saturation_reasons,
        any_interrupted,
    );
    Ok(merged)
}
