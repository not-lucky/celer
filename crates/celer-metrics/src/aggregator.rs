use crate::worker::{ALL_ERROR_KINDS, WorkerMetrics, new_latency_histogram, new_phase_histogram};
use base64::Engine;
use celer_core::{
    ClientTelemetry, EXIT_GATE_FAILED, EXIT_INTERRUPTED, EXIT_OK, EXIT_RUNTIME_ERROR,
    LatencyBucket, LatencyReport, LatencySummary, PhaseStat, PhaseSummary, REPORT_SCHEMA_VERSION,
    RunBookmark, RunMetadata, RunReport, ThresholdEvaluation, ThresholdMetric, ThresholdRule,
    ThroughputSummary, TransportErrorKind, Verdict,
};
use hdrhistogram::Histogram;
use hdrhistogram::serialization::{Deserializer, Serializer, V2Serializer};
use std::collections::BTreeMap;

/// Losslessly aggregates per-worker `WorkerMetrics` into a complete `RunReport`.
pub struct MetricsAggregator;

impl MetricsAggregator {
    /// Merges all worker metrics via lossless `Histogram::add` and constructs the final `RunReport`.
    #[allow(clippy::too_many_arguments)]
    pub fn aggregate(
        workers: &[WorkerMetrics],
        metadata: RunMetadata,
        duration_secs: f64,
        mut telemetry: ClientTelemetry,
        bookmarks: Vec<RunBookmark>,
        thresholds: &[ThresholdRule],
        fail_on_saturation: bool,
        saturation_reasons: Vec<String>,
    ) -> RunReport {
        let single_worker = workers.len() == 1;
        let mut merged_raw = (!single_worker).then(new_latency_histogram);
        let any_co = workers.iter().any(|w| w.latency_co.is_some());
        let mut merged_co = (!single_worker && any_co).then(new_latency_histogram);

        let mut merged_phase_dns = (!single_worker).then(new_phase_histogram);
        let mut merged_phase_tcp = (!single_worker).then(new_phase_histogram);
        let mut merged_phase_tls = (!single_worker).then(new_phase_histogram);
        let mut merged_phase_write = (!single_worker).then(new_phase_histogram);
        let mut merged_phase_ttfb = (!single_worker).then(new_phase_histogram);
        let mut merged_phase_body = (!single_worker).then(new_phase_histogram);

        let mut total_attempted = 0u64;
        let mut total_completed = 0u64;
        let mut total_succeeded = 0u64;
        let mut total_failed = 0u64;
        let mut bytes_sent = 0u64;
        let mut bytes_received = 0u64;
        let mut connections_created = 0u64;
        let mut connections_reused = 0u64;
        let mut assertion_failures = 0u64;
        let mut scenario_aborts = 0u64;
        let mut delayed_pacing_ticks = 0u64;
        let mut write_would_block = 0u64;
        let mut write_attempts = 0u64;

        let mut status_codes: BTreeMap<u16, u64> = BTreeMap::new();
        let mut errors: BTreeMap<TransportErrorKind, u64> = BTreeMap::new();

        let max_series_len = workers
            .iter()
            .map(|w| w.rps_series.len())
            .max()
            .unwrap_or(0);
        let mut rps_series = vec![0u64; max_series_len];

        for w in workers {
            total_attempted += w.attempted;
            total_completed += w.completed;
            total_succeeded += w.succeeded;
            total_failed += w.failed;
            bytes_sent += w.bytes_sent;
            bytes_received += w.bytes_received;
            connections_created += w.connections_created;
            connections_reused += w.connections_reused;
            assertion_failures += w.assertion_failures;
            scenario_aborts += w.scenario_aborts;
            delayed_pacing_ticks += w.delayed_pacing_ticks;
            write_would_block += w.write_would_block;
            write_attempts += w.write_attempts;
            telemetry.fd_exhaustion_events += w.fd_exhaustion_events;
            telemetry.port_exhaustion_events += w.port_exhaustion_events;

            if !single_worker {
                if !w.latency_raw.is_empty()
                    && let Some(dst) = merged_raw.as_mut()
                {
                    let _ = dst.add(&w.latency_raw);
                }
                if let (Some(dst), Some(src)) = (&mut merged_co, &w.latency_co)
                    && !src.is_empty()
                {
                    let _ = dst.add(src);
                }
                if !w.phase_dns.is_empty()
                    && let Some(dst) = merged_phase_dns.as_mut()
                {
                    let _ = dst.add(&w.phase_dns);
                }
                if !w.phase_tcp.is_empty()
                    && let Some(dst) = merged_phase_tcp.as_mut()
                {
                    let _ = dst.add(&w.phase_tcp);
                }
                if !w.phase_tls.is_empty()
                    && let Some(dst) = merged_phase_tls.as_mut()
                {
                    let _ = dst.add(&w.phase_tls);
                }
                if !w.phase_write.is_empty()
                    && let Some(dst) = merged_phase_write.as_mut()
                {
                    let _ = dst.add(&w.phase_write);
                }
                if !w.phase_ttfb.is_empty()
                    && let Some(dst) = merged_phase_ttfb.as_mut()
                {
                    let _ = dst.add(&w.phase_ttfb);
                }
                if !w.phase_body.is_empty()
                    && let Some(dst) = merged_phase_body.as_mut()
                {
                    let _ = dst.add(&w.phase_body);
                }
            }

            for (code, &count) in w.status_counts.iter().enumerate() {
                if count > 0 {
                    *status_codes.entry(code as u16).or_insert(0) += count;
                }
            }
            for (&code, &count) in &w.other_status_counts {
                if count > 0 {
                    *status_codes.entry(code).or_insert(0) += count;
                }
            }
            for (idx, &count) in w.error_counts.iter().enumerate() {
                if count > 0 {
                    *errors.entry(ALL_ERROR_KINDS[idx]).or_insert(0) += count;
                }
            }
            for (sec, &count) in w.rps_series.iter().enumerate() {
                rps_series[sec] += count;
            }
        }

        // Trim trailing zero seconds beyond actual test duration.
        let actual_secs = (duration_secs.ceil() as usize).max(1).min(rps_series.len());
        rps_series.truncate(actual_secs);

        let safe_dur = duration_secs.max(1e-9);
        let rps_mean = total_completed as f64 / safe_dur;
        let rps_peak_1s = rps_series.iter().copied().max().unwrap_or(0) as f64;
        let error_rate = if total_attempted > 0 {
            total_failed as f64 / total_attempted as f64
        } else {
            0.0
        };

        let tx_mb_per_sec = (bytes_sent as f64 / (1024.0 * 1024.0)) / safe_dur;
        let rx_mb_per_sec = (bytes_received as f64 / (1024.0 * 1024.0)) / safe_dur;

        telemetry.delayed_pacing_ticks = delayed_pacing_ticks;
        if write_attempts > 0 {
            telemetry.write_backpressure_ratio = write_would_block as f64 / write_attempts as f64;
        }

        let throughput = ThroughputSummary {
            duration_secs,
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
            tx_mb_per_sec,
            rx_mb_per_sec,
        };

        let (
            raw_hist,
            co_hist,
            phase_dns,
            phase_tcp,
            phase_tls,
            phase_write,
            phase_ttfb,
            phase_body,
        ) = if single_worker {
            let w = &workers[0];
            (
                &w.latency_raw,
                w.latency_co.as_ref(),
                &w.phase_dns,
                &w.phase_tcp,
                &w.phase_tls,
                &w.phase_write,
                &w.phase_ttfb,
                &w.phase_body,
            )
        } else {
            (
                merged_raw.as_ref().unwrap(),
                merged_co.as_ref(),
                merged_phase_dns.as_ref().unwrap(),
                merged_phase_tcp.as_ref().unwrap(),
                merged_phase_tls.as_ref().unwrap(),
                merged_phase_write.as_ref().unwrap(),
                merged_phase_ttfb.as_ref().unwrap(),
                merged_phase_body.as_ref().unwrap(),
            )
        };

        let raw_summary = summarize_histogram(raw_hist);
        let co_summary = co_hist.map(summarize_histogram);

        let latency = LatencyReport {
            raw: raw_summary,
            co_corrected: co_summary,
            histogram_v2_b64: encode_histogram_v2_b64(raw_hist),
            co_histogram_v2_b64: co_hist.and_then(encode_histogram_v2_b64),
        };

        let total_conns = connections_created + connections_reused;
        let reuse_ratio = if total_conns > 0 {
            connections_reused as f64 / total_conns as f64
        } else {
            0.0
        };

        let phases = PhaseSummary {
            dns: summarize_phase(phase_dns),
            tcp_connect: summarize_phase(phase_tcp),
            tls_handshake: summarize_phase(phase_tls),
            req_write: summarize_phase(phase_write),
            ttfb: summarize_phase(phase_ttfb),
            body_read: summarize_phase(phase_body),
            connections_created,
            connections_reused,
            connection_reuse_ratio: reuse_ratio,
        };

        let interrupted = metadata.interrupted;

        let mut report = RunReport {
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
            sampled_requests: Vec::new(),
        };

        report.verdict = evaluate_verdict(
            &report,
            thresholds,
            fail_on_saturation,
            saturation_reasons,
            interrupted,
        );
        report
    }
}

fn ns_to_ms(ns: u64) -> f64 {
    ns as f64 / 1_000_000.0
}

/// Single-pass O(recorded buckets) summarization computing min, max, mean, stddev,
/// all 8 standard quantiles, and the 10 ASCII histogram buckets in one scan.
pub fn summarize_histogram(h: &Histogram<u64>) -> LatencySummary {
    let total = h.len();
    if total == 0 {
        return LatencySummary::default();
    }
    let min_v = h.min();
    let max_v = h.max();
    let max_bucket_v = max_v.max(min_v + 1);
    let step = ((max_bucket_v - min_v) / 10).max(1);

    let mut b_lowers = [0u64; 10];
    let mut b_uppers = [0u64; 10];
    let mut b_counts = [0u64; 10];
    let mut prev_upper = min_v;
    for i in 0..10usize {
        let lower = if i == 0 { min_v } else { prev_upper };
        let upper = if i == 9 {
            max_bucket_v
        } else {
            min_v
                .saturating_add(step.saturating_mul((i + 1) as u64))
                .min(max_bucket_v)
        };
        b_lowers[i] = lower;
        b_uppers[i] = upper;
        prev_upper = upper.saturating_add(1).min(max_bucket_v);
    }

    let total_f = total as f64;
    let q_targets: [u64; 8] = [
        ((0.50 * total_f).ceil() as u64).max(1),
        ((0.75 * total_f).ceil() as u64).max(1),
        ((0.90 * total_f).ceil() as u64).max(1),
        ((0.95 * total_f).ceil() as u64).max(1),
        ((0.99 * total_f).ceil() as u64).max(1),
        ((0.999 * total_f).ceil() as u64).max(1),
        ((0.9999 * total_f).ceil() as u64).max(1),
        ((0.99999 * total_f).ceil() as u64).max(1),
    ];
    let mut q_vals = [max_v; 8];
    let mut q_idx = 0usize;

    let mut cum = 0u64;
    let mut sum_d = 0.0f64;
    let mut sum_d2 = 0.0f64;
    let mut b_idx = 0usize;

    for v in h.iter_recorded() {
        let c = v.count_at_value();
        let val = v.value_iterated_to();
        let d = (val.saturating_sub(min_v)) as f64;
        let c_f = c as f64;
        sum_d += d * c_f;
        sum_d2 += d * d * c_f;

        cum += c;
        while q_idx < 8 && cum >= q_targets[q_idx] {
            q_vals[q_idx] = val;
            q_idx += 1;
        }

        while b_idx < 9 && val > b_uppers[b_idx] {
            b_idx += 1;
        }
        b_counts[b_idx] += c;
    }

    let mean_d = sum_d / total_f;
    let mean = min_v as f64 + mean_d;
    let var = (sum_d2 / total_f - mean_d * mean_d).max(0.0);
    let stddev = var.sqrt();

    let mut buckets = Vec::with_capacity(10);
    for i in 0..10usize {
        buckets.push(LatencyBucket {
            lower_ms: ns_to_ms(b_lowers[i]),
            upper_ms: ns_to_ms(b_uppers[i]),
            count: b_counts[i],
        });
    }

    LatencySummary {
        count: total,
        min_ms: ns_to_ms(min_v),
        mean_ms: mean / 1_000_000.0,
        stddev_ms: stddev / 1_000_000.0,
        max_ms: ns_to_ms(max_v),
        p50_ms: ns_to_ms(q_vals[0]),
        p75_ms: ns_to_ms(q_vals[1]),
        p90_ms: ns_to_ms(q_vals[2]),
        p95_ms: ns_to_ms(q_vals[3]),
        p99_ms: ns_to_ms(q_vals[4]),
        p99_9_ms: ns_to_ms(q_vals[5]),
        p99_99_ms: ns_to_ms(q_vals[6]),
        p99_999_ms: ns_to_ms(q_vals[7]),
        buckets,
    }
}

fn summarize_phase(h: &Histogram<u64>) -> PhaseStat {
    let total = h.len();
    if total == 0 {
        return PhaseStat::default();
    }
    let total_f = total as f64;
    let t50 = ((0.50 * total_f).ceil() as u64).max(1);
    let t95 = ((0.95 * total_f).ceil() as u64).max(1);
    let t99 = ((0.99 * total_f).ceil() as u64).max(1);
    let max_v = h.max();
    let mut p50 = max_v;
    let mut p95 = max_v;
    let mut p99 = max_v;
    let mut got50 = false;
    let mut got95 = false;
    let mut got99 = false;
    let mut cum = 0u64;
    let mut sum = 0.0f64;

    for v in h.iter_recorded() {
        let c = v.count_at_value();
        let val = v.value_iterated_to();
        sum += (val as f64) * (c as f64);
        cum += c;
        if !got50 && cum >= t50 {
            p50 = val;
            got50 = true;
        }
        if !got95 && cum >= t95 {
            p95 = val;
            got95 = true;
        }
        if !got99 && cum >= t99 {
            p99 = val;
            got99 = true;
        }
    }

    PhaseStat {
        mean_ms: (sum / total_f) / 1_000_000.0,
        p50_ms: ns_to_ms(p50),
        p95_ms: ns_to_ms(p95),
        p99_ms: ns_to_ms(p99),
    }
}

/// Encodes an `HdrHistogram` in lossless V2 binary format as base64.
pub fn encode_histogram_v2_b64(h: &Histogram<u64>) -> Option<String> {
    if h.is_empty() {
        return None;
    }
    let mut buf = Vec::new();
    let mut ser = V2Serializer::new();
    ser.serialize(h, &mut buf).ok()?;
    Some(base64::engine::general_purpose::STANDARD.encode(buf))
}

/// Decodes a lossless V2 base64 `HdrHistogram` blob.
pub fn decode_histogram_v2_b64(b64: &str) -> Option<Histogram<u64>> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let mut deser = Deserializer::new();
    deser.deserialize(&mut bytes.as_slice()).ok()
}

/// Evaluates `--fail-if` rules, saturation state, and plain-English root-cause bottleneck hints.
pub fn evaluate_verdict(
    report: &RunReport,
    thresholds: &[ThresholdRule],
    fail_on_saturation: bool,
    saturation_reasons: Vec<String>,
    interrupted: bool,
) -> Verdict {
    let generator_saturated = !saturation_reasons.is_empty();

    let mut threshold_results = Vec::with_capacity(thresholds.len());
    let mut any_threshold_failed = false;

    for rule in thresholds {
        let observed = extract_metric(report, rule.metric);
        let triggered = rule.is_triggered(observed);
        if triggered {
            any_threshold_failed = true;
        }
        threshold_results.push(ThresholdEvaluation {
            expression: rule.raw_expr.clone(),
            observed,
            threshold: rule.value,
            passed: !triggered,
        });
    }

    let primary_latency = report
        .latency
        .co_corrected
        .as_ref()
        .unwrap_or(&report.latency.raw);
    let latency_label = if report.latency.co_corrected.is_some() {
        "CO-corrected"
    } else {
        "raw"
    };

    let bottleneck_hint = diagnose_bottleneck(report, generator_saturated);

    let (passed, exit_code, status_prefix) = if interrupted {
        (false, EXIT_INTERRUPTED, "INTERRUPTED")
    } else if report.throughput.total_completed == 0 {
        (false, EXIT_RUNTIME_ERROR, "FAIL (zero responses)")
    } else if generator_saturated && fail_on_saturation {
        (false, EXIT_RUNTIME_ERROR, "FAIL (generator saturated)")
    } else if any_threshold_failed || report.assertion_failures > 0 {
        (false, EXIT_GATE_FAILED, "FAIL")
    } else {
        (true, EXIT_OK, "PASS")
    };

    let mut summary = format!(
        "{status_prefix}: Sustained {:.1} RPS at p99 {:.2}ms ({latency_label}), {:.2}% errors.",
        report.throughput.rps_mean,
        primary_latency.p99_ms,
        report.throughput.error_rate * 100.0
    );
    if let Some(hint) = &bottleneck_hint {
        summary.push(' ');
        summary.push_str(hint);
    }

    Verdict {
        passed,
        exit_code,
        summary,
        bottleneck_hint,
        generator_saturated,
        saturation_reasons,
        threshold_results,
    }
}

/// Automated Plain-English Root-Cause Verdict Engine (see ADR 0004).
fn diagnose_bottleneck(report: &RunReport, generator_saturated: bool) -> Option<String> {
    if generator_saturated {
        return Some(format!(
            "Client load generator saturated (CPU {:.0}%). Run 'celer doctor', try '--engine lean', or distribute with 'celer cluster'.",
            report.client_telemetry.cpu_peak_pct
        ));
    }

    if let Some(co) = &report.latency.co_corrected {
        let raw_p99 = report.latency.raw.p99_ms;
        if raw_p99 > 0.0 && co.p99_ms > 3.0 * raw_p99 {
            return Some(format!(
                "Severe target stalls detected: CO-corrected p99 ({:.1}ms) is {:.1}x higher than wire service p99 ({:.1}ms), indicating periodic server pauses or GC freezes.",
                co.p99_ms,
                co.p99_ms / raw_p99,
                raw_p99
            ));
        }
    }

    let total_mean = report.latency.raw.mean_ms;
    if total_mean <= 0.0 {
        return None;
    }

    let handshake_ms = report.phases.tcp_connect.mean_ms + report.phases.tls_handshake.mean_ms;
    if report.phases.connection_reuse_ratio < 0.5 && (handshake_ms / total_mean) > 0.40 {
        return Some(format!(
            "Low connection reuse ({:.0}%). Enable keep-alive or check server Keep-Alive / Connection: close headers — handshakes account for {:.0}% of latency.",
            report.phases.connection_reuse_ratio * 100.0,
            (handshake_ms / total_mean) * 100.0
        ));
    }

    if report.latency.raw.p99_ms > 0.0
        && (report.phases.dns.p99_ms / report.latency.raw.p99_ms) > 0.30
    {
        return Some(format!(
            "DNS lookups account for {:.0}% of p99 latency. Check resolver latency or test with --dns-cache ttl.",
            (report.phases.dns.p99_ms / report.latency.raw.p99_ms) * 100.0
        ));
    }

    if (report.phases.ttfb.mean_ms / total_mean) > 0.75 && report.throughput.error_rate < 0.05 {
        return Some(format!(
            "Server processing (TTFB) accounts for {:.0}% of latency. Target compute/DB is the primary bottleneck.",
            (report.phases.ttfb.mean_ms / total_mean) * 100.0
        ));
    }

    if (report.phases.body_read.mean_ms / total_mean) > 0.60 {
        return Some(format!(
            "Response body transfer accounts for {:.0}% of latency. Consider enabling --accept-encoding gzip,br or checking link bandwidth.",
            (report.phases.body_read.mean_ms / total_mean) * 100.0
        ));
    }

    None
}

fn extract_metric(report: &RunReport, metric: ThresholdMetric) -> f64 {
    let primary = report
        .latency
        .co_corrected
        .as_ref()
        .unwrap_or(&report.latency.raw);

    match metric {
        ThresholdMetric::Min => primary.min_ms,
        ThresholdMetric::Mean => primary.mean_ms,
        ThresholdMetric::Stddev => primary.stddev_ms,
        ThresholdMetric::P50 => primary.p50_ms,
        ThresholdMetric::P75 => primary.p75_ms,
        ThresholdMetric::P90 => primary.p90_ms,
        ThresholdMetric::P95 => primary.p95_ms,
        ThresholdMetric::P99 => primary.p99_ms,
        ThresholdMetric::P99_9 => primary.p99_9_ms,
        ThresholdMetric::P99_99 => primary.p99_99_ms,
        ThresholdMetric::P99_999 => primary.p99_999_ms,
        ThresholdMetric::Max => primary.max_ms,
        ThresholdMetric::RawP99 => report.latency.raw.p99_ms,
        ThresholdMetric::CoP99 => report
            .latency
            .co_corrected
            .as_ref()
            .map_or(report.latency.raw.p99_ms, |c| c.p99_ms),
        ThresholdMetric::Rps => report.throughput.rps_mean,
        ThresholdMetric::ErrorRate => report.throughput.error_rate,
        ThresholdMetric::Errors => report.throughput.total_failed as f64,
        ThresholdMetric::Status2xxRate => {
            if report.throughput.total_completed == 0 {
                0.0
            } else {
                let c2xx: u64 = report
                    .status_codes
                    .iter()
                    .filter(|&(&k, _)| (200..300).contains(&k))
                    .map(|(_, v)| *v)
                    .sum();
                c2xx as f64 / report.throughput.total_completed as f64
            }
        }
        ThresholdMetric::Status5xx => report
            .status_codes
            .iter()
            .filter(|&(&k, _)| (500..600).contains(&k))
            .map(|(_, v)| *v)
            .sum::<u64>() as f64,
        ThresholdMetric::AssertionFailures => report.assertion_failures as f64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use celer_core::{EngineMode, LoadModel, PhaseTimings, WorkerModel};
    use chrono::Utc;

    #[test]
    fn lossless_merge_and_v2_roundtrip() {
        let mut w0 = WorkerMetrics::new(0, true, 10);
        let mut w1 = WorkerMetrics::new(1, true, 10);
        let phases = PhaseTimings {
            ttfb_ns: 2_000_000,
            connection_reused: true,
            ..Default::default()
        };
        for _ in 0..100 {
            w0.record_success(
                200,
                2_000_000,
                Some(2_000_000),
                Some(10_000_000),
                &phases,
                64,
                128,
                0,
                true,
            );
            w1.record_success(
                200,
                4_000_000,
                Some(4_000_000),
                Some(10_000_000),
                &phases,
                64,
                128,
                0,
                true,
            );
        }

        let meta = RunMetadata {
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
                concurrency: 2,
                think_time: None,
            },
            interrupted: false,
        };

        let report = MetricsAggregator::aggregate(
            &[w0, w1],
            meta,
            1.0,
            ClientTelemetry::default(),
            Vec::new(),
            &[],
            false,
            Vec::new(),
        );
        assert_eq!(report.throughput.total_completed, 200);
        assert_eq!(report.status_codes.get(&200), Some(&200));
        let b64 = report.latency.histogram_v2_b64.as_ref().unwrap();
        let decoded = decode_histogram_v2_b64(b64).unwrap();
        assert_eq!(decoded.len(), 200);
    }
}
