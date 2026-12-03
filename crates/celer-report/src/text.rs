use celer_core::{
    CelerError, EngineMode, LatencySummary, Reporter, RunConfig, RunReport, ScenarioPlan,
    redact_header_value, redact_url,
};
use serde::Serialize;
use std::io::Write;

/// Terminal text summary reporter implementing `celer_core::Reporter`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TextReporter;

impl Reporter for TextReporter {
    fn format_name(&self) -> &'static str {
        "text"
    }

    fn write_report(&self, report: &RunReport, out: &mut dyn Write) -> Result<(), CelerError> {
        write_text_report(report, out)
    }
}

/// Prints the terminal text summary (verdict, percentiles, 10-bucket ASCII histogram,
/// phase timings, status/error breakdown, thresholds, bookmarks, and saturation warnings).
pub fn write_text_report(report: &RunReport, out: &mut dyn Write) -> Result<(), CelerError> {
    let header_tag = if report.metadata.interrupted {
        " [INTERRUPTED — partial run]"
    } else {
        ""
    };

    writeln!(
        out,
        "celer v{} | {} {} [{} | {:?} | {} workers]{}",
        report.metadata.celer_version,
        report.metadata.method,
        report.metadata.target,
        report.metadata.protocol,
        report.metadata.engine_used,
        report.metadata.workers,
        header_tag,
    )?;
    writeln!(out)?;

    writeln!(out, "Verdict: {}", report.verdict.summary)?;
    if report.verdict.generator_saturated {
        writeln!(
            out,
            "WARNING: Load generator saturated — results reflect client limits, not target capacity"
        )?;
        for reason in &report.verdict.saturation_reasons {
            writeln!(out, "  - {reason}")?;
        }
    }
    writeln!(out)?;

    writeln!(out, "Summary:")?;
    writeln!(
        out,
        "  Duration:     {:.3} s",
        report.throughput.duration_secs
    )?;
    writeln!(
        out,
        "  Requests:     {} completed ({} succeeded, {} failed, {:.2}% error rate)",
        report.throughput.total_completed,
        report.throughput.total_succeeded,
        report.throughput.total_failed,
        report.throughput.error_rate * 100.0
    )?;
    writeln!(
        out,
        "  Throughput:   {:.1} RPS (peak 1s: {:.0} RPS)",
        report.throughput.rps_mean, report.throughput.rps_peak_1s
    )?;
    writeln!(
        out,
        "  Transfer:     TX {:.2} MB/s ({} B) | RX {:.2} MB/s ({} B)",
        report.throughput.tx_mb_per_sec,
        report.throughput.bytes_sent,
        report.throughput.rx_mb_per_sec,
        report.throughput.bytes_received
    )?;
    writeln!(out)?;

    let (label, primary) = match &report.latency.co_corrected {
        Some(co) => ("Latency (CO-corrected)", co),
        None => ("Latency (raw service)", &report.latency.raw),
    };
    write_latency_block(label, primary, out)?;

    if report.latency.co_corrected.is_some() {
        writeln!(
            out,
            "  [Raw service latency]  mean: {:.3}ms  p50: {:.3}ms  p95: {:.3}ms  p99: {:.3}ms  max: {:.3}ms",
            report.latency.raw.mean_ms,
            report.latency.raw.p50_ms,
            report.latency.raw.p95_ms,
            report.latency.raw.p99_ms,
            report.latency.raw.max_ms
        )?;
        writeln!(out)?;
    }

    if !primary.buckets.is_empty() {
        writeln!(out, "Latency Histogram:")?;
        let max_count = primary
            .buckets
            .iter()
            .map(|b| b.count)
            .max()
            .unwrap_or(1)
            .max(1);
        let bar_width = 36usize;
        for b in &primary.buckets {
            let filled = ((b.count as f64 / max_count as f64) * bar_width as f64).round() as usize;
            let bar: String = "#".repeat(filled);
            writeln!(
                out,
                "  {:>8.3}ms - {:>8.3}ms [{:>8}] |{}",
                b.lower_ms, b.upper_ms, b.count, bar
            )?;
        }
        writeln!(out)?;
    }

    writeln!(
        out,
        "Phase Breakdown (conn reuse: {:.1}%, {} reused / {} created):",
        report.phases.connection_reuse_ratio * 100.0,
        report.phases.connections_reused,
        report.phases.connections_created
    )?;
    writeln!(
        out,
        "  DNS:       mean {:>7.3}ms  p50 {:>7.3}ms  p99 {:>7.3}ms",
        report.phases.dns.mean_ms, report.phases.dns.p50_ms, report.phases.dns.p99_ms
    )?;
    writeln!(
        out,
        "  TCP Conn:  mean {:>7.3}ms  p50 {:>7.3}ms  p99 {:>7.3}ms",
        report.phases.tcp_connect.mean_ms,
        report.phases.tcp_connect.p50_ms,
        report.phases.tcp_connect.p99_ms
    )?;
    writeln!(
        out,
        "  TLS:       mean {:>7.3}ms  p50 {:>7.3}ms  p99 {:>7.3}ms",
        report.phases.tls_handshake.mean_ms,
        report.phases.tls_handshake.p50_ms,
        report.phases.tls_handshake.p99_ms
    )?;
    writeln!(
        out,
        "  Req Write: mean {:>7.3}ms  p50 {:>7.3}ms  p99 {:>7.3}ms",
        report.phases.req_write.mean_ms,
        report.phases.req_write.p50_ms,
        report.phases.req_write.p99_ms
    )?;
    writeln!(
        out,
        "  TTFB:      mean {:>7.3}ms  p50 {:>7.3}ms  p99 {:>7.3}ms",
        report.phases.ttfb.mean_ms, report.phases.ttfb.p50_ms, report.phases.ttfb.p99_ms
    )?;
    writeln!(
        out,
        "  Body Read: mean {:>7.3}ms  p50 {:>7.3}ms  p99 {:>7.3}ms",
        report.phases.body_read.mean_ms,
        report.phases.body_read.p50_ms,
        report.phases.body_read.p99_ms
    )?;
    writeln!(out)?;

    if !report.status_codes.is_empty() {
        writeln!(out, "Status Codes:")?;
        for (code, count) in &report.status_codes {
            writeln!(out, "  [{code}] {count} responses")?;
        }
        writeln!(out)?;
    }

    if !report.errors.is_empty() {
        writeln!(out, "Transport Errors:")?;
        for (kind, count) in &report.errors {
            writeln!(out, "  [{kind}] {count}")?;
        }
        writeln!(out)?;
    }

    if !report.bookmarks.is_empty() {
        writeln!(out, "Bookmarks:")?;
        for bm in &report.bookmarks {
            writeln!(out, "  [{:>6.2}s] {}", bm.elapsed_secs, bm.label)?;
        }
        writeln!(out)?;
    }

    if !report.verdict.threshold_results.is_empty() {
        writeln!(out, "Threshold Gates:")?;
        for tr in &report.verdict.threshold_results {
            let status = if tr.passed { "PASS" } else { "FAIL" };
            writeln!(
                out,
                "  [{status}] {} (observed: {:.4})",
                tr.expression, tr.observed
            )?;
        }
        writeln!(out)?;
    }

    Ok(())
}

fn write_latency_block(
    title: &str,
    s: &LatencySummary,
    out: &mut dyn Write,
) -> Result<(), CelerError> {
    writeln!(out, "{title}:")?;
    writeln!(
        out,
        "  min: {:>8.3}ms   mean: {:>8.3}ms   stddev: {:>8.3}ms   max: {:>8.3}ms",
        s.min_ms, s.mean_ms, s.stddev_ms, s.max_ms
    )?;
    writeln!(
        out,
        "  p50: {:>8.3}ms   p75:  {:>8.3}ms   p90:    {:>8.3}ms   p95: {:>8.3}ms",
        s.p50_ms, s.p75_ms, s.p90_ms, s.p95_ms
    )?;
    writeln!(
        out,
        "  p99: {:>8.3}ms   p99.9:{:>8.3}ms   p99.99: {:>8.3}ms   p99.999:{:>7.3}ms",
        s.p99_ms, s.p99_9_ms, s.p99_99_ms, s.p99_999_ms
    )?;
    writeln!(out)?;
    Ok(())
}

#[derive(Serialize)]
struct DryRunPlanOutput {
    dry_run: bool,
    engine_selected: EngineMode,
    worker_model: celer_core::WorkerModel,
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    guardrails_passed: bool,
}

/// Prints a deterministic `--dry-run` pre-flight summary with secrets redacted.
pub fn write_dry_run_plan(
    config: &RunConfig,
    plan: &ScenarioPlan,
    engine_selected: EngineMode,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), CelerError> {
    let step = &plan.scenarios[0].steps[0];
    let target = redact_url(&step.url, config.redact_secrets);
    let headers: Vec<(String, String)> = step
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), redact_header_value(k, v, config.redact_secrets)))
        .collect();

    if json {
        let payload = DryRunPlanOutput {
            dry_run: true,
            engine_selected,
            worker_model: config.worker_model,
            method: step.method.clone(),
            target,
            headers,
            guardrails_passed: true,
        };
        serde_json::to_writer_pretty(&mut *out, &payload)
            .map_err(|e| CelerError::RuntimeFailure(format!("JSON serialization error: {e}")))?;
        writeln!(out)?;
    } else {
        writeln!(out, "DRY RUN (zero packets sent)")?;
        writeln!(out, "  Target:       {} {}", step.method, target)?;
        writeln!(out, "  Engine:       {engine_selected:?}")?;
        writeln!(out, "  Worker Model: {:?}", config.worker_model)?;
        writeln!(out, "  Load Model:   {:?}", config.load_model)?;
        if !headers.is_empty() {
            writeln!(out, "  Headers:")?;
            for (k, v) in &headers {
                writeln!(out, "    {k}: {v}")?;
            }
        }
        writeln!(out, "  Guardrails:   PASS")?;
    }
    Ok(())
}
