use celer_core::{CelerError, Reporter, RunReport};
use std::io::Write;

/// GitHub PR-ready Markdown reporter.
#[derive(Debug, Default, Clone, Copy)]
pub struct MarkdownReporter;

impl Reporter for MarkdownReporter {
    fn format_name(&self) -> &'static str {
        "markdown"
    }

    fn write_report(&self, report: &RunReport, out: &mut dyn Write) -> Result<(), CelerError> {
        let primary = report
            .latency
            .co_corrected
            .as_ref()
            .unwrap_or(&report.latency.raw);
        let lat_label = if report.latency.co_corrected.is_some() {
            "CO-corrected"
        } else {
            "Raw service"
        };
        let status_badge = if report.verdict.passed {
            "PASS"
        } else if report.metadata.interrupted {
            "INTERRUPTED"
        } else {
            "FAIL"
        };

        writeln!(
            out,
            "## Celer Benchmark Report — **{status_badge}** (`{} {}`)\n",
            report.metadata.method, report.metadata.target
        )?;
        writeln!(out, "> {}\n", report.verdict.summary)?;

        writeln!(out, "### Summary\n")?;
        writeln!(out, "| Metric | Value |")?;
        writeln!(out, "| --- | ---: |")?;
        writeln!(
            out,
            "| Protocol / Engine | {} / {:?} |",
            report.metadata.protocol, report.metadata.engine_used
        )?;
        writeln!(
            out,
            "| Duration | {:.3} s |",
            report.throughput.duration_secs
        )?;
        writeln!(
            out,
            "| Requests | {} ({} ok, {} failed) |",
            report.throughput.total_completed,
            report.throughput.total_succeeded,
            report.throughput.total_failed
        )?;
        writeln!(
            out,
            "| Error Rate | {:.2}% |",
            report.throughput.error_rate * 100.0
        )?;
        writeln!(
            out,
            "| Throughput | {:.1} RPS (peak 1s: {:.0} RPS) |",
            report.throughput.rps_mean, report.throughput.rps_peak_1s
        )?;
        writeln!(
            out,
            "| Bandwidth | TX {:.2} MB/s / RX {:.2} MB/s |",
            report.throughput.tx_mb_per_sec, report.throughput.rx_mb_per_sec
        )?;
        writeln!(out)?;

        writeln!(out, "### Latency Percentiles ({lat_label})\n")?;
        writeln!(out, "| min | mean | p50 | p90 | p95 | p99 | p99.9 | max |")?;
        writeln!(
            out,
            "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
        )?;
        writeln!(
            out,
            "| {:.3}ms | {:.3}ms | {:.3}ms | {:.3}ms | {:.3}ms | {:.3}ms | {:.3}ms | {:.3}ms |",
            primary.min_ms,
            primary.mean_ms,
            primary.p50_ms,
            primary.p90_ms,
            primary.p95_ms,
            primary.p99_ms,
            primary.p99_9_ms,
            primary.max_ms
        )?;
        writeln!(out)?;

        writeln!(out, "### Phase Breakdown\n")?;
        writeln!(out, "| Phase | Mean | p50 | p95 | p99 |")?;
        writeln!(out, "| --- | ---: | ---: | ---: | ---: |")?;
        for (name, st) in [
            ("DNS", &report.phases.dns),
            ("TCP Connect", &report.phases.tcp_connect),
            ("TLS Handshake", &report.phases.tls_handshake),
            ("Request Write", &report.phases.req_write),
            ("TTFB", &report.phases.ttfb),
            ("Body Read", &report.phases.body_read),
        ] {
            writeln!(
                out,
                "| {name} | {:.3}ms | {:.3}ms | {:.3}ms | {:.3}ms |",
                st.mean_ms, st.p50_ms, st.p95_ms, st.p99_ms
            )?;
        }
        writeln!(out)?;

        if !report.verdict.threshold_results.is_empty() {
            writeln!(out, "### Threshold Gates\n")?;
            writeln!(out, "| Expression | Observed | Threshold | Result |")?;
            writeln!(out, "| --- | ---: | ---: | :---: |")?;
            for tr in &report.verdict.threshold_results {
                let res = if tr.passed { "PASS" } else { "FAIL" };
                writeln!(
                    out,
                    "| `{}` | {:.4} | {:.4} | **{res}** |",
                    tr.expression, tr.observed, tr.threshold
                )?;
            }
            writeln!(out)?;
        }

        if !report.bookmarks.is_empty() {
            writeln!(out, "### Bookmarks\n")?;
            for bm in &report.bookmarks {
                writeln!(out, "- **{:.2}s** — {}", bm.elapsed_secs, bm.label)?;
            }
            writeln!(out)?;
        }

        Ok(())
    }
}
