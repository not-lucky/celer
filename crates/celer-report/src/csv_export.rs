use celer_core::{CelerError, Reporter, RunReport};
use std::io::Write;

/// CSV reporter emitting summary metrics and per-second RPS time series.
#[derive(Debug, Default, Clone, Copy)]
pub struct CsvReporter;

impl Reporter for CsvReporter {
    fn format_name(&self) -> &'static str {
        "csv"
    }

    fn write_report(&self, report: &RunReport, out: &mut dyn Write) -> Result<(), CelerError> {
        let primary = report
            .latency
            .co_corrected
            .as_ref()
            .unwrap_or(&report.latency.raw);

        writeln!(out, "section,key,value,unit")?;
        writeln!(
            out,
            "metadata,target,{},",
            csv_escape(&report.metadata.target)
        )?;
        writeln!(
            out,
            "metadata,method,{},",
            csv_escape(&report.metadata.method)
        )?;
        writeln!(
            out,
            "metadata,protocol,{},",
            csv_escape(&report.metadata.protocol)
        )?;
        writeln!(
            out,
            "throughput,duration_secs,{:.6},s",
            report.throughput.duration_secs
        )?;
        writeln!(
            out,
            "throughput,total_completed,{},count",
            report.throughput.total_completed
        )?;
        writeln!(
            out,
            "throughput,total_succeeded,{},count",
            report.throughput.total_succeeded
        )?;
        writeln!(
            out,
            "throughput,total_failed,{},count",
            report.throughput.total_failed
        )?;
        writeln!(
            out,
            "throughput,error_rate,{:.6},ratio",
            report.throughput.error_rate
        )?;
        writeln!(
            out,
            "throughput,rps_mean,{:.3},req/s",
            report.throughput.rps_mean
        )?;
        writeln!(
            out,
            "throughput,rps_peak_1s,{:.3},req/s",
            report.throughput.rps_peak_1s
        )?;
        writeln!(out, "latency,min_ms,{:.4},ms", primary.min_ms)?;
        writeln!(out, "latency,mean_ms,{:.4},ms", primary.mean_ms)?;
        writeln!(out, "latency,stddev_ms,{:.4},ms", primary.stddev_ms)?;
        writeln!(out, "latency,p50_ms,{:.4},ms", primary.p50_ms)?;
        writeln!(out, "latency,p75_ms,{:.4},ms", primary.p75_ms)?;
        writeln!(out, "latency,p90_ms,{:.4},ms", primary.p90_ms)?;
        writeln!(out, "latency,p95_ms,{:.4},ms", primary.p95_ms)?;
        writeln!(out, "latency,p99_ms,{:.4},ms", primary.p99_ms)?;
        writeln!(out, "latency,p99_9_ms,{:.4},ms", primary.p99_9_ms)?;
        writeln!(out, "latency,p99_99_ms,{:.4},ms", primary.p99_99_ms)?;
        writeln!(out, "latency,p99_999_ms,{:.4},ms", primary.p99_999_ms)?;
        writeln!(out, "latency,max_ms,{:.4},ms", primary.max_ms)?;

        for (sec, &count) in report.throughput.rps_series.iter().enumerate() {
            writeln!(out, "rps_series,sec_{sec},{count},req/s")?;
        }
        for (code, count) in &report.status_codes {
            writeln!(out, "status_code,{code},{count},count")?;
        }
        for (kind, count) in &report.errors {
            writeln!(out, "transport_error,{kind},{count},count")?;
        }
        Ok(())
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
