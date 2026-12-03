use celer_core::CelerError;
use celer_metrics::{Classification, ComparisonReport};
use std::io::Write;

/// Output format for `celer compare`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareFormat {
    Text,
    Markdown,
    Json,
}

/// Renders a `ComparisonReport` in `text`, `markdown`, or `json` format.
pub fn write_comparison(
    report: &ComparisonReport,
    format: CompareFormat,
    use_color: bool,
    out: &mut dyn Write,
) -> Result<(), CelerError> {
    match format {
        CompareFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, report).map_err(|e| {
                CelerError::RuntimeFailure(format!("JSON serialization error: {e}"))
            })?;
            writeln!(out)?;
            Ok(())
        }
        CompareFormat::Markdown => write_comparison_markdown(report, out),
        CompareFormat::Text => write_comparison_text(report, use_color, out),
    }
}

fn write_comparison_text(
    report: &ComparisonReport,
    use_color: bool,
    out: &mut dyn Write,
) -> Result<(), CelerError> {
    writeln!(
        out,
        "celer compare | {} -> {} (latency: {}, threshold: {:.1}%, confidence: {:.0}%)",
        report.baseline_label,
        report.candidate_label,
        report.latency_mode,
        report.threshold_pct,
        report.confidence * 100.0
    )?;
    if !report.warnings.is_empty() {
        writeln!(out)?;
        for w in &report.warnings {
            writeln!(out, "WARNING: {w}")?;
        }
    }
    writeln!(out)?;
    writeln!(
        out,
        "{:<12} {:>12} {:>12} {:>10} {:>10} {:>20}  {:<14}",
        "Metric", "Baseline", "Candidate", "Delta %", "p-value", "95% CI (abs)", "Verdict"
    )?;
    writeln!(out, "{}", "-".repeat(96))?;

    for m in &report.metrics {
        let gate_mark = if m.gated { "*" } else { " " };
        let verdict_str = match (m.classification, use_color) {
            (Classification::Regression, true) => "\x1b[31mRegression\x1b[0m",
            (Classification::Improvement, true) => "\x1b[32mImprovement\x1b[0m",
            (Classification::WithinNoise, true) => "\x1b[90mWithin Noise\x1b[0m",
            (Classification::Regression, false) => "Regression",
            (Classification::Improvement, false) => "Improvement",
            (Classification::WithinNoise, false) => "Within Noise",
        };
        let ci_str = format!("[{:+.2}, {:+.2}]", m.ci_low_abs, m.ci_high_abs);
        writeln!(
            out,
            "{gate_mark}{:<11} {:>10.3} {:<2} {:>10.3} {:>+9.2}% {:>10.4} {:>20}  {verdict_str}",
            m.name,
            m.baseline,
            if m.unit == "%" { "%" } else { "" },
            m.candidate,
            m.delta_pct,
            m.p_value,
            ci_str,
        )?;
    }

    if let Some(ref o) = report.outliers {
        writeln!(out)?;
        writeln!(
            out,
            "Severe Outliers (Tukey Q3 + 3*IQR): baseline {} ({:.2}%, fence {:.2}ms) -> candidate {} ({:.2}%, fence {:.2}ms, shift {:+.2}pp)",
            o.baseline_outlier_count,
            o.baseline_outlier_pct,
            o.baseline_fence_ms,
            o.candidate_outlier_count,
            o.candidate_outlier_pct,
            o.candidate_fence_ms,
            o.outlier_shift_pct
        )?;
    }

    writeln!(out)?;
    if report.has_regression {
        writeln!(
            out,
            "RESULT: REGRESSION detected on gated metric(s): {} (exit {})",
            report.regressed_metrics.join(", "),
            report.exit_code
        )?;
    } else {
        writeln!(
            out,
            "RESULT: PASS — no gated metric regressions detected (exit 0)"
        )?;
    }
    Ok(())
}

fn write_comparison_markdown(
    report: &ComparisonReport,
    out: &mut dyn Write,
) -> Result<(), CelerError> {
    let status = if report.has_regression {
        "REGRESSION"
    } else {
        "PASS"
    };
    writeln!(
        out,
        "## Celer Comparison — **{status}** (`{}` -> `{}`)\n",
        report.baseline_label, report.candidate_label
    )?;
    if !report.warnings.is_empty() {
        for w in &report.warnings {
            writeln!(out, "> **Warning:** {w}")?;
        }
        writeln!(out)?;
    }
    writeln!(
        out,
        "| Metric | Baseline | Candidate | Delta | p-value | 95% CI | Verdict |"
    )?;
    writeln!(out, "| --- | ---: | ---: | ---: | ---: | ---: | --- |")?;
    for m in &report.metrics {
        let gated = if m.gated { " (gated)" } else { "" };
        writeln!(
            out,
            "| `{}`{gated} | {:.3} {} | {:.3} {} | {:+.2}% | {:.4} | [{:+.2}, {:+.2}] | **{}** |",
            m.name,
            m.baseline,
            m.unit,
            m.candidate,
            m.unit,
            m.delta_pct,
            m.p_value,
            m.ci_low_abs,
            m.ci_high_abs,
            m.classification
        )?;
    }
    if let Some(ref o) = report.outliers {
        writeln!(
            out,
            "\n*Severe outliers (Tukey fence): {:.2}% -> {:.2}% ({:+.2}pp shift)*",
            o.baseline_outlier_pct, o.candidate_outlier_pct, o.outlier_shift_pct
        )?;
    }
    Ok(())
}
