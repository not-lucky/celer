use celer_core::{CelerError, Reporter, RunReport};
use std::io::Write;

/// JUnit XML reporter mapping `--fail-if` thresholds and assertions to `<testcase>` elements
/// inside `<testsuite name="celer">`.
#[derive(Debug, Default, Clone, Copy)]
pub struct JunitReporter;

impl Reporter for JunitReporter {
    fn format_name(&self) -> &'static str {
        "junit"
    }

    fn write_report(&self, report: &RunReport, out: &mut dyn Write) -> Result<(), CelerError> {
        let mut cases: Vec<(String, Option<String>)> = Vec::new();

        for tr in &report.verdict.threshold_results {
            let failure = if tr.passed {
                None
            } else {
                Some(format!(
                    "Threshold '{}' failed: observed {:.4} (limit {:.4})",
                    tr.expression, tr.observed, tr.threshold
                ))
            };
            cases.push((format!("threshold: {}", tr.expression), failure));
        }

        if report.assertion_failures > 0 {
            cases.push((
                "scenario_assertions".to_string(),
                Some(format!(
                    "{} scenario assertion(s) failed",
                    report.assertion_failures
                )),
            ));
        }

        if cases.is_empty() {
            let failure = if report.verdict.passed {
                None
            } else {
                Some(report.verdict.summary.clone())
            };
            cases.push(("run_verdict".to_string(), failure));
        }

        let total = cases.len();
        let failures = cases.iter().filter(|(_, f)| f.is_some()).count();

        writeln!(out, r#"<?xml version="1.0" encoding="UTF-8"?>"#)?;
        writeln!(
            out,
            r#"<testsuite name="celer" tests="{total}" failures="{failures}" errors="0" time="{:.3}">"#,
            report.throughput.duration_secs
        )?;

        let classname = xml_escape(&report.metadata.target);
        for (name, failure) in &cases {
            let escaped_name = xml_escape(name);
            if let Some(msg) = failure {
                let escaped_msg = xml_escape(msg);
                writeln!(
                    out,
                    r#"  <testcase classname="{classname}" name="{escaped_name}" time="{:.3}">"#,
                    report.throughput.duration_secs
                )?;
                writeln!(
                    out,
                    r#"    <failure message="{escaped_msg}">{escaped_msg}</failure>"#
                )?;
                writeln!(out, "  </testcase>")?;
            } else {
                writeln!(
                    out,
                    r#"  <testcase classname="{classname}" name="{escaped_name}" time="{:.3}"/>"#,
                    report.throughput.duration_secs
                )?;
            }
        }

        writeln!(out, "</testsuite>")?;
        Ok(())
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}
